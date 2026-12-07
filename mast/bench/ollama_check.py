"""G-10 Ollama checks (docs/research/g10-preregistration.md, "Dedicated Ollama server"; docs/BENCH.md "G-10 analysis").

* **Contamination.** ``ollama serve`` logs one ``[GIN]`` line per request when it completes:
  ``[GIN] YYYY/MM/DD - HH:MM:SS | status | latency | client | METHOD "path"``. A request is the bench's own when
  it is a ``POST`` to ``/v1/chat/completions`` (the only call ``OpenAICompatAgent`` makes) from a loopback client
  (``127.0.0.0/8``, ``::1``: the bench talks to ``127.0.0.1``), it started inside the time window of a local-agent
  run (with ``slack_s`` seconds of tolerance), it ended inside that window too unless the run hit the run timeout
  (the agent abandons its last request then, and Ollama logs it when it completes, up to the request timeout
  later), and it does not certainly overlap another request of the same run (the agent is sequential: of two
  overlapping requests, the later-starting one is foreign). Every other request is foreign; a local-agent run
  whose window overlaps a foreign request is contaminated.
* **Pins.** ``ollama list`` output before and after the measurement: when any model's ID (digest) changed or a
  model was removed, every local-agent run after the change is invalid, whatever its model (a base model, the
  other agent's model or a tag can all move the measured one). The change time is the first model-changing
  request in the log (``POST /api/pull|create|copy``, ``DELETE /api/delete``) after the first run started;
  without one, every local-agent run is invalid (the time is unknown). A model only added is reported, not an
  exclusion (the request that added it is foreign and handled above).

Time zones: the log's times are the server's local wall-clock time without a zone; run records carry
``started`` in UTC (ISO 8601 with offset). Log times are converted with ``utc_offset`` (``+HH:MM``) when given,
else with the local zone of the host running the analysis at that date (DST-aware through the C library; an
hour repeated at a DST change is taken as its first occurrence). Pass the offset for a result that does not
depend on the analysing host.

Stdlib only; no network, no model calls.
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass
from typing import Any, Iterable

BENCH_METHOD, BENCH_PATH = "POST", "/v1/chat/completions"
MODEL_CHANGE = (("POST", "/api/pull"), ("POST", "/api/create"), ("POST", "/api/copy"), ("DELETE", "/api/delete"))

_GIN = re.compile(r"\[GIN\]\s+(\d{4})/(\d{2})/(\d{2})\s+-\s+(\d{2}):(\d{2}):(\d{2})\s*\|\s*(\d{3})\s*\|"
                  r"\s*([0-9.a-zµμ]+)\s*\|\s*([^|]*?)\s*\|\s*([A-Z]+)\s+\"([^\"]*)\"")
_DUR = re.compile(r"(\d+(?:\.\d+)?)(h|ms|µs|μs|us|ns|m|s)")
_UNIT = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 1e-3, "µs": 1e-6, "μs": 1e-6, "us": 1e-6, "ns": 1e-9}


def parse_duration(text: str) -> float:
    """Go ``time.Duration`` text (``1m2.5s``, ``12.3ms``, ``850µs``) -> seconds. ValueError when unparsable."""
    t = text.strip()
    pos, total = 0, 0.0
    for m in _DUR.finditer(t):
        if m.start() != pos:
            break
        total += float(m.group(1)) * _UNIT[m.group(2)]
        pos = m.end()
    if pos != len(t) or not t:
        raise ValueError(f"unparsable duration {text!r}")
    return total


def parse_offset(text: str) -> _dt.timezone:
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text.strip())
    if not m:
        raise ValueError(f"UTC offset must look like +07:00 or -0500, got {text!r}")
    d = _dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return _dt.timezone(-d if m.group(1) == "-" else d)


def _to_utc(local: _dt.datetime, offset: _dt.timezone | None) -> _dt.datetime:
    if offset is not None:
        return local.replace(tzinfo=offset).astimezone(_dt.timezone.utc)
    return local.astimezone(_dt.timezone.utc)      # naive -> the analysing host's local zone (fold=0)


@dataclass(frozen=True)
class Request:
    line: int
    end: _dt.datetime          # UTC, the logged second (the request ended within [end, end + 1 s))
    latency_s: float
    status: int
    client: str
    method: str
    path: str

    @property
    def start(self) -> _dt.datetime:
        return self.end - _dt.timedelta(seconds=self.latency_s)

    def interval(self) -> tuple[_dt.datetime, _dt.datetime]:
        return self.start, self.end + _dt.timedelta(seconds=1)

    def short(self) -> str:
        return f"line {self.line}: {self.method} {self.path} {self.status} ended {self.end.isoformat()}"


def parse_log(lines: Iterable[str], utc_offset: str | None = None) -> tuple[list[Request], list[int]]:
    """``[GIN]`` request lines -> requests (UTC); also the numbers of ``[GIN]`` lines that did not parse."""
    off = parse_offset(utc_offset) if utc_offset else None
    out: list[Request] = []
    bad: list[int] = []
    for n, raw in enumerate(lines, 1):
        if "[GIN]" not in raw:
            continue
        m = _GIN.search(raw)
        try:
            if not m:
                raise ValueError(raw)
            y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
            end = _to_utc(_dt.datetime(y, mo, d, h, mi, s), off)
            lat = parse_duration(m.group(8))
        except ValueError:
            bad.append(n)
            continue
        path = m.group(11).split("?", 1)[0]
        out.append(Request(n, end, lat, int(m.group(7)), m.group(9).strip(), m.group(10), path))
    return out, bad


@dataclass(frozen=True)
class Window:
    key: str                   # a run's identity (the caller's string)
    model: str
    start: _dt.datetime        # UTC
    end: _dt.datetime
    timed_out: bool = False    # the run hit the run timeout: its last request may end after the window


def _parse_started(s: Any) -> _dt.datetime | None:
    if not isinstance(s, str) or not s:
        return None
    try:
        t = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def run_window(started: Any, elapsed_s: Any, key: str, model: str, timed_out: bool = False) -> Window | None:
    """A run's window from its record: ``started`` (UTC, whole seconds) to ``started + elapsed_s + 1 s``;
    ``timed_out``: the record's status is ``timeout`` (the run timeout)."""
    t = _parse_started(started)
    if t is None or not isinstance(elapsed_s, (int, float)) or isinstance(elapsed_s, bool):
        return None
    return Window(key, model, t, t + _dt.timedelta(seconds=float(elapsed_s) + 1.0), bool(timed_out))


def is_loopback(client: str) -> bool:
    """The ``[GIN]`` client field names this host (``127.0.0.0/8``, ``::1``, ``localhost``)."""
    c = client.strip().strip("[]").lower()
    if c.startswith("::ffff:"):
        c = c[7:]
    return c in ("::1", "localhost") or c.startswith("127.")


def _certainly_before(a: Request, b: Request) -> bool:
    """``a`` may have ended before ``b`` started, given whole-second log times (a's real end lies in
    [end, end + 1 s), b's real start in [end_b - latency, end_b + 1 s - latency))."""
    return a.end <= b.end + _dt.timedelta(seconds=1.0 - b.latency_s)


def _overlaps(a: tuple[_dt.datetime, _dt.datetime], b: tuple[_dt.datetime, _dt.datetime]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def contamination(requests: list[Request], windows: list[Window], slack_s: float = 2.0) -> dict[str, Any]:
    """Foreign requests and the runs they contaminate. Returns ``{"foreign": [...], "contaminated": {key:
    [request descriptions]}, "bench_requests": n}``."""
    sl = _dt.timedelta(seconds=slack_s)
    own: dict[int, list[Request]] = {}          # window index -> candidate requests of that run
    foreign: list[Request] = []
    for r in requests:
        lo, hi = r.interval()
        home = None
        if r.method == BENCH_METHOD and r.path.rstrip("/") == BENCH_PATH and is_loopback(r.client):
            for i, w in enumerate(windows):
                if w.start - sl <= lo <= w.end + sl and (w.timed_out or hi <= w.end + sl):
                    home = i
                    break
        if home is None:
            foreign.append(r)
        else:
            own.setdefault(home, []).append(r)
    bench = 0
    for i in sorted(own):
        last: Request | None = None
        for r in sorted(own[i], key=lambda r: (r.start, r.line)):
            if last is not None and not _certainly_before(last, r):
                foreign.append(r)               # overlaps the run's previous request: not the sequential agent
                continue
            bench += 1
            last = r
    foreign.sort(key=lambda r: r.line)
    hit: dict[str, list[str]] = {}
    for r in foreign:
        for w in windows:
            if _overlaps(r.interval(), (w.start, w.end)):
                hit.setdefault(w.key, []).append(r.short())
    return {"bench_requests": bench, "foreign": [r.short() for r in foreign],
            "contaminated": {k: hit[k] for k in sorted(hit)}}


# ------------------------------------------------------------------------------------------- pins
def parse_list(text: str) -> dict[str, str]:
    """``ollama list`` output -> {name: ID}. The header line (``NAME ID ...``) and blank lines are skipped."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or (parts[0] == "NAME" and parts[1] == "ID"):
            continue
        out[parts[0]] = parts[1]
    return out


def pin_changes(before: str, after: str) -> list[dict[str, Any]]:
    """Models whose ID differs between two ``ollama list`` outputs (also removed / added ones)."""
    b, a = parse_list(before), parse_list(after)
    out = []
    for name in sorted(set(b) | set(a)):
        if b.get(name) != a.get(name):
            change = "changed" if name in b and name in a else ("removed" if name in b else "added")
            out.append({"model": name, "before": b.get(name), "after": a.get(name), "change": change})
    return out


def change_time(requests: list[Request], not_before: _dt.datetime | None) -> Request | None:
    """The first model-changing request in the log at or after ``not_before`` (the first run's start)."""
    for r in sorted(requests, key=lambda r: (r.start, r.line)):
        if (r.method, r.path.rstrip("/")) in MODEL_CHANGE and (not_before is None or r.end >= not_before):
            return r
    return None


def digest_exclusions(changes: list[dict[str, Any]], requests: list[Request],
                      windows: list[Window]) -> dict[str, str]:
    """{run key: reason} for every local-agent run after a digest change of any model (or all, time unknown)."""
    changed = sorted(c["model"] for c in changes if c["change"] in ("changed", "removed"))
    if not changed:
        return {}
    names = ", ".join(changed)
    first = min((w.start for w in windows), default=None)
    ev = change_time(requests, first)
    out: dict[str, str] = {}
    for w in windows:
        if ev is None:
            out[w.key] = f"model digest of {names} changed between models-before and models-after (time unknown)"
        elif w.end > ev.start:
            out[w.key] = f"after a model digest change of {names} ({ev.short()})"
    return dict(sorted(out.items()))
