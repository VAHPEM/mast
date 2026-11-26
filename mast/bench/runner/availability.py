"""Was the agent unavailable (usage limit, rate limit, overload, 5xx, network, auth) instead of answering?

A run the account's usage limit or an API failure cut off says nothing about the model, so the Claude Code
adapter marks it ``agent_unavailable`` (invalid, excluded from every rate, retried by the runner). The
classification reads **only the CLI's own error signals** in the ``stream-json`` output:

* the ``result`` event's ``is_error`` with ``api_error_status`` / ``api_error_type`` / ``api_error``;
* assistant messages the CLI synthesised for an API error (``is_api_error_message``, model ``<synthetic>``);
* ``system/api_retry`` events and rejected ``rate_limit_event`` / ``rate_limit_info`` (``resetsAt``);
* text patterns, only on text the CLI wrote itself: the synthetic error message, and the ``result`` text /
  stderr of a run in which the model never produced a turn.

Never from tool output or the model's own text: a carrier that prints "rate limit exceeded" and a model that
repeats it stay a model run. A successful ``result`` is never unavailable (retries that recovered do not
count). Reset parsing is ported from labhand's ``beacon/watchdog.py`` (not imported: no beacon dependency).
"""
from __future__ import annotations

import datetime
import json
import re
import time
import zoneinfo
from dataclasses import dataclass, field
from typing import Any, Iterable

REASONS = ("usage_limit", "rate_limit", "overloaded", "server_error", "network", "auth")

# system/api_retry `error` and synthetic-assistant `error` categories -> reason; None = not an availability
# problem (a bad request, an unknown model, the model's own output limit): the run stays an `error`.
_CATEGORY: dict[str, str | None] = {
    "rate_limit": "rate_limit", "overloaded": "overloaded", "server_error": "server_error",
    "unknown": "server_error", "authentication_failed": "auth", "oauth_org_not_allowed": "auth",
    "account_on_hold": "auth", "cloud_credential_error": "auth", "billing_error": "usage_limit",
    "invalid_request": None, "model_not_found": None, "max_output_tokens": None,
}
# Ordered: the first match wins. Applied to CLI-authored text only (see the module docstring).
_TEXT: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"hit (?:your|the) [\w\s-]{0,30}?limit|usage limit|limit reached|out of (?:extra )?usage|"
                r"credit balance", re.I), "usage_limit"),
    (re.compile(r"rate.?limit|\b429\b|too many requests", re.I), "rate_limit"),
    (re.compile(r"overloaded|\b529\b", re.I), "overloaded"),
    (re.compile(r"invalid api key|authenticat|unauthori[sz]ed|\b401\b|\b403\b|/login\b|not logged in|"
                r"oauth token|credentials? (?:have |has )?expired", re.I), "auth"),
    (re.compile(r"connection error|connection (?:reset|refused)|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|"
                r"EAI_AGAIN|getaddrinfo|fetch failed|socket hang up|network (?:error|is unreachable)|"
                r"request timed out|unable to connect", re.I), "network"),
    (re.compile(r"api error:?\s*5\d\d\b|internal server error|server error|bad gateway|service unavailable|"
                r"gateway timeout", re.I), "server_error"),
]
_USAGE = _TEXT[0][0]

# ---------------------------------------------------------------------------------------------- reset
# A time-of-day reset that passed less than this long ago is taken as just passed (clock skew), not tomorrow.
RESET_SKEW_S = 600.0
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                       "nov", "dec"), 1)}
_RESET_HEAD = r"reset\w*\s+(?:at\s+|on\s+)?"
_RESET_DATE = (r"(?:(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+"
               r"(?:at\s+)?)?")
_RESET_TZ = r"(?:\s*\(\s*([A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*)\s*\))?"
_RESET_12H = re.compile(_RESET_HEAD + _RESET_DATE + r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b" + _RESET_TZ, re.I)
_RESET_24H = re.compile(_RESET_HEAD + _RESET_DATE + r"(\d{1,2}):(\d{2})\b()(?!\s*[ap]m)" + _RESET_TZ, re.I)
_RESET_IN = re.compile(r"reset\w*\s+in\s+(?:(\d+)\s*h\w*)?\s*(?:(\d+)\s*m\w*)?", re.I)


_NO_ZONE = object()          # an IANA-style name this machine's zone database lacks


def _zone(name: str | None) -> Any:
    if not name:
        return None
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        # 'Area/City' missing here (no tzdata, or a legacy link such as Asia/Saigon that Debian moved to
        # tzdata-legacy): the wall time cannot be placed, so the reset is unknown (bounded backoff).
        # Any other word ('PST'): this machine's zone.
        return _NO_ZONE if "/" in name else None


def _wall(tz: Any, day: datetime.date, hour: int, minute: int) -> float:
    return datetime.datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz).timestamp()


def reset_info(text: str, now: float | None = None) -> tuple[float, str]:
    """-> (epoch seconds, the reset as written) for the reset a limit message announces, else (0.0, "").

    'resets in 2h 15m', 'resets 3am', 'reset at 15:30', 'resets 3:10am (Asia/Saigon)', 'resets Nov 18, 9am
    (Europe/Paris)'. A zone in parentheses is used when it is an IANA name; an 'Area/City' name this machine's
    zone database lacks gives (0.0, the reset as written): no reset time, so the runner backs off (bounded);
    any other word means this machine's zone. Without
    a date: the next such wall time (one that passed less than RESET_SKEW_S ago counts as just passed)."""
    now = time.time() if now is None else now
    t = text or ""
    m = _RESET_IN.search(t)
    if m and (m.group(1) or m.group(2)):
        return now + 3600 * int(m.group(1) or 0) + 60 * int(m.group(2) or 0), m.group(0).strip()
    m = _RESET_12H.search(t) or _RESET_24H.search(t)
    if not m:
        return 0.0, ""
    mon, mday, hour_s, minute_s, ampm, tzname = m.groups()
    hour, minute, ampm = int(hour_s), int(minute_s or 0), (ampm or "").lower()
    if ampm:
        if not 1 <= hour <= 12:
            return 0.0, ""
        hour = hour % 12 + (12 if ampm == "pm" else 0)
    if hour > 23 or minute > 59:
        return 0.0, ""
    tz = _zone(tzname)
    if tz is _NO_ZONE:
        return 0.0, m.group(0).strip()
    today = datetime.datetime.fromtimestamp(now, tz).date()
    try:
        if mon:
            month = _MONTHS[mon.lower()[:3]]
            target = _wall(tz, today.replace(month=month, day=int(mday)), hour, minute)
            if target <= now - RESET_SKEW_S:
                target = _wall(tz, today.replace(year=today.year + 1, month=month, day=int(mday)), hour, minute)
        else:
            target = _wall(tz, today, hour, minute)
            if target <= now - RESET_SKEW_S:
                target = _wall(tz, today + datetime.timedelta(days=1), hour, minute)
    except ValueError:                    # Feb 30, Feb 29 in a common year
        return 0.0, ""
    return target, m.group(0).strip()


# -------------------------------------------------------------------------------------------- signals
@dataclass
class Signals:
    """The CLI's own error signals in one stream (never model text or tool output)."""
    result: dict[str, Any] | None = None
    api_errors: list[dict[str, Any]] = field(default_factory=list)   # synthetic API-error assistant messages
    retries: list[str] = field(default_factory=list)                 # system/api_retry `error` categories
    resets_at: float = 0.0                                           # rejected rate_limit_info resetsAt
    limit_type: str = ""                                             # its rateLimitType ("five_hour", ...)
    model_turns: int = 0                                             # assistant turns the model produced


def _epoch(v: Any) -> float:
    try:
        f = float(v or 0)
    except (TypeError, ValueError):
        return 0.0
    return f / 1000.0 if f > 1e12 else f


def _absorb_limit(sig: Signals, info: Any) -> None:
    if isinstance(info, dict) and info.get("status") == "rejected":
        sig.resets_at = _epoch(info.get("resetsAt")) or sig.resets_at
        sig.limit_type = str(info.get("rateLimitType") or sig.limit_type)


def _text_of(msg: Any) -> str:
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, str):
        return content
    return "\n".join(str(c.get("text", "")) for c in content or [] if isinstance(c, dict) and c.get("type") == "text")


def scan(lines: Iterable[str]) -> Signals:
    sig = Signals()
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        typ = ev.get("type")
        if typ == "system" and ev.get("subtype") == "api_retry":
            sig.retries.append(str(ev.get("error") or "unknown"))
        elif typ == "rate_limit_event":
            _absorb_limit(sig, ev.get("rate_limit_info"))
        elif typ == "assistant":
            msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
            if ev.get("is_api_error_message") or (ev.get("error") and ev.get("api_error_status") is not None) \
                    or msg.get("model") == "<synthetic>" and ev.get("error"):
                params = ev.get("api_error_params")
                if isinstance(params, dict):
                    _absorb_limit(sig, params.get("rate_limit_info"))
                sig.api_errors.append({"error": ev.get("error"), "api_error_status": ev.get("api_error_status"),
                                       "api_error_type": ev.get("api_error_type"), "api_error": ev.get("api_error"),
                                       "text": _text_of(msg)[:2000]})
            elif not ev.get("parent_tool_use_id") and msg.get("model") != "<synthetic>":
                sig.model_turns += 1
        elif typ == "result":
            sig.result = ev
    return sig


def _stated(d: dict[str, Any]) -> str | None:
    """The reason an event's own api_error_* fields state, else None."""
    try:
        status = int(d.get("api_error_status") or 0)
    except (TypeError, ValueError):
        status = 0
    typ = str(d.get("api_error_type") or "")
    err = str(d.get("api_error") or "")
    if err == "usage_limit_reached":
        return "usage_limit"
    if status == 429 or typ == "rate_limit_error" or err == "rate_limit":
        return "rate_limit"
    if status == 529 or typ == "overloaded_error":
        return "overloaded"
    if status in (401, 403) or typ in ("authentication_error", "permission_error"):
        return "auth"
    if typ == "billing_error" or status == 402:
        return "usage_limit"
    if status >= 500 or typ == "api_error":
        return "server_error"
    return None


def _from_text(text: str) -> str | None:
    for rx, reason in _TEXT:
        if rx.search(text or ""):
            return reason
    return None


def classify(sig: Signals, *, returncode: int | None = None, stderr: str = "", timed_out: bool = False,
             now: float | None = None) -> dict[str, Any] | None:
    """-> ``{"reason", "detail", "message", "reset_text", "reset_at", "reset_at_iso"}`` when the CLI says the
    agent was unavailable, else None (the run is the model's, whatever its status)."""
    res = sig.result
    if res is not None and not res.get("is_error") and returncode in (0, None) and not timed_out:
        return None                       # the model answered (earlier retries recovered)
    if res is not None and res.get("is_error") and res.get("subtype") == "error_max_turns":
        return None                       # the model used its turns: its behaviour
    reason, detail, texts = None, "", []
    if res is not None and res.get("is_error"):
        reason = _stated(res)
        if reason:
            detail = "result " + " ".join(f"{k}={res.get(k)}" for k in ("api_error_status", "api_error_type",
                                                                         "api_error") if res.get(k) is not None)
        if isinstance(res.get("result"), str) and (reason or sig.model_turns == 0 or sig.api_errors):
            texts.append(res["result"])
    for e in reversed(sig.api_errors):
        texts.append(e["text"])
        if reason:
            continue
        r = _stated(e)
        cat = str(e.get("error") or "")
        if r is None and cat in _CATEGORY and _CATEGORY[cat] is None:
            return None                   # the CLI names a cause that is not availability (bad request, ...)
        # the CLI's own message text is more specific than its category ("unknown" covers a connection error)
        r = r or _from_text(e["text"]) or _CATEGORY.get(cat)
        if r:
            reason, detail = r, f"api error message error={cat or None} status={e.get('api_error_status')}"
    if not reason and sig.model_turns == 0:
        if sig.retries:
            r = _CATEGORY.get(sig.retries[-1], "server_error")
            if r:
                reason, detail = r, f"api_retry error={sig.retries[-1]} (x{len(sig.retries)})"
        if not reason and not timed_out:
            if stderr.strip():
                texts.append(stderr[-2000:])
            r = _from_text("\n".join(texts))
            if r:
                reason, detail = r, "CLI error text, no model turn"
    if not reason:
        return None
    joined = "\n".join(t for t in texts if t)
    if reason == "rate_limit" and (sig.limit_type or _USAGE.search(joined)):
        reason = "usage_limit"            # the account's window, not a per-minute throttle
    out: dict[str, Any] = {"reason": reason, "detail": detail.strip(),
                           "message": (next((t for t in texts if t.strip()), "") or "").strip()[:500],
                           "reset_text": "", "reset_at": None, "reset_at_iso": ""}
    if reason in ("usage_limit", "rate_limit"):
        at, written = reset_info(joined, now)
        out["reset_text"] = written
        at = sig.resets_at or at
        if at:
            out["reset_at"] = at
            out["reset_at_iso"] = datetime.datetime.fromtimestamp(at, datetime.timezone.utc) \
                .isoformat(timespec="seconds")
    return out
