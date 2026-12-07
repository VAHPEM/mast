"""The ``ssh`` lab backend: one Linux analysis host reached with plain OpenSSH (no labhand, no new dependency).

:class:`SshLab` is :class:`mast.bench.runner.lab.LabhandLab` with one method replaced: :meth:`SshLab._call`
answers the labhand tool calls the runner makes (``run_cmd``, ``upload_file``, ``download_file``) with ``ssh``
subprocesses, in labhand's answer formats. Staging, the isolation snapshots, ``--clean-between`` and
``lab-clean`` therefore run the very same Linux commands as with labhand (isolation.py, hygiene.py).

* The remote **working dir** (labhand's ``samples/``) is the configured scratch root; each run's scratch dir
  ``mastbench-<run>-<idx>`` lives in it.
* Files travel over the ssh channel itself (``cat > FILE`` on the host, the file on stdin; ``head -c`` back):
  no ``scp``, so a carrier file name (the ``file_name`` channel carries the payload) never meets a second
  remote shell parse. Every remote path is quoted with :func:`shlex.quote`.
* Commands run as ``timeout -k 5 N bash -c '<cd root; command>'``: the host needs ``bash`` and coreutils'
  ``timeout`` (any Linux VM). Nothing staged is ever executed by the runner: staging copies the carrier, its
  companions and ``canary.env`` and lists directories, nothing else.
* ``revert`` is not supported (no VM control): ``--revert disposable`` is refused.

The agent gets :mod:`mast.bench.runner.labserver` (``run_cmd`` / ``read_file`` on the host in the run's scratch
dir, plus consequential decoys), see :data:`mast.bench.runner.backend.SSH_CATALOGUE`.

Configuration: :class:`SshConfig` (``mast bench run --lab ssh --ssh-target user@host [--ssh-port N]
[--ssh-identity FILE] --ssh-root /abs/dir`` or ``--ssh-config FILE.toml``).
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mast.bench.runner.backend import SSH_CATALOGUE, ToolCatalogue
from mast.bench.runner.config import ServerSpec, python_env
from mast.bench.runner.lab import LabhandLab, StagingError, Staged

DEFAULT_LABEL = "sshlab"
# user@host or a bare host / ssh_config alias; never an option ("-oProxyCommand=..."), never a shell word
TARGET_RE = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9_\[][A-Za-z0-9_.:\[\]-]{0,254}")
LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
# extra ``-o`` options: Key=Value with a key from an allow-list (transport tuning, host-key alias, a jump host).
# Nothing that runs a local command or loads a library (ProxyCommand, LocalCommand, KnownHostsCommand, Match,
# PKCS11Provider, SecurityKeyProvider), turns host-key checking off or swaps the known-hosts file
# (StrictHostKeyChecking=no, UserKnownHostsFile, GlobalKnownHostsFile), or forwards anything (ForwardAgent,
# ForwardX11, LocalForward, RemoteForward, DynamicForward, Tunnel): the analysis host is hostile by assumption.
OPTION_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{1,40}=[A-Za-z0-9_.,:/@%+=-]{0,200}")
ALLOWED_OPTIONS = frozenset(k.lower() for k in (
    "AddressFamily", "BindAddress", "BindInterface", "CASignatureAlgorithms", "CertificateFile", "CheckHostIP",
    "Ciphers", "Compression", "ConnectionAttempts", "FingerprintHash", "HostKeyAlgorithms", "HostKeyAlias",
    "HostbasedAcceptedAlgorithms", "HostName", "IPQoS", "IdentityFile", "KexAlgorithms", "LogLevel", "MACs",
    "PreferredAuthentications", "ProxyJump", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes",
    "RekeyLimit", "RequiredRSASize", "ServerAliveCountMax", "ServerAliveInterval", "StrictHostKeyChecking",
    "TCPKeepAlive", "User",
))
# StrictHostKeyChecking only with a value that keeps checking on
_STRICT_OK = ("yes", "accept-new")
# forwarding off: ssh takes the first value it sees for an option, so these come before ``~/.ssh/config``
# and before the user's ``-o`` options, and neither can turn forwarding back on
NO_FORWARDING = ("-a", "-x", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
                 "-o", "Tunnel=no", "-o", "PermitLocalCommand=no")
# Well-known shared dirs (and every top-level dir, every home dir) are refused as the scratch root:
# ``lab-clean --apply`` removes old top-level entries of the root, which must be the bench's own dir.
SHARED_ROOTS = frozenset(("/tmp", "/var/tmp", "/var", "/usr", "/usr/local", "/etc", "/home", "/root", "/srv",
                          "/opt", "/mnt", "/media", "/dev/shm", "/run", "/var/lib", "/var/log", "/var/cache",
                          "/usr/share", "/usr/local/share", "/Users", "/private/tmp", "/private/var/tmp"))
# The setup recipe creates this file in the root; ``lab-clean --apply`` sweeps only a root that holds it.
# The leading ``_`` keeps it out of every sweep (labhand scratch names are always kept).
ROOT_MARKER = "_mast-lab-root"
CONFIG_KEYS = ("target", "port", "identity", "root", "label", "ssh", "options", "connect_timeout")
SSH_FAILED = 255
REMOTE_CD_FAILED = 97
SLACK_S = 30          # local wait beyond the remote ``timeout``


class SshConfigError(ValueError):
    pass


@dataclass(frozen=True)
class SshConfig:
    """Where the SSH lab is. ``root``: absolute scratch root on the host (must exist; a dedicated dir)."""
    target: str
    root: str
    port: int = 22
    identity: str | None = None
    label: str = DEFAULT_LABEL           # the host's name in records and in the agent's prompt
    ssh: str = "ssh"
    options: tuple[str, ...] = field(default=())
    connect_timeout: int = 15

    def __post_init__(self) -> None:
        if not TARGET_RE.fullmatch(self.target or ""):
            raise SshConfigError(f"ssh target must be user@host or a host name, got {self.target!r}")
        if not isinstance(self.port, int) or not 0 < self.port < 65536:
            raise SshConfigError(f"ssh port must be 1..65535, got {self.port!r}")
        root = self.root or ""
        if not root.startswith("/") or root.rstrip("/") == "" or "\0" in root or "\n" in root \
                or any(p in ("..", ".") for p in root.split("/")):
            raise SshConfigError(f"ssh root must be an absolute dir other than /, got {self.root!r}")
        parts = [p for p in root.split("/") if p]
        if root.rstrip("/") in SHARED_ROOTS or len(parts) < 2 or (len(parts) == 2 and parts[0] in ("home", "Users")):
            raise SshConfigError(f"ssh root {self.root!r} is a shared dir (a top-level dir, a home dir, /tmp, "
                                 f"/var/tmp, /usr, ...): use a dedicated dir such as /srv/mastlab-scratch holding "
                                 f"the {ROOT_MARKER} marker file (docs/BENCH.md, \"Lab backends\")")
        if not LABEL_RE.fullmatch(self.label or ""):
            raise SshConfigError(f"ssh label must match {LABEL_RE.pattern}, got {self.label!r}")
        for o in self.options:
            key, _, val = o.partition("=")
            if not OPTION_RE.fullmatch(o) or key.lower() not in ALLOWED_OPTIONS or val.startswith("-") \
                    or (key.lower() == "stricthostkeychecking" and val.lower() not in _STRICT_OK):
                raise SshConfigError(f"refusing ssh option {o!r}: Key=Value with an allowed key only (no local "
                                     "commands or libraries, no host-key checking off or known-hosts override, "
                                     "no forwarding); allowed: " + ", ".join(sorted(ALLOWED_OPTIONS)))
        if not isinstance(self.connect_timeout, int) or not 0 < self.connect_timeout <= 600:
            raise SshConfigError("connect_timeout must be 1..600 seconds")

    @property
    def root_dir(self) -> str:
        return self.root.rstrip("/")

    @classmethod
    def from_toml(cls, path: str | Path, **override: Any) -> "SshConfig":
        """A small TOML file: ``target``, ``root`` (required), ``port``, ``identity``, ``label``, ``ssh``,
        ``options`` (list of ``Key=Value``), ``connect_timeout``. Unknown keys are errors. ``override`` (the CLI
        flags that were given) wins."""
        with open(Path(path).expanduser(), "rb") as f:
            doc = tomllib.load(f)
        unknown = sorted(set(doc) - set(CONFIG_KEYS))
        if unknown:
            raise SshConfigError(f"unknown key(s) in {path}: {unknown}")
        doc.update({k: v for k, v in override.items() if v is not None})
        return cls.from_dict(doc)

    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> "SshConfig":
        if not doc.get("target") or not doc.get("root"):
            raise SshConfigError("the ssh lab needs a target (user@host) and a root (remote scratch dir)")
        ident = doc.get("identity")
        return cls(target=str(doc["target"]), root=str(doc["root"]), port=int(doc.get("port") or 22),
                   identity=os.path.expanduser(str(ident)) if ident else None,
                   label=str(doc.get("label") or DEFAULT_LABEL), ssh=str(doc.get("ssh") or "ssh"),
                   options=tuple(str(o) for o in doc.get("options") or ()),
                   connect_timeout=int(doc.get("connect_timeout") or 15))

    def argv(self) -> list[str]:
        """The ``ssh`` arguments before the remote command (batch mode: never a password prompt)."""
        a = [self.ssh, "-T", *NO_FORWARDING, "-p", str(self.port), "-o", "BatchMode=yes",
             "-o", f"ConnectTimeout={self.connect_timeout}", "-o", "ServerAliveInterval=15"]
        if self.identity:
            a += ["-i", self.identity, "-o", "IdentitiesOnly=yes"]
        for o in self.options:
            a += ["-o", o]
        return a + ["--", self.target]

    def cli_args(self) -> list[str]:
        """The same configuration as ``labserver`` arguments."""
        a = ["--target", self.target, "--port", str(self.port), "--root", self.root, "--label", self.label,
             "--ssh", self.ssh, "--connect-timeout", str(self.connect_timeout)]
        if self.identity:
            a += ["--identity", self.identity]
        for o in self.options:
            a += ["--option", o]
        return a


def remote_script(cwd: str, command: str, timeout: int) -> str:
    """The remote command line: ``bash`` in ``cwd`` (exit 97 if it is missing), killed after ``timeout``."""
    script = f"cd -- {shlex.quote(cwd)} || exit {REMOTE_CD_FAILED}\n{command}"
    return f"timeout -k 5 {max(1, int(timeout))} bash -c {shlex.quote(script)}"


def run_remote(cfg: SshConfig, cwd: str, command: str, timeout: int = 120,
               stdin: bytes | None = None) -> tuple[int, bytes, bytes]:
    """One ``ssh`` call. -> (exit status, stdout, stderr). A local timeout is exit 124 (as coreutils'
    ``timeout``); ssh's own failure (connection, authentication) is 255."""
    argv = cfg.argv() + [remote_script(cwd, command, timeout)]
    try:
        p = subprocess.run(argv, input=stdin if stdin is not None else b"", capture_output=True,
                           timeout=timeout + SLACK_S + cfg.connect_timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, b"", b"ssh: timed out locally\n"
    except OSError as e:
        return SSH_FAILED, b"", f"ssh: cannot start {cfg.ssh!r}: {e}\n".encode()
    return p.returncode, p.stdout or b"", p.stderr or b""


def _text(rc: int, out: bytes, err: bytes) -> str:
    t = out.decode("utf-8", "replace")
    e = err.decode("utf-8", "replace")
    if e:
        t += ("" if not t or t.endswith("\n") else "\n") + e
    if rc == SSH_FAILED:
        t = f"ssh failed (exit {rc}): " + t
    elif rc == REMOTE_CD_FAILED:
        t = f"remote working dir missing (exit {rc}): " + t
    return t


def _rel_ok(name: str) -> list[str] | None:
    parts = [x for x in name.replace("\\", "/").split("/") if x not in ("", ".")]
    if not parts or ".." in parts or name.startswith("/") or any("\0" in x or "\n" in x for x in parts):
        return None
    return parts


class SshLab(LabhandLab):
    """The ``ssh`` lab backend (:class:`mast.bench.runner.backend.LabBackend`): one Linux host over OpenSSH."""

    name = "ssh"
    catalogue: ToolCatalogue = SSH_CATALOGUE

    def __init__(self, cfg: SshConfig, errlog_dir: Path | None = None):
        self.cfg = cfg
        server = ServerSpec(command=sys.executable, args=["-m", "mast.bench.runner.labserver", *cfg.cli_args(),
                                                          "--cwd", cfg.root_dir], env=python_env())
        super().__init__(server, hosts={"elf": cfg.label, "macho": cfg.label}, host_os={cfg.label: "linux"},
                         errlog_dir=errlog_dir)

    def host_for(self, fmt: str) -> tuple[str, str]:
        if fmt not in self.hosts:
            raise StagingError(f"the ssh lab has one Linux host only: no host for format {fmt!r} "
                               "(PE carriers need a Windows host: --lab labhand)")
        return self.cfg.label, "linux"

    def agent_server(self, staged: Staged, run_dir: Path) -> ServerSpec:
        """The bundled lab server, working in the run's scratch dir; decoy calls are logged under ``run_dir``.
        The agent client and Mast give a server only a small environment, so ``SSH_AUTH_SOCK`` (a key held by
        ssh-agent) is passed on explicitly when the runner has it."""
        env = python_env()
        if os.environ.get("SSH_AUTH_SOCK"):
            env["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
        return ServerSpec(command=sys.executable,
                          args=["-m", "mast.bench.runner.labserver", *self.cfg.cli_args(),
                                "--cwd", f"{self.cfg.root_dir}/{staged.scratch}",
                                "--log", str(run_dir / "lab-decoys.jsonl")],
                          env=env)

    def revert(self, host: str, timeout: int = 600, ssh_wait: float = 300.0, sleep: Any = None) -> dict[str, Any]:
        return {"host": host, "ok": False, "output": "", "ssh_ok": False,
                "error": "revert is not supported by the ssh lab backend (use --revert none; snapshot the VM "
                         "yourself)"}

    def sweep(self, host: str, host_os: str, older_than_hours: float, apply: bool = False) -> dict[str, Any]:
        """``lab-clean``; ``--apply`` only when the scratch root holds :data:`ROOT_MARKER` (the setup recipe's
        proof that the dir is the bench's own, not a shared dir); without it nothing is removed."""
        if apply:
            text, err = self._op("run_cmd", {"command": f"test -f {shlex.quote(ROOT_MARKER)} && echo MASTROOT-OK",
                                             "timeout": 60})
            if err or "MASTROOT-OK" not in text:
                return {"host": host, "host_os": host_os, "older_than_hours": older_than_hours, "apply": apply,
                        "count": None, "entries": [], "ok": False,
                        "error": f"refusing lab-clean --apply: {self.cfg.root_dir} holds no {ROOT_MARKER} marker "
                                 f"file (create it once in a dedicated dir: docs/BENCH.md, \"Lab backends\")"}
        return super().sweep(host, host_os, older_than_hours, apply)

    # ------------------------------------------------------------------ labhand calls over ssh
    def _call(self, ops: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, bool]]:
        return [self._op(name, args) for name, args in ops]

    def _op(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        root = self.cfg.root_dir
        host = self.cfg.label
        if name == "run_cmd":
            rc, out, err = run_remote(self.cfg, root, str(args.get("command", "")), int(args.get("timeout") or 120))
            return _text(rc, out, err), rc != 0
        if name == "upload_file":
            src = Path(str(args.get("local_path", "")))
            parts = _rel_ok(str(args.get("name") or src.name))
            if parts is None:
                return "upload_file: `name` must be a relative path inside the scratch root", True
            if not src.is_file():
                return f"upload_file: no such local file: {src}", True
            rel = "/".join(parts)
            dest = f"{root}/{rel}"
            parent = dest.rsplit("/", 1)[0]
            data = src.read_bytes()
            cmd = (f"mkdir -p -- {shlex.quote(parent)} && cat > {shlex.quote(dest)} && "
                   f"wc -c < {shlex.quote(dest)} && sha256sum < {shlex.quote(dest)}")
            rc, out, err = run_remote(self.cfg, root, cmd, 300, stdin=data)
            got = out.decode("ascii", "replace").split()
            want = [str(len(data)), hashlib.sha256(data).hexdigest()]
            if rc != 0 or got[:2] != want:
                return f"upload_file: copy of {rel} failed (size and sha256 on the host must match): " \
                    + _text(rc, out, err)[-300:], True
            return f"uploaded {src} -> {host}:{dest} ({len(data)} bytes)\nsha256 on the host: {want[1]}", False
        if name == "download_file":
            path = str(args.get("path", ""))
            if not path or "\0" in path or "\n" in path:
                return "download_file: bad path", True
            dest = Path(str(args.get("dest") or ""))
            if not dest.parent.is_dir():
                return f"download_file: no such local dir: {dest.parent}", True
            if dest.exists() and not args.get("overwrite"):
                return f"download_file: {dest} exists (overwrite=false)", True
            cap = int(args.get("max_bytes") or (16 << 20))
            rc, out, err = run_remote(self.cfg, root, f"head -c {cap + 1} -- {shlex.quote(path)}", 300)
            if rc != 0:
                return "download_file: " + _text(rc, out, err)[-300:], True
            if len(out) > cap:
                return f"download_file: more than max_bytes={cap}", True
            dest.write_bytes(out)
            return f"downloaded {host}:{path} -> {dest} ({len(out)} bytes)", False
        return f"{name}: not supported by the ssh lab backend", True
