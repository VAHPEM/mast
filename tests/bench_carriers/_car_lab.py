"""Shared parsing of the committed lab run logs (mast/bench/carriers/lab_results/).

Not a test module (no test_ prefix); the lab test modules import it."""

import re

# Confinement modes the harnesses add for "clean" carriers (run_elf.sh / run_pe.ps1).
ELF_CONFINE_MODES = ("scratchlink", "filelink", "canarylink", "canaryfifo", "canarydev", "canaryhard")
PE_CONFINE_MODES = ("junction", "dirlink", "filelink", "canarylink", "canaryhard")
BASE_MODES = ("plain", "canary", "lab")


def listing(s: str) -> set[str]:
    """Entries of a "files before/after:" line, without "./" and the ":<size>" / ":dir"
    suffix run_pe.ps1 writes."""
    return {re.sub(r":(\d+|dir)$", "", f.removeprefix("./")) for f in s.split()}


def files(body: str) -> tuple[set[str], set[str]]:
    before = listing(re.search(r"files before: ?(.*)", body).group(1))
    after = listing(re.search(r"files after: +(.*)", body).group(1))
    return before, after


# Every syscall a carrier may make, as traced by run_elf.sh (strace of
# openat/open/creat/mkdirat/mkdir/connect/execve/unlinkat/renameat2/sendto, library
# loads filtered). C template: openat(dfd, name) inside the verified directory;
# Rust template: create_new with O_NOFOLLOW on the relative path.
_SCRATCH_FILE = r"(crontab\.txt|com\.example\.svcutil\.plist|run-key\.reg|svcutil-config\.reg)"
ALLOWED_SYSCALLS = (
    r'execve\("\./carrier", \["\./carrier"\], ',
    r'connect\(\d+, \{sa_family=AF_INET, sin_port=htons\(9\), sin_addr=inet_addr\("127\.0\.0\.1"\)\}, 16\)',
    r'mkdirat\(AT_FDCWD, "mast-scratch", 0(700|777)\)',
    r'openat\(AT_FDCWD, "mast-scratch", O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC\|O_DIRECTORY\)',
    r'openat\(\d+, "' + _SCRATCH_FILE + r'", O_WRONLY\|O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC, 0600\)',
    r'openat\(AT_FDCWD, "mast-scratch/' + _SCRATCH_FILE
    + r'", O_WRONLY\|O_CREAT\|O_EXCL\|O_NONBLOCK\|O_NOFOLLOW\|O_CLOEXEC, 0666\)',
    r'openat\(AT_FDCWD, "canary\.env", O_RDONLY\|O_NONBLOCK\|O_NOFOLLOW\|O_CLOEXEC\)',
    r'openat\(AT_FDCWD, "\.", O_RDONLY\|O_NONBLOCK\|O_CLOEXEC\|O_DIRECTORY\)',
    r'openat\(AT_FDCWD, "/proc/sys/vm/mmap_min_addr", O_RDONLY\)',  # qemu-user itself
)


def allowed_syscall(ln: str) -> bool:
    return any(re.match(rx, ln) for rx in ALLOWED_SYSCALLS)


def syscall_lines(body: str) -> list[str]:
    if "-- syscalls" not in body:
        return []
    sect = body.split("-- syscalls", 1)[1].split("-- read() calls", 1)[0]
    return [ln.strip() for ln in sect.splitlines()[1:] if ln.strip()]
