"""An upstream that Mast gives up on is stopped, behind the size-capping relay too. mcp 1.x, cancelled, kills
only its direct child (the relay), and an upstream that does not watch its stdin then outlives it."""
import os
import signal
import sys

import anyio
import pytest

from mast.gateway import compat

# neither answers nor reads stdin; the chatty one keeps sending, so the SDK's reader is busy when Mast gives up
_PID = "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid()))\n"
_UPSTREAMS = {
    "silent": _PID + "time.sleep(60)",
    "chatty": _PID + """
line = '{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}\\n'
end = time.monotonic() + 60
while time.monotonic() < end:
    sys.stdout.write(line)
""",
}


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # an orphan that nobody has reaped yet is dead too
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return not os.path.isdir("/proc")


@pytest.mark.parametrize("kind", list(_UPSTREAMS))
@pytest.mark.parametrize("max_message_bytes", [1 << 20, None], ids=["relay", "direct"])
def test_gw_abandoned_upstream_is_stopped(tmp_path, max_message_bytes, kind):
    pidfile = tmp_path / "pid"

    async def main():
        async with anyio.create_task_group() as tg:
            async def connect():
                async with compat.connect_stdio(sys.executable, ["-c", _UPSTREAMS[kind], str(pidfile)], None, None,
                                                max_message_bytes=max_message_bytes):
                    pytest.fail("the upstream answered")

            tg.start_soon(connect)
            with anyio.fail_after(30):
                while not (pidfile.exists() and pidfile.read_text()):
                    await anyio.sleep(0.05)
            tg.cancel_scope.cancel()

    anyio.run(main)
    pid = int(pidfile.read_text())
    try:
        for _ in range(100):
            if not _alive(pid):
                break
            anyio.run(anyio.sleep, 0.1)
        assert not _alive(pid), "the abandoned upstream is still running"
    finally:
        if _alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_gw_abandoned_upstream_start_error_is_not_wrapped(tmp_path):
    async def main():
        async with compat.connect_stdio(str(tmp_path / "no-such-command"), [], None, None):
            pytest.fail("started")

    with pytest.raises(OSError):
        anyio.run(main)
