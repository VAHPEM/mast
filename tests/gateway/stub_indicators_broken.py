"""An indicators module whose scan always fails (Mast must degrade, not crash)."""


def scan(text, *, max_findings=64):
    raise RuntimeError("detector exploded on: " + text[:20])
