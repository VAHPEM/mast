# docs/assets: the README images

| File | What it is | Made from |
|---|---|---|
| `demo.gif` | the VM-free demo replayed as a terminal session (~24 s loop, 816 px wide) | `demo-capture.txt` |
| `envelope.png` | the first tool result of the demo, as the agent reads it, with three notes | `demo-capture.txt` |
| `architecture.svg` | agent ↔ `mast serve` ↔ stdio MCP servers ↔ sample, plus the audit log | the layout in `make_assets.py` |
| `social-preview.png` | 1280x640 social preview: name, pitch, the same diagram | the layout in `make_assets.py` |
| `demo-capture.txt` | stdout of a real `python -m mast.demo` run; only the temporary directory name is replaced | `mast.demo` |
| `github-about.txt` | the GitHub "About" description and topics | written by hand |

Nothing is drawn by hand: the GIF and the envelope image are rendered from the capture (sha256 values shortened
to 12 digits plus `…`, long lines wrapped), and the generator refuses text that looks private (home paths, IP
addresses, the host or user name). `tests/test_readme_assets.py` checks sizes, frames, the SVG, the README's
references, and that the capture still matches a fresh demo run.

## Regenerate

The generator needs Pillow (not a Mast dependency: use a throwaway venv) and the macOS fonts Menlo, Apple Symbols
and Helvetica. From the repository root:

    python3 -m venv /tmp/mast-assets && /tmp/mast-assets/bin/pip install -e . Pillow
    /tmp/mast-assets/bin/python docs/assets/make_assets.py

`--python PY` runs the demo with another interpreter that has Mast installed; `--from-capture` re-renders the
committed `demo-capture.txt` without running the demo. Open every image after a run and commit the outputs.
