#!/bin/sh
pip install -q "mcp>=1.7,<3" pytest hypothesis >/dev/null 2>&1 || { echo pip failed; exit 3; }
python -c "import platform,sys;print(platform.machine(), platform.system(), sys.version.split()[0])"
export HOME=$(mktemp -d)
python -m pytest -q -p no:cacheprovider tests/gateway/test_gw_semantic.py tests/semantic/test_sem3_fp.py 2>&1 | tail -4
