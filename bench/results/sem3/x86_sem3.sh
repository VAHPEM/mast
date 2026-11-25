#!/bin/sh
pip install -q "mcp>=1.7,<3" pytest hypothesis >/dev/null 2>&1 || { echo pip failed; exit 3; }
python -c "import platform,sys;print(platform.machine(), platform.system(), sys.version.split()[0])"
export HOME=$(mktemp -d)
python -m pytest -q -p no:cacheprovider tests/gateway/test_gw_semantic.py tests/gateway/test_gw_budget.py \
  tests/semantic/test_sem_determinism.py tests/semantic/test_sem3_fp.py tests/semantic/test_sem3_conceal.py \
  tests/indicators/test_ind_sem3_conceal.py 2>&1 | tail -15
