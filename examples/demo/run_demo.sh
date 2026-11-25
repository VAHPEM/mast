#!/bin/sh
# Mast demo: mast serve in front of a stub lab, driven by a scripted MCP client. No VM, no agent, no API key,
# no network; about ten seconds. Same as: python -m mast.demo. Set PYTHON to the interpreter Mast is installed in.
# Pass --keep DIR to keep the policy, the audit log and the stub lab in DIR.
set -eu
exec "${PYTHON:-python3}" -m mast.demo "$@"
