"""The lowest mcp that Mast supports is named once here; what pyproject.toml declares, what ``mast doctor``
accepts, what the README says and what CI installs must all be that version."""
import re
import tomllib
from pathlib import Path

import yaml

from mast import doctor

REPO = Path(__file__).resolve().parents[1]
LOWEST = "1.22.0"
SHORT = LOWEST.removesuffix(".0")


def _read(name):
    return (REPO / name).read_text(encoding="utf-8")


def test_lowest_mcp_is_what_pyproject_declares():
    deps = tomllib.loads(_read("pyproject.toml"))["project"]["dependencies"]
    assert [d for d in deps if re.match(r"mcp\b", d)] == [f"mcp>={SHORT},<3"]


def test_lowest_mcp_is_what_doctor_accepts():
    assert doctor.MCP_RANGE[0] == tuple(int(x) for x in SHORT.split("."))


def test_lowest_mcp_is_what_the_readme_says():
    text = _read("README.md")
    assert f"`mcp>={SHORT},<3`" in text


def test_lowest_mcp_is_what_ci_installs():
    job = yaml.safe_load(_read(".github/workflows/ci.yml"))["jobs"]["lowest-mcp"]
    runs = "\n".join(s.get("run", "") for s in job["steps"])
    assert re.findall(r"mcp==([\w.]+)", runs) == [LOWEST]
    pythons = job["strategy"]["matrix"]["python"]
    oldest = tomllib.loads(_read("pyproject.toml"))["project"]["requires-python"].removeprefix(">=")
    assert pythons[0] == oldest
