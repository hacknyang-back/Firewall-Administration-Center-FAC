import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
# Tests log in with a known password; production has no default (random first password).
os.environ.setdefault("FAC_ADMIN_PASSWORD", "hacknyang")
# Found before FAC is imported: FAC sets a fixed PATH, and a test that does not find node would be skipped without a word.
os.environ.setdefault("FAC_TEST_NODE", shutil.which("node") or "")
# Tests create and destroy a Lab of their own. "fac" is the Lab of a FAC that may be running here (a class).
if os.environ.get("FAC_LAB_PREFIX", "fac") == "fac":
    os.environ["FAC_LAB_PREFIX"] = "fact"


def _can_netns() -> bool:
    if os.geteuid() != 0 or not shutil.which("ip") or not shutil.which("nft"):
        return False
    import subprocess
    name = f"fac-probe-{os.getpid()}"  # several test runs may start at the same time
    r = subprocess.run(["ip", "netns", "add", name], capture_output=True)
    subprocess.run(["ip", "netns", "del", name], capture_output=True)
    return r.returncode == 0


NETNS = _can_netns()
needs_root = pytest.mark.skipif(not NETNS, reason="needs root + nftables + network namespaces")


def login(c, pw="hacknyang"):
    """Log a TestClient in: the session token travels in a header, never in a cookie."""
    r = c.post("/api/login", json={"username": "admin", "password": pw})
    if r.status_code == 200:
        c.headers["X-FAC-Session"] = r.json()["token"]
    return r


@pytest.fixture
def data_dir(tmp_path):
    return tmp_path / "data"
