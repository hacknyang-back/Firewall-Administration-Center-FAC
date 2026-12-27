"""Is this process root of a network that is not the one of the machine? Only there a test may load a "host" firewall."""
import os
from pathlib import Path


def isolated() -> bool:
    """Root of a network namespace of its own: tests/agent/run_rootless.sh, or tests/machine/apart.sh with real root."""
    if os.geteuid():
        return False
    if Path("/proc/self/uid_map").read_text().split() != ["0", "0", "4294967295"]:
        return True
    try:
        return os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    except OSError:
        return False        # not known is not "yes"
