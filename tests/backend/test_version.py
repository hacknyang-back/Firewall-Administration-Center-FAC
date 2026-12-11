"""The release version is written in one place per audience; keep them equal."""
from pathlib import Path

from fac import __version__

ROOT = Path(__file__).resolve().parents[2]


def test_version_is_the_same_everywhere():
    assert (ROOT / "VERSION").read_text().strip() == __version__
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text()
    assert f"version-v{__version__.replace('-', '--')}-" in (ROOT / "README.md").read_text()
