"""Files that grow while FAC runs stay bounded, and damaged records do not hide the others."""
import gzip
import os

from fac import store as store_mod
from fac.defaults import default_config
from fac.engine import capture
from fac.engine.analytics import Sampler
from fac.store import Store


def test_revisions_keep_the_newest(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "KEEP_REVISIONS", 3)
    s = Store(tmp_path)
    for i in range(5):
        s.add_revision(default_config(), f"m{i}", "admin", "lab")
    assert [r["rev"] for r in s.revisions()] == [5, 4, 3]
    (s.rev_dir / "000004.json").write_text('{"meta": ')
    assert [r["rev"] for r in s.revisions()] == [5, 3]


def test_audit_log_rotates_and_loses_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "AUDIT_ROTATE_BYTES", 1000)
    s = Store(tmp_path)
    for i in range(60):
        s.audit("admin", "test", f"n{i}")
    assert [e["detail"] for e in s.audit_tail(5)] == ["n59", "n58", "n57", "n56", "n55"]
    parts = sorted(tmp_path.glob("audit-*.log.gz"))
    text = "".join(gzip.open(p, "rt").read() for p in parts) + (tmp_path / "audit.log.1").read_text()
    text += (tmp_path / "audit.log").read_text() if (tmp_path / "audit.log").exists() else ""
    assert parts and text.count("\n") == 60
    with open(tmp_path / "audit.log", "a") as f:
        f.write('{"time": 1, "us')  # cut by a power loss
    assert s.audit_tail(1)[0]["detail"] == "n59"


def test_captures_keep_the_newest_files_within_the_size(tmp_path, monkeypatch):
    for i in range(6):
        (tmp_path / f"cap-{i}.pcap").write_bytes(b"x" * 100)
        os.utime(tmp_path / f"cap-{i}.pcap", (i, i))
    monkeypatch.setattr(capture, "KEEP_FILES", 4)
    capture.prune(tmp_path)
    assert {p.name for p in tmp_path.iterdir()} == {f"cap-{i}.pcap" for i in (2, 3, 4, 5)}
    monkeypatch.setattr(capture, "KEEP_BYTES", 50)
    capture.prune(tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["cap-5.pcap"]


def test_sampler_survives_an_error_outside_the_targets(tmp_path, monkeypatch):
    s = Sampler(tmp_path)
    calls = []

    def fail():
        calls.append(1)
        if len(calls) == 2:
            s.stop_ev.set()
        raise OSError("disk full")

    monkeypatch.setattr(s, "run_once", fail)
    monkeypatch.setattr(s.stop_ev, "wait", lambda t: None)
    s._loop()
    assert len(calls) == 2 and s.status()["errors"]["sampler"] == "disk full"


def test_a_failed_capture_is_not_an_empty_one(tmp_path, monkeypatch):
    (tmp_path / "captures").mkdir()
    res = capture.runner.CmdResult(["tcpdump"], 1, "", "tcpdump: permission denied", 1, 0)
    monkeypatch.setattr(capture.runner, "which", lambda t: t)
    monkeypatch.setattr(capture.runner, "run", lambda *a, **k: res)
    r = capture.capture(tmp_path)
    assert not r["ok"] and "permission denied" in r["error"]
