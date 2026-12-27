"""A damaged list of blocks: what the kernel holds is taken over, and nothing is released on a guess."""
import json

import pytest

from fac.engine import ids, report, runner

HELD = json.dumps({"nftables": [{"set": {"name": "fac_block4", "elem": [{"elem": {"val": "198.51.100.9", "expires": 100}}]}}]})


@pytest.fixture
def blocks(tmp_path, monkeypatch):
    b = ids.BlockManager(tmp_path)
    b._path("host").write_text('{"active": {"fac_bl')
    b.answer = runner.CmdResult(["nft"], 0, HELD, "", 1, 0.0)
    monkeypatch.setattr(ids.runner, "run", lambda *a, **k: b.answer)
    return b


def test_the_kernel_fills_a_damaged_list(blocks):
    assert [e["ip"] for e in blocks._load("host")["active"].values()] == ["198.51.100.9"]
    assert blocks._path("host").with_suffix(".damaged").read_text() == '{"active": {"fac_bl'
    assert len(json.loads(blocks._path("host").read_text())["active"]) == 1


def test_cut_connections_of_applications_are_taken_over(blocks):
    blocks.answer = runner.CmdResult(["nft"], 0, HELD.replace("fac_block4", "app_3_c4").replace('"198.51.100.9"', '{"concat": ["192.168.10.5", "198.51.100.9", "tcp", 443]}'), "", 1, 0.0)
    e, = blocks._load("host")["active"].values()
    assert (e["client"], e["ip"], e["proto"], e["port"], ids.element(e)) == ("192.168.10.5", "198.51.100.9", "tcp", 443, "192.168.10.5 . 198.51.100.9 . tcp . 443")


def test_when_neither_can_be_read_nothing_is_written_or_released(blocks):
    blocks.answer = runner.CmdResult(["nft"], 1, "", "nft: Cannot allocate memory", 1, 0.0)
    for call in (lambda: blocks._load("host"), lambda: blocks.resync("host"), lambda: blocks.prune("host")):
        with pytest.raises(ids.ListDamaged, match="nothing was changed"):
            call()
    assert blocks._path("host").read_text() == '{"active": {"fac_bl'


def test_without_a_table_nothing_is_blocked(blocks):
    blocks.answer = runner.CmdResult(["nft"], 1, "", "Error: No such file or directory", 1, 0.0)
    assert blocks._load("host")["active"] == {}


def test_a_full_disk_leaves_the_damaged_list_to_be_found_again(blocks, monkeypatch):
    def full(*a):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(ids.os, "fsync", full)
        assert len(blocks._load("host")["active"]) == 1
    assert blocks._path("host").read_text() == '{"active": {"fac_bl' and not list(blocks.dir.glob("*.tmp"))
    assert len(blocks._load("host")["active"]) == 1


def test_a_name_from_the_network_is_not_a_formula_in_the_report():
    s = {"target": "lab", "since": 0, "until": 1, "totals": {}, "alerts_by_severity": {}, "series": {},
         "top": {"dns": [{"key": "=HYPERLINK(1)", "value": 2}, {"key": "example.com", "value": 1}]}}
    assert "top_dns,'=HYPERLINK(1),2," in report.render_csv(s) and "top_dns,example.com,1," in report.render_csv(s)
