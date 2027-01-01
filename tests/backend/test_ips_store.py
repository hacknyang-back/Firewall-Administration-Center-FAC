"""Each instance, including explicit plug-in lists, checks its own socket and rule files."""
from fac.appliers import ips
from fac.engine.apply import ApplyManager
from fac.store import Store


def test_store_scoped_ips(tmp_path, monkeypatch):
    short = Store(tmp_path / "a")
    long = Store(tmp_path / ("b" * 100))
    a = ApplyManager(short)
    b = ApplyManager(long, [ips.APPLIER])
    plugin = next(x for x in a.appliers if x.name == "ips")
    assert plugin.data_dir == short.dir != b.appliers[0].data_dir == long.dir
    cfg = short.candidate()
    cfg.ips.enabled = True
    monkeypatch.setattr(ips.suricata, "installed", lambda: True)
    monkeypatch.setattr(ips, "_links", lambda ns: set())
    seen = []
    monkeypatch.setattr(ips.suricata, "write_config", lambda c, path, *args, **kw: seen.append(path))
    monkeypatch.setattr(ips.suricata, "test_config", lambda *args, **kw: {"ok": True})
    assert any("107 bytes" in msg for msg in b.appliers[0].validate(cfg, "lab", None)["errors"])
    plugin.validate(cfg, "lab", None)
    assert seen == [long.dir, short.dir]
