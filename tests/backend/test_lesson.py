from fac.defaults import default_config
from fac.engine import lab, lesson
from fac.models import AddressObject, Policy, ServiceObject


def test_create_never_resets_even_a_partial_lab(monkeypatch, tmp_path):
    monkeypatch.setattr(lab, "_netns_list", lambda: [lab.runner.labns("fac-dmz")])
    monkeypatch.setattr(lab, "_create", lambda _: 1 / 0)
    monkeypatch.setattr(lab, "destroy", lambda _: 1 / 0)
    assert not lab.create(tmp_path)["ok"]


def test_ranges_and_policy_order():
    cfg = default_config()
    cfg.addresses.append(AddressObject(name="inside", value=["192.168.10.0/25"]))
    cfg.services.append(ServiceObject(name="edge", ports=["80-82"]))
    a = Policy(id=1, name="A", service=["HTTP"], src=["LAN_NET"], src_zone="LAN")
    b = a.model_copy(update={"id": 2, "name": "B"})
    cfg.policies = [a, b]
    assert lesson.overlaps(cfg)[0]["kind"] == "duplicate"
    b.action = "drop"
    b.src = ["inside"]
    assert lesson.overlaps(cfg)[0]["kind"] == "shadow"
    b.service = ["edge"]
    assert lesson.overlaps(cfg)[0]["kind"] == "partial"
    b.ips = True
    assert lesson.overlaps(cfg)[0]["kind"] == "unknown"
    b.src_zone = "DMZ"
    assert not lesson.overlaps(cfg)
    old = cfg.model_copy(deep=True)
    cfg.policies.reverse()
    assert len(lesson.changes(old, cfg)) == 2
    assert lesson.version(old) != lesson.version(cfg)
    assert lesson.version(old) == lesson.version(old.model_copy(deep=True))


def test_ipv6_and_port_boundaries():
    cfg = default_config()
    a = Policy(id=1, name="A", src=["LAN_NET"])
    b = Policy(id=2, name="B", src=["2001:db8::/32"])
    cfg.policies = [a, b]
    assert not lesson.overlaps(cfg)
    cfg.services.extend([ServiceObject(name="tcp", ports=["9000-9001"]),
                         ServiceObject(name="both", protocol="any", ports=["9001"])])
    a.src = ["any"]
    a.service = ["tcp"]
    b.service = ["both"]
    assert lesson.overlaps(cfg)[0]["kind"] == "partial"
    a.enabled = False
    assert not lesson.overlaps(cfg)


def test_synthetic_soc_observations_are_distinct():
    from pathlib import Path
    from fac.engine import ids, system
    files = Path(__file__).resolve().parents[1] / "academy" / "fixtures"
    import json
    line = (files / "fac-lab.eve.jsonl").read_text()
    event = ids.parse_event(json.loads(line))
    alert, = ids.parse_eve(line.splitlines())
    assert event["src"] == alert["src"]
    policy, = system.parse_fw_log((files / "fac-lab.nft.log").read_text().splitlines())
    rule = next(p for p in default_config().policies if p.id == policy["policy_id"])
    assert rule.log and policy["target"] == "lab"
    assert rule.action == policy["action"] == "drop"
    assert alert["action"] == "allowed" and alert["src"] != event["source_ip"] == policy["src"]
    assert alert["time"] != policy["time"]
