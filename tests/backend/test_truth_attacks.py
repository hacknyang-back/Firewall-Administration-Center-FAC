"""The answer sheet for attacks (tests/truth/attacks.py), one round for every run of the tests. The long form is run before a release."""
import shutil

import pytest
from conftest import needs_root
from truth import attacks

from fac.engine import ids

pytestmark = [needs_root, pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")]


def marks(res):
    return {k: n for share in attacks.SHARES for k, n in res[share].items() if n}


def test_attacks_ordinary_and_forged_traffic():
    res = attacks.grade(1, 7)
    assert all(r["sent"]["ok"] for r in res["rows"]), [r for r in res["rows"] if not r["sent"]["ok"]]
    assert res["played"] == {"attack": 12, "normal": 9, "forged": 7} and res["blocks due"] == 7
    assert not marks(res), [r for r in res["rows"] if r["bad"]]


def test_the_grader_notices_when_an_alert_is_enough(monkeypatch):
    """Without the evidence of the firewall itself (ids.Evidence), whoever is named in an alert would be blocked."""
    def believe(alert, cfg, protected=None, evidence=None):
        return {"ip": alert["src"], "set": "fac_block4", "conn": None, "reason": "x", "timeout": 60, "app": None}
    monkeypatch.setattr(ids, "decide_block", believe)
    monkeypatch.setattr(attacks, "acts", lambda r, real=attacks.acts: [a for a in real(r) if a.name in ("scan with somebody's address", "attack by an address on the never-block list")])
    assert marks(attacks.grade(1, 7)) == {"wrongly_blocked": 2}
