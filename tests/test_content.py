"""Content checks for the education area (pure Python, no browser).

* Every lesson and lab in js/edu/content/*.js has Korean + English titles.
* Every lesson cites at least one official reference URL (https, official hosts),
  and every lab is backed by a reference through its related lessons.
* references.json (machine-readable export) matches the JS sources.
* Each lesson has 3 quiz questions with a valid answer index.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONTENT = ROOT / "frontend" / "js" / "edu" / "content"
REFS = json.loads((CONTENT / "references.json").read_text(encoding="utf-8"))
LESSONS_JS = "\n".join((CONTENT / f).read_text(encoding="utf-8") for f in ("lessons.js", "lessons-v2.js", "lessons-v3.js"))
LABS_JS = "\n".join((CONTENT / f).read_text(encoding="utf-8") for f in ("labs.js", "labs-app.js", "labs-ops.js", "labs-sec.js", "labs-academy.js"))
GLOSSARY_JS = (CONTENT / "glossary.js").read_text(encoding="utf-8")
NODE = os.environ.get("FAC_TEST_NODE") or shutil.which("node")  # see conftest.py

OFFICIAL_HOSTS = (
    "www.rfc-editor.org", "man7.org", "wiki.nftables.org", "www.netfilter.org", "conntrack-tools.netfilter.org",
    "docs.kernel.org", "docs.suricata.io", "www.wireguard.com", "www.tcpdump.org", "www.ntop.org", "lartc.org",
    "csrc.nist.gov", "nvlpubs.nist.gov", "media.defense.gov", "www.iana.org", "thekelleys.org.uk",
    # the course (content/academy): easy, current vendor documentation first
    "ubuntu.com", "documentation.ubuntu.com", "docs.redhat.com", "firewalld.org", "manpages.debian.org", "docs.docker.com",
    "kubernetes.io", "docs.aws.amazon.com", "developers.cloudflare.com",
)


def _blocks(src: str) -> dict[str, str]:
    """Split a content file into {id: source-chunk} using the `id: '...'` markers."""
    marks = [(m.start(), m.group(1)) for m in re.finditer(r"\n\s{2,4}id: '([a-z0-9-]+)'", src)]
    out = {}
    for i, (pos, ident) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(src)
        out[ident] = src[pos:end]
    return out


LESSON_BLOCKS = _blocks(LESSONS_JS)
LAB_BLOCKS = _blocks(LABS_JS)


def test_counts():
    assert len(REFS["lessons"]) >= 21
    assert len(REFS["labs"]) >= 21
    assert set(LESSON_BLOCKS) == {x["id"] for x in REFS["lessons"]}
    assert set(LAB_BLOCKS) == {x["id"] for x in REFS["labs"]}


@pytest.mark.parametrize("item", REFS["lessons"] + REFS["labs"], ids=lambda x: x["id"])
def test_bilingual_titles(item):
    assert item["title"]["ko"].strip() and item["title"]["en"].strip()
    assert re.search(r"[가-힣]", item["title"]["ko"]), "ko title should contain Hangul"
    src = (LESSON_BLOCKS.get(item["id"]) or LAB_BLOCKS[item["id"]])
    assert re.search(r"title: \{ ko: '.+?', en: '.+?' \}", src)


@pytest.mark.parametrize("lesson", REFS["lessons"], ids=lambda x: x["id"])
def test_lesson_has_reference_and_quiz(lesson):
    refs = [r for r in REFS["references"] if r.get("lessonId") == lesson["id"]]
    assert refs, "lesson needs at least one official reference"
    for r in refs:
        assert r["url"].startswith("https://")
        host = r["url"].split("/")[2]
        assert host in OFFICIAL_HOSTS, host
        assert r["url"] in LESSON_BLOCKS[lesson["id"]], "references.json out of sync with lessons.js"
    assert lesson["quiz"] == 3
    block = LESSON_BLOCKS[lesson["id"]]
    for m in re.finditer(r"options: \[(.*?)\], answer: (\d)", block):
        n_opts = m.group(1).count("{ ko:")
        assert int(m.group(2)) < n_opts


@pytest.mark.parametrize("lab", REFS["labs"], ids=lambda x: x["id"])
def test_lab_has_reference(lab):
    assert any(r.get("labId") == lab["id"] for r in REFS["references"])
    assert lab["steps"] >= 3


def test_every_url_listed_once_per_lesson():
    seen = set()
    for r in REFS["references"]:
        if "lessonId" in r:
            key = (r["lessonId"], r["url"])
            assert key not in seen
            seen.add(key)


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_references_json_is_fresh():
    out = subprocess.run([NODE, "export-references.mjs"], cwd=CONTENT, capture_output=True, text=True, check=True)
    assert not out.stderr.strip(), out.stderr
    assert json.loads(out.stdout) == REFS, "run: cd frontend/js/edu/content && node export-references.mjs > references.json"


# ---------------------------------------------------------------- v0.2 schema
V2_LESSONS = {"http-vhost", "dns-deep", "tls-sni", "app-id", "threat-intel", "segmentation"}
V2_LABS = {"dns-policy", "http-vhost", "ip-vs-name", "tls-sni", "egress-c2", "dmz-least-priv", "shadow-hunt",
           "udp-state", "bulk-baseline", "find-the-rule", "broken-office"}
LIVE_KINDS = {"probe", "simulate", "compile", "services", "sessions", "routes", "counters", "capture", "ids", "fwlog",
              "http", "dns", "tls", "bulk", "sni-capture", "temp-dns-block", "temp-c2-block",
              # v0.2 phase 2: real engines (js/edu/live2.js)
              "ids-live", "ar-live", "eve-events", "dns-filter-live", "vpn-live", "qos-live", "app-live", "c2-live",
              "quarantine-live", "apply-status", "rollback-live"}
WIDGETS = {"subnet", "tcpdump", "logline", "lpm", "bucket", "hello", "sig", "cryptokey", "appid"}
LAB_NODES = {"fac-lan", "fac-wan", "fac-dmz"}


def test_v2_content_present():
    lessons = {x["id"] for x in REFS["lessons"]}
    labs = {x["id"] for x in REFS["labs"]}
    assert V2_LESSONS <= lessons
    assert V2_LABS <= labs
    assert set(REFS["tracks"]["labs"]) == {"basics", "nat", "state", "app", "trouble", "secsvc", "opsafe"}
    assert {"app", "defense"} <= set(REFS["tracks"]["lessons"])


@pytest.mark.parametrize("lab", REFS["labs"], ids=lambda x: x["id"])
def test_lab_schema(lab):
    assert lab["track"] in REFS["tracks"]["labs"]
    assert lab["objectives"] and lab["objectives"]["ko"] == lab["objectives"]["en"] >= 2
    assert lab["path"] and set(lab["path"]) <= LAB_NODES
    assert lab["lessons"], "lab must link to at least one lesson"
    block = LAB_BLOCKS[lab["id"]]
    assert re.search(r"story: \{\s*ko: ", block), "lab needs a bilingual briefing (story)"


@pytest.mark.parametrize("lesson", REFS["lessons"], ids=lambda x: x["id"])
def test_lesson_widgets_and_live_kinds(lesson):
    assert set(lesson["widgets"]) <= WIDGETS
    assert set(lesson["live"]) <= LIVE_KINDS
    assert lesson["frames"] >= 3
    if lesson["id"] in V2_LESSONS:
        assert lesson["table"], "v0.2 lessons animate a state table"
        assert lesson["live"], "v0.2 lessons need a try-it-live button"


def test_lab_safety_no_host_target():
    """Education code must never apply to the real host firewall."""
    edu = ROOT / "frontend" / "js" / "edu"
    for f in edu.rglob("*.js"):
        src = f.read_text(encoding="utf-8")
        assert not re.search(r"target:\s*['\"]host['\"]", src), f
        assert "target=host" not in src, f


def test_glossary_terms_unique_and_linked():
    ids = re.findall(r"g\('([a-z0-9-]+)'", GLOSSARY_JS)
    assert len(ids) == len(set(ids)) == REFS["glossary"]
    lessons = {x["id"] for x in REFS["lessons"]}
    for m in re.finditer(r"'([a-z0-9-]+)'\),\n", GLOSSARY_JS):
        assert m.group(1) in lessons


# ---------------------------------------------------------------- v0.2 phase 2: engine labs + lessons
SEC_JS = (CONTENT / "labs-sec.js").read_text(encoding="utf-8")
LIVE2_JS = (CONTENT.parent / "live2.js").read_text(encoding="utf-8")
ENGINES_JS = (CONTENT.parent / "engines.js").read_text(encoding="utf-8")
V3_LESSONS = {"eve", "change-mgmt"}
SEC_LABS = {"ids-detect", "active-response", "c2-callback", "dns-filter", "app-control", "vpn-road", "qos-shaping",
            "safe-rollback", "threat-report"}
ENGINE_LIVE = {"ids-live", "ar-live", "eve-events", "dns-filter-live", "vpn-live", "qos-live", "app-live", "c2-live",
               "quarantine-live", "apply-status", "rollback-live"}
# lessons that must offer at least one real-engine live button
ENGINE_LESSONS = {"ids-ips", "dns", "vpn", "qos", "app-id", "threat-intel", "segmentation", "eve", "change-mgmt"}


def test_phase2_content_present():
    lessons = {x["id"] for x in REFS["lessons"]}
    labs = {x["id"]: x for x in REFS["labs"]}
    assert V3_LESSONS <= lessons
    assert SEC_LABS <= set(labs)
    assert len(SEC_LABS) >= 8
    assert {labs[x]["track"] for x in SEC_LABS} == {"secsvc", "opsafe"}


@pytest.mark.parametrize("lab", sorted(SEC_LABS))
def test_engine_lab_shape(lab):
    """briefing, predictions, real API action, auto-verify, explanation, restore step"""
    block = LAB_BLOCKS[lab]
    assert re.search(r"story: \{\s*ko: ", block)
    assert "prepStep" in block and "cleanupStep" in block, "engine labs start from a snapshot and restore it"
    assert block.count("guess:") >= 1, "at least one predict-before-run"
    assert block.count("explain:") >= 1, "at least one explanation"
    assert "k.eng." in block or "k.http(" in block or "k.probe(" in block, "steps call the real API"
    assert "verify" in block
    ref = next(x for x in REFS["labs"] if x["id"] == lab)
    assert ref["steps"] >= 5


@pytest.mark.parametrize("lesson", sorted(ENGINE_LESSONS))
def test_engine_lessons_have_live_engine_button(lesson):
    ref = next(x for x in REFS["lessons"] if x["id"] == lesson)
    assert set(ref["live"]) & ENGINE_LIVE, f"{lesson} needs a real-engine live button"


def test_engine_live_kinds_implemented():
    declared = set(re.search(r"ENGINE_LIVE_KINDS = \[(.*?)\];", LIVE2_JS, re.S).group(1).replace("'", "").replace("\n", "").replace(" ", "").split(","))
    assert declared == ENGINE_LIVE
    for kind in ENGINE_LIVE:
        assert f"case '{kind}'" in LIVE2_JS, kind
    # every engine live kind that changes the lab runs inside withTempConfig (restore afterwards)
    assert LIVE2_JS.count("withTempConfig") >= 7


def test_engine_restore_covers_engine_state():
    """k.restore() must also undo engine state: pending confirm, road client, quarantine entries, Suricata"""
    for needle in ("/rollback", "/vpn/lab/road/disconnect", "e.unblock(", "/security/ids/stop", "/security/ids/start"):
        assert needle in ENGINES_JS, needle


def test_fac_rules_copy_matches_backend():
    rules = (ROOT / "backend" / "fac" / "content" / "suricata" / "fac-local.rules")
    if not rules.exists():
        pytest.skip("backend rules file not found")
    text = rules.read_text(encoding="utf-8")
    for sid, rule in re.findall(r"(\d{7}): '(alert .*?)',\n", ENGINES_JS):
        assert rule in text, f"SID {sid} in engines.js differs from fac-local.rules"


# ---------------------------------------------------------------- the forward order the conntrack lesson teaches
def _node(expr: str):
    """Value of a JS expression over the content modules, as Python data"""
    js = ("import { LESSONS, FORWARD_ORDER } from './lessons.js'; import { BASELINE } from './baseline.js';"
          f"console.log(JSON.stringify({expr}))")
    out = subprocess.run([NODE, "--input-type=module", "-e", js], cwd=CONTENT, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def _forward_comments(cfg: dict) -> list[str]:
    from fac.compiler.nft import compile_config
    from fac.models import FacConfig
    chain = re.search(r"\n\s*chain forward \{\n(.*?)\n\s*\}", compile_config(FacConfig.model_validate(cfg)).script, re.S).group(1)
    return re.findall(r'comment "([^"]+)"', chain)


@pytest.mark.skipif(not NODE, reason="node not installed")
@pytest.mark.parametrize("engines", [False, True], ids=["baseline", "app-control+dns-filter"])
def test_taught_forward_order_is_the_compiled_order(engines):
    order, cfg = _node("[FORWARD_ORDER, BASELINE]")
    if engines:
        cfg |= {"app_control": {"enabled": True, "rules": [{"app": "streamcat", "action": "block"}]},
                "dns_filter": {"enabled": True, "categories": ["ads"], "doh_block_ips": ["203.0.113.8"]}}
    found = []
    for comment in _forward_comments(cfg):
        steps = [x["id"] for x in order if re.search(x["rules"], comment)]
        assert len(steps) == 1, f"{comment} belongs to {steps or 'no step'} of FORWARD_ORDER"
        if found[-1:] != steps:
            found += steps
    assert found == [x["id"] for x in order if engines or not x.get("optional")]


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_conntrack_lesson_prints_the_whole_forward_order():
    order, sections = _node("[FORWARD_ORDER, LESSONS.find((x) => x.id === 'conntrack').sections]")
    for lang in ("ko", "en"):
        assert any(" → ".join(x["label"][lang] for x in order) in s["p"][lang] for s in sections), lang


def test_established_rule_is_not_called_the_first_rule():
    """App control, DNS rules and the block list come before fac:sys:est."""
    for name, text in {"lessons": LESSONS_JS, "labs": LABS_JS, "glossary": GLOSSARY_JS}.items():
        hit = re.search(r"첫\s?(번째\s?)?(규칙|줄)|first (forward )?rule", text, re.I)
        assert not hit, f"{name}: …{text[max(0, hit.start() - 60):hit.end() + 60]}…"


# ---------------------------------------------------------------- Firewall Academy (content/academy)
ACADEMY = CONTENT / "academy"
_DUMP = """
const A = process.argv[1], at = (f) => import(A + '/' + f);
const { PARTS, UNITS, ROLES } = await at('index.js'), { doesOf, optionsOf } = await at('commands.js'), { SCORE } = await at('score.js'), { CASES } = await at('cases.js');
const { LESSONS } = await import(A + '/../lessons.js'), { LABS } = await import(A + '/../labs.js'), { GLOSSARY } = await import(A + '/../glossary.js');
const { readFileSync } = await import('node:fs');
const units = {}, does = {}, opts = {};
for (const u of UNITS.filter((x) => x.ready)) {
  units[u.id] = (await at(`u${u.id}.js`)).default;
  if (u.evidence) for (const [id, x] of Object.entries(JSON.parse(readFileSync(`${A}/evidence/${u.id}.json`)).examples)) for (const s of x.steps) { does[id + ' ' + s.cmd] = doesOf(s.cmd) || null; opts[s.cmd] = optionsOf(s.cmd).map(([k]) => k); }
}
console.log(JSON.stringify({ PARTS, UNITS, ROLES, SCORE, CASES, units, does, opts, lessons: LESSONS.map((x) => x.id), labs: LABS.map((x) => x.id), terms: GLOSSARY.map((x) => x.id) }));
"""


@pytest.fixture(scope="module")
def academy():
    if not NODE:
        pytest.skip("node not available")
    r = subprocess.run([NODE, "--input-type=module", "-e", _DUMP, "--", str(ACADEMY)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _walk(x, path=""):
    yield path, x
    for k, v in (x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ()):
        yield from _walk(v, f"{path}/{k}")


def test_academy_has_5_parts_and_19_units(academy):
    ids = [u["id"] for u in academy["UNITS"]]
    assert ids == [f"{n:02}" for n in range(1, 20)]
    assert [p["id"] for p in academy["PARTS"]] == ["01", "02", "03", "04", "05"]
    parts = {"01": 3, "02": 6, "03": 4, "04": 5, "05": 1}
    assert {p: sum(u["part"] == p for u in academy["UNITS"]) for p in parts} == parts
    assert [u["part"] for u in academy["UNITS"]] == sorted(u["part"] for u in academy["UNITS"])


def test_academy_links_exist(academy):
    routes = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    for u in academy["UNITS"]:
        for key in ("lessons", "labs", "terms"):
            assert set(u.get(key, [])) <= set(academy[key]), (u["id"], key)
        if u["ready"]:
            assert u["lessons"] and u["labs"], u["id"]
            for s in academy["units"][u["id"]]["screens"]:
                assert f"'{s['page']}'" in routes, s["page"]
                assert f"'page.{s['page']}'" in (ROOT / "frontend/js/strings.js").read_text(encoding="utf-8"), s["page"]      # else the raw key is shown


def test_the_options_explained_are_in_the_command(academy):
    """a general list explained ``-W 1`` under a ping without it: only what stands in the command is shown"""
    for cmd, keys in academy["opts"].items():
        flags = set(re.findall(r"(?<!\S)-(\w)", cmd)) | {c for x in re.findall(r"(?<!\S)-(\w+)", cmd) for c in x}
        for k in keys:
            assert k in cmd or (re.fullmatch(r"-\w", k) and k[1] in flags), (cmd, k)
    assert academy["opts"]["ss -tn"] == ["-t", "-n"]
    assert "-c 10" in academy["opts"]["ping -q -c 10 -i 0.2 203.0.113.60"]


def test_every_lesson_and_lab_belongs_to_a_unit_and_the_map_says_so(academy):
    text = (ROOT / "docs/education/CONTENT_MAPPING.md").read_text(encoding="utf-8")
    for key in ("lessons", "labs"):
        for x in academy[key]:
            units = [u["id"] for u in academy["UNITS"] if x in u.get(key, [])]
            assert units, f"{key} {x}: no unit leads there"
            row = re.search(rf"^\| `{x}` \|.*$", text.split("## 실습")[key == "labs"], re.M)
            assert row and row.group(0).split("|")[3].split() == units, f"docs/education/CONTENT_MAPPING.md: {x} is in {units}"


def test_academy_is_written_in_korean_and_english(academy):
    seen = 0
    for path, x in _walk({"units": academy["units"], "list": academy["UNITS"], "cases": academy["CASES"], "roles": academy["ROLES"]}):
        if isinstance(x, dict) and ("ko" in x or "en" in x):
            seen += 1
            assert x.get("ko") and x.get("en"), path
            assert not re.search("[가-힣]", json.dumps(x["en"], ensure_ascii=False)), (path, x["en"])
        elif isinstance(x, str):
            assert path.endswith("/ko") or "/ko/" in path or not re.search("[가-힣]", x), (path, x)     # Korean outside {ko, en}
    assert seen > 100


def test_academy_units_have_every_part_of_the_shape(academy):
    for uid, u in academy["units"].items():
        meta = next(x for x in academy["UNITS"] if x["id"] == uid)
        assert u["why"] and u["mistake"]["h"] and u["mistake"]["p"], uid
        assert any(b["t"] in ("fig", "widget") for b in u["blocks"]), uid
        assert len(u["tryit"]) == meta["tries"] >= 2, uid
        assert sum("options" not in q for q in u["tryit"]) >= 1, f"{uid}: no interview question"
        for q in u["tryit"]:
            assert q["why"], uid
            if "options" in q:
                assert 0 <= q["answer"] < len(q["options"]), (uid, q["q"])
        for r in u["refs"] + u.get("deep", []):
            host = re.match(r"https://([^/]+)/", r["url"])
            assert host and host.group(1) in OFFICIAL_HOSTS, r["url"]
        assert u["refs"], uid


def test_academy_shows_only_measured_results(academy):
    """Every example a unit names was measured, every measured one is shown, and every command says what it does."""
    for uid, u in academy["units"].items():
        meta = next(x for x in academy["UNITS"] if x["id"] == uid)
        if not meta["evidence"]:
            continue
        stored = json.loads((ACADEMY / "evidence" / f"{uid}.json").read_text(encoding="utf-8"))["examples"]
        named = {x["ex"] for _, x in _walk([u, academy["CASES"] if uid == "15" else []]) if isinstance(x, dict) and "ex" in x}
        assert named <= set(stored), uid
        assert set(stored) == named, f"{uid}: measured but not shown {set(stored) - named}"
        shown = {x["ex"] for _, x in _walk(u) if isinstance(x, dict) and "ex" in x and "says" in x}
        for q in u["tryit"]:
            assert q.get("proof", next(iter(shown), None)) in shown, (uid, q["proof"])
        for _, x in _walk(u):
            if isinstance(x, dict) and "ex" in x and "only" in x:
                assert max(x["only"]) < len(stored[x["ex"]]["steps"]), x["ex"]
            if isinstance(x, dict) and x.get("t") == "notrun":
                assert x["does"] and x["why"]
        for eid, e in stored.items():
            assert e["on"]["date"] and e["on"]["nft"] and e["on"]["kernel"], eid
            assert all("cmd" in s and "rc" in s for s in e["steps"]), eid
    assert [c for c, d in academy["does"].items() if not d] == []


def test_academy_results_hold_nothing_of_the_machine_they_were_measured_on():
    """The repository is public: only the addresses of the exercise networks, no home, no user or host name."""
    import ipaddress
    sys.path.insert(0, str(ROOT / "tests" / "academy"))
    from evidence import private
    ok = [ipaddress.ip_network(n) for n in ("192.168.10.0/24", "203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24", "172.16.10.0/24", "127.0.0.0/8", "0.0.0.0/32",
                                                "10.99.0.0/24", "10.0.0.0/32", "172.16.0.0/32", "192.168.0.0/32")]       # 10.99.0: the VPN of the Practice Lab; the last three: names of the private ranges
    for f in (ACADEMY / "evidence").glob("*.json"):
        text = f.read_text(encoding="utf-8")
        for a in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            assert any(ip in n for n in ok), (f.name, a)
        assert "/home/" not in text and "/tmp/" not in text, f.name
        assert private(text) == text, f.name                  # no user, host or folder name of the machine this runs on


def test_academy_scorecard_is_the_measured_one(academy):
    score = json.loads((ROOT / "docs" / "verification" / "v0.6.0" / "score.json").read_text(encoding="utf-8"))["policies and packets"]
    for name, mine in (("v0.5.1", academy["SCORE"]["old"]), ("v0.6.0", academy["SCORE"]["now"])):
        runs = [v["total"] for k, v in score.items() if k.startswith(name)]
        assert runs
        for r in runs:
            assert (r["cases"], r["packets"]) == (academy["SCORE"]["cases"], academy["SCORE"]["packets"])
            assert mine == {"refused": r["refused"], **{k: r["kernel"][k] for k in ("leaked", "wrongly_stopped", "wrong_rule")}}


def test_academy_never_uses_the_answer_sheet():
    """tests/truth/oracle.py stays a test: neither the pages nor the API know it."""
    for d, pat in ((ROOT / "frontend" / "js", "*.js"), (ROOT / "backend" / "fac", "*.py")):
        for f in d.rglob(pat):
            assert "oracle.py" not in f.read_text(encoding="utf-8") and "import oracle" not in f.read_text(encoding="utf-8"), f


def test_measured_numbers_in_the_text_of_unit_13_are_the_stored_ones():
    """The unit talks about its own measurements. After a new measurement the sentences have to follow."""
    text = (ACADEMY / "u13.js").read_text(encoding="utf-8")
    data = {k: v.get("data") for k, v in json.loads((ACADEMY / "evidence/13.json").read_text(encoding="utf-8"))["examples"].items()}
    speeds = data["13-01"]["mbps"]["during"] + [data["13-04"]["mbps"][k] for k in ("backup alone", "work", "backup")] + [data["13-05"]["mbps"]]
    for n in speeds:
        assert f"{n:.2f}" in text, n
    for ident, said in (("13-02", 800), ("13-03", 3)):
        assert abs(data[ident]["avg_ms"] - said) < said * 0.1, (ident, data[ident]["avg_ms"])


def test_a_command_shown_twice_says_what_changed_in_between(academy):
    """The same command with another result, and the step that made the difference is not on the page: a line over it has to say it."""
    bad = []
    for u, page in academy["units"].items():
        f = ACADEMY / f"evidence/{u}.json"
        steps = {k: v["steps"] for k, v in json.loads(f.read_text(encoding="utf-8"))["examples"].items()} if f.exists() else {}
        for _, b in _walk(page):
            if not isinstance(b, dict) or b.get("ex") not in steps or not b.get("only"):
                continue
            last = {}
            for n in b["only"]:
                cmd = steps[b["ex"]][n]["cmd"]
                if cmd in last and set(range(last[cmd], n)) - set(b["only"]) and not any(str(k) in b.get("when", {}) for k in range(last[cmd] + 1, n + 1)):
                    bad.append((b["ex"], n))
                last[cmd] = n
    assert bad == []


def test_what_students_already_have_stays(academy):
    """Stored in the browser: the number of the chosen answer and the finished labs. A new lab must not take a badge away."""
    js = """
const C = process.argv[1], { LESSONS } = await import(C + '/lessons.js');
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
const { BADGES } = await import(C + '/../progress.js'), { LABS } = await import(C + '/labs.js');
const old = new Set(LABS.map((l) => l.id).filter((id) => id !== 'two-tables'));
console.log(JSON.stringify({ dns: LESSONS.find((l) => l.id === 'dns-deep').quiz[2].answer, lost: BADGES.filter((b) => b.id.startsWith('track-') && !b.test({ complete: old })).map((b) => b.id) }));
"""
    r = subprocess.run([NODE, "--input-type=module", "-e", js, "--", str(CONTENT)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == {"dns": 2, "lost": []}
