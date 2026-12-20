"""Build the public Security & Trust record from real scan output.

    python3 tests/security/build_trust_data.py <static_dir> <previous_evidence_dir> <zap_dir> <observe_dir> <live.json>

Reads the raw output of run_static.sh, run_dast.sh, run_observe.sh and
tests/agent/live_check.py plus the published evidence of the previous assessment, extracts the facts (tool versions, counts, exit codes, dates),
fills them into tests/security/assessment.json (the reviewed, bilingual triage
text) and writes:
  frontend/data/security-trust.json            what the Security & Trust screen shows
  frontend/data/evidence/<date>-<commit>/...   de-identified public evidence
A status can only be PASS when the facts allow it (gates below); a fact that does
not match the reviewed triage stops the build, so the record cannot drift from
the scans. Raw logs, pcaps and strace output stay in the git-ignored .security/.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRODUCT = ("backend", "frontend", "deploy", "install.sh", "run.sh", "requirements.txt", "requirements-agent.txt")
HOME = str(Path.home())


def rd(p: Path, default: str = "") -> str:
    return p.read_text().strip() if p.exists() else default


def scrub(text: str) -> str:
    """Public evidence carries no local user paths."""
    return text.replace(str(ROOT), "<repo>").replace(HOME, "~")


def junit(p: Path) -> dict:
    s = ET.parse(p).getroot()
    s = s if s.tag == "testsuite" else s.find("testsuite")
    n, f, e, sk = (int(s.get(k, 0)) for k in ("tests", "failures", "errors", "skipped"))
    return {"total": n, "failed": f + e, "skipped": sk, "passed": n - f - e - sk}


def zap(d: Path) -> dict:
    r = json.loads((d / "zap-report.json").read_text())
    alerts = [{"name": a["name"], "risk": a["riskdesc"].split(" ")[0], "confidence": a["riskdesc"].split("(")[-1].rstrip(")"),
               "pluginid": a["pluginid"], "count": int(a["count"]),
               "uris": sorted({re.sub(r"^https?://[^/]+", "", i["uri"]) for i in a["instances"]})[:10]}
              for s in r["site"] for a in s["alerts"]]
    codes = {}
    for m in re.finditer(r'HTTP/1.1" (\d{3})', (d / "server.log").read_text()):
        codes[m.group(1)] = codes.get(m.group(1), 0) + 1
    by = {k: sum(1 for a in alerts if a["risk"] == k) for k in ("High", "Medium", "Low", "Informational")}
    return {"version": r["@version"], "generated": r["@generated"], "alerts": alerts, "by_risk": by,
            "requests": sum(codes.values()), "status_codes": codes, "rc": rd(d / "zap.rc")}


def facts(st: Path, prev: Path, za: Path, ob: Path, live: Path) -> dict:
    f: dict = {}
    f["commit"] = rd(st / "commit.txt")
    f["commit_short"] = f["commit"][:7]
    f["commit_date"] = rd(st / "commit_date.txt")
    f["assessed_at"] = rd(st / "finished.txt")
    f["date"] = f["assessed_at"][:10]
    f["version"] = re.search(r'__version__ = "([^"]+)"', (ROOT / "backend/fac/__init__.py").read_text()).group(1)
    f["dirty"] = (st / "dirty.txt").exists()
    git = lambda *a: subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True, check=True).stdout  # noqa: E731
    f["verified_version"] = re.search(r'__version__ = "([^"]+)"', git("show", f"{f['commit']}:backend/fac/__init__.py")).group(1)
    # product files the release build changes after the verified commit (generated Trust data excluded)
    f["release_changes"] = sorted(x for x in git("diff", "--name-only", f["commit"], "HEAD", "--", *PRODUCT).split()
                                  if not x.startswith("frontend/data/"))

    b = json.loads((st / "bandit.json").read_text())
    f["bandit_version"] = rd(st / "bandit.version").split()[1]
    f["bandit_loc"] = b["metrics"]["_totals"]["loc"]
    f["bandit_total"] = len(b["results"])
    for k in ("HIGH", "MEDIUM", "LOW"):
        f[f"bandit_{k.lower()}"] = sum(1 for x in b["results"] if x["issue_severity"] == k)
    f["bandit_ids"] = sorted({x["test_id"] for x in b["results"]})

    s = json.loads((st / "semgrep.json").read_text())
    f["semgrep_version"] = rd(st / "semgrep.version")
    m = re.search(r"Ran (\d+) rules on (\d+) files", rd(st / "semgrep.log"))
    f["semgrep_rules"], f["semgrep_files"] = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    f["semgrep_total"] = len(s["results"])
    f["semgrep_errors"] = len(s["errors"])
    f["semgrep_ids"] = sorted({x["check_id"].split(".")[-1] for x in s["results"]})

    f["gitleaks_version"] = rd(st / "gitleaks.version")
    f["gitleaks_commits"] = int(rd(st / "gitleaks.commits", "0"))
    f["gitleaks_history"] = len(json.loads(rd(st / "gitleaks-history.json", "[]")))
    f["gitleaks_tree"] = len(json.loads(rd(st / "gitleaks-tree.json", "[]")))
    f["gitleaks_ignored"] = sum(1 for x in (ROOT / ".gitleaksignore").read_text().splitlines() if x and not x.startswith("#"))

    f["pipaudit_version"] = rd(st / "pip-audit.version").split()[-1]
    for n in ("runtime", "dev"):
        deps = json.loads((st / f"pip-audit-{n}.json").read_text())["dependencies"]
        f[f"sca_{n}_pkgs"] = len(deps)
        f[f"sca_{n}_vulns"] = sum(len(x.get("vulns", [])) for x in deps)
        f[f"sca_{n}_rc"] = rd(st / f"pip-audit-{n}.rc")

    cl = rd(st / "clamscan.log")
    cv = rd(st / "clamav.version")  # ClamAV 1.5.4/28206/<date>
    f["clamav_version"] = cv.split()[1].split("/")[0]
    f["clamav_db"] = cv.split("/")[1] if "/" in cv else "?"
    g = lambda k: re.search(rf"{k}: (\d+)", cl)  # noqa: E731
    f["clamav_sigs"] = int(g("Known viruses").group(1))
    f["clamav_files"] = int(g("Scanned files").group(1))
    f["clamav_infected"] = int(g("Infected files").group(1))
    f["clamav_rc"] = rd(st / "clamscan.rc")

    f["sha_files"] = int(rd(st / "integrity-make.txt").split()[0])
    f["sha_manifest"] = rd(st / "integrity-make.txt").split()[-1]
    f["tarball_sha256"] = rd(st / "release-tarball.sha256").split()[0]
    f["optfac"] = rd(st / "integrity-optfac.txt").splitlines()[-1]
    f["optfac_rc"] = rd(st / "integrity-optfac.rc")
    own = rd(st / "integrity-optfac-own.txt").splitlines()  # the install against its own release tag
    f["optfac_version"], f["optfac_own"] = own if len(own) == 2 else ("?", "not checked")

    f["live"] = json.loads(live.read_text())
    f["live_passed"], f["live_failed"] = f["live"]["passed"], f["live"]["failed"]
    f["live_claude"], f["live_codex"] = f["live"]["versions"]["claude"], f["live"]["versions"]["codex"]
    f["live_hosts"] = sorted({h.rsplit(":", 1)[0] for v in f["live"]["hosts_contacted"].values() for h in v})
    f["live_refused"] = len({h.rsplit(":", 1)[0] for v in f["live"]["hosts_refused"].values() for h in v} - set(f["live_hosts"]))

    for n in ("input", "access", "backend", "agent"):
        for k, v in junit(st / f"junit-{n}.xml").items():
            f[f"pt_{n}_{k}"] = v

    old = json.loads((prev / "summary.json").read_text())
    f["prev_commit"], f["prev_date"] = old["commit"][:7], old["assessed_at"][:10]
    f["zap_before"] = {**old["zap"]["after"], "alerts": json.loads((prev / "zap-after-alerts.json").read_text())}
    f["zap_after"] = zap(za)
    za_ = f["zap_after"]
    f["zap_version"] = za_["version"]
    for tag, z in (("b", f["zap_before"]), ("a", za_)):
        for k, v in z["by_risk"].items():
            f[f"zap_{tag}_{k.lower()}"] = v
        f[f"zap_{tag}_requests"] = z["requests"]
    f["zap_a_429"] = za_["status_codes"].get("429", 0)
    f["zap_auth_ratio"] = round(100 * (1 - za_["status_codes"].get("401", 0) / max(1, za_["requests"])), 1)

    o = json.loads((ob / "observe.json").read_text())
    f["obs_api"], f["obs_pages"] = len(o["api_calls"]), len(o["pages"])
    f["obs_external"], f["obs_csp"] = len(o["browser_external_requests"]), len(o["csp_console_violations"])
    f["obs_rc"] = rd(ob / "observe.rc")
    st_txt = (ob / "strace.txt").read_text()
    data_dir = rd(ob / "data_dir.txt")
    f["beh_exec"] = sorted({m.group(1) for m in re.finditer(r'execve\("([^"]+)".*\) = 0$', st_txt, re.M)}
                           - {".venv/bin/python"})
    f["beh_exec_user_dirs"] = [x for x in f["beh_exec"] if not x.startswith(("/usr/", "/bin/", "/sbin/"))]
    writes = {m.group(1) for m in re.finditer(r'openat\(AT_FDCWD, "([^"]+)", [^)]*O_(?:WRONLY|RDWR|CREAT)[^)]*\) = \d+', st_txt)}
    f["beh_writes_outside"] = sorted(w for w in writes if not w.startswith((data_dir, "/tmp/", "/dev/", "/proc/")))
    conns = re.findall(r'connect\(\d+, \{sa_family=AF_INET6?, sin6?_port=htons\((\d+)\), sin6?_addr=inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"', st_txt)
    f["beh_connects"] = sorted({f"{a}:{p}" for p, a in conns})
    f["beh_connects_external"] = [c for c in f["beh_connects"] if not c.startswith(("127.", "::1"))]
    f["tshark_version"] = "3.6.2"
    f["strace_version"] = "5.16"
    return f


def gate(cond: bool, msg: str) -> None:
    if not cond:
        sys.exit(f"gate failed: {msg} (re-run the scan or update the reviewed triage in assessment.json)")


def check_gates(f: dict, a: dict) -> None:
    tri = a["triage"]
    by = {c["id"]: "PASS" if c["status"] == "FIXED" else c["status"] for c in a["checks"]}  # FIXED = passes after the fix
    gate(not f["dirty"], "scanned tree had uncommitted product changes")
    gate(f["release_changes"] == tri["release_changes_reviewed"],
         f"product files changed since the verified commit {f['release_changes']} != reviewed list (re-run the scans)")
    if by["01"] == "PASS":
        gate(f["bandit_high"] == 0, "Bandit HIGH findings")
        gate(f["bandit_total"] == tri["bandit_total"] and f["bandit_ids"] == tri["bandit_ids"], f"Bandit {f['bandit_total']} {f['bandit_ids']} != triage")
        gate(f["semgrep_total"] == tri["semgrep_total"] and f["semgrep_ids"] == tri["semgrep_ids"] and f["semgrep_errors"] == 0,
             f"Semgrep {f['semgrep_total']} {f['semgrep_ids']} != triage")
    if by["02"] == "PASS":
        gate(f["sca_runtime_vulns"] == 0 and f["sca_dev_vulns"] == 0 and f["sca_runtime_rc"] == "0" and f["sca_dev_rc"] == "0", "pip-audit")
    if by["03"] == "PASS":
        gate(f["gitleaks_history"] == 0 and f["gitleaks_tree"] == 0, "Gitleaks findings beyond the reviewed ignore list")
    # DAST: every High/Medium/Low alert must have a reviewed verdict; a High can only stand as a false positive
    gate(f["zap_after"]["rc"] == "zap rc=0" and f["zap_auth_ratio"] > 90, "ZAP error or unauthenticated scan")
    rev = tri["zap_after_reviewed"]
    for x in f["zap_after"]["alerts"]:
        if x["risk"] in ("High", "Medium", "Low"):
            gate(x["name"] in rev, f"unreviewed ZAP alert: {x['name']} ({x['risk']})")
            gate(x["risk"] != "High" or rev[x["name"]] == "false_positive", f"High ZAP alert not a false positive: {x['name']}")
    if by["04"] == "PASS":
        gate(all(rev[x["name"]] == "false_positive" for x in f["zap_after"]["alerts"] if x["name"] in rev),
             "DAST PASS needs every remaining alert to be a false positive")
    if by["05"] == "PASS":
        gate(f["clamav_infected"] == 0 and f["clamav_rc"] == "0", "ClamAV")
    if by["06"] == "PASS":
        gate(f["obs_external"] == 0 and f["obs_rc"] == "observe rc=0" and not f["beh_connects_external"], "external connections")
    if by["07"] == "PASS":
        gate(not f["beh_exec_user_dirs"] and f["beh_writes_outside"] == tri["writes_outside_reviewed"],
             f"behaviour: exec {f['beh_exec_user_dirs']} writes {f['beh_writes_outside']}")
    if by["09"] == "PASS":
        gate(f["pt_input_failed"] == 0 and f["pt_input_passed"] > 0, "input-validation tests")
    if by["10"] == "PASS":
        gate(f["pt_access_failed"] == 0 and f["pt_access_passed"] > 0, "access-control tests")
    gate(f["pt_backend_failed"] == 0, "backend regression suite")
    gate(f["pt_agent_failed"] == 0 and f["pt_agent_passed"] > 0 and f["pt_agent_skipped"] == 0, "AI Agent Boarding tests (real Lab included)")
    gate(f["live"]["commit"] == f["commit"] and not f["live"]["dirty"], "live provider check is of another commit")
    gate(f["live_failed"] == 0 and {r["provider"] for r in f["live"]["results"]} == {"claude", "codex"}, "live provider check")
    gate(f["obs_csp"] == 0, "CSP violations in the GUI")


def fill(x, f):
    """Format every string of the reviewed text with the facts ({name} placeholders)."""
    if isinstance(x, str):
        return x.format(**{k: (", ".join(map(str, v)) if isinstance(v, list) else v) for k, v in f.items()})
    if isinstance(x, list):
        return [fill(i, f) for i in x]
    if isinstance(x, dict):
        return {k: fill(v, f) for k, v in x.items()}
    return x


STATUS_KO = {"PASS": "정의된 범위에서 검증 기준 충족", "FIXED": "결함을 찾아 고친 뒤 재검증 통과", "FAIL": "검사 기준 미충족", "NOT TESTED": "검사를 수행하지 않음",
             "N/A": "제품에 해당하지 않음(사유 확인)", "BLOCKED": "환경 또는 자원 문제로 검사 불가",
             "RETEST REQUIRED": "수정 후 재검사 필요", "DEFERRED": "향후 검사 예정",
             "MITIGATED": "대체 방어 체계의 효과 검증", "ACCEPTED RISK": "잔여 위험을 평가 후 수용 — PASS 아님"}
STATE_KO = {"fixed": "수정됨", "accepted": "위험 수용", "open": "미해결", "false_positive": "오탐"}


def markdown(d: dict) -> str:
    """docs/SECURITY_AND_TRUST.md: the same record as the screen, in Korean."""
    k = lambda o: o.get("ko", "") if isinstance(o, dict) else (o or "")  # noqa: E731
    cell = lambda x: k(x).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    n = {}
    for c in d["checks"]:
        n[c["status"]] = n.get(c["status"], 0) + 1
    ran = sum(1 for c in d["checks"] if c["status"] not in ("NOT TESTED", "N/A", "BLOCKED", "DEFERRED"))
    open_hi = [f["id"] for f in d["findings"] if f["state"] == "open" and f["severity"] in ("Critical", "High")]
    L = ["# HackNyang FAC Aegis 보안 검증 현황 (Security & Trust)", "",
         "> 이 문서는 `tests/security/build_trust_data.py`가 실제 검사 결과에서 만든 `frontend/data/security-trust.json`을 옮긴 것입니다. "
         "콘솔 **시스템 › 보안 검증** 화면과 로그인 전 `/trust.html`이 같은 데이터를 보여 줍니다. 직접 고치지 말고 검사를 다시 실행해 만드세요.", "",
         "이 기록은 안전을 보장하는 인증이 아닙니다. 무엇을 어떤 도구로 검사했고, 무엇을 고쳤으며, 무엇을 검사하지 못했는지 적은 것입니다.", "",
         "## 요약", "",
         "| 항목 | 값 |", "|---|---|",
         f"| 제품 | {d['product']} {d['version']} |",
         f"| 검증한 커밋 | `{d['commit']}` ({d['commit_date'][:10]}) |",
         f"| 최종 검사 | {d['assessed_at']} |",
         f"| 배포 빌드 | {cell(d['deployment'])} |",
         f"| 공통 검사 실제 실행 | 10개 중 {ran}개 |",
         "| 상태별 개수 | " + ", ".join(f"{s} {v}" for s, v in n.items()) + " |",
         f"| 미해결 중대(Critical/High) 위험 | {', '.join(open_hi) if open_hi else '없음'} |",
         f"| 결과 유효 기간 | 검사일로부터 {d['valid_days']}일 (지나면 화면에 경고) |", "",
         "## 검증 범위", "", k(d["scope"]), "",
         "## 공통 보안 검사 10개 분야", "",
         "| ID | 검사 | 도구 | 결과 | 검증 일자 |", "|---|---|---|---|---|"]
    tools = lambda c: ", ".join(f"{t['name']} {t['version']}".strip() for t in c["tools"])  # noqa: E731
    for c in d["checks"]:
        L.append(f"| {c['id']} | {cell(c['name'])} | {tools(c)} | **{c['status']}** | {c['date']} |")
    L.append("")
    for c in d["checks"]:
        L += [f"### {c['id']} {k(c['name'])} — {c['status']}", ""]
        for key, lab in (("scope", "무엇을 검사했나"), ("result", "실제 결과"), ("found", "발견한 문제"),
                         ("fix", "수정과 재검사"), ("gap", "검사하지 못한 부분")):
            if c.get(key):
                L.append(f"- **{lab}**: {k(c[key])}")
        refs = [f"[{t['name']}]({t['url']})" for t in c["tools"] if t.get("url")]
        if refs:
            L.append("- **도구 공식 문서**: " + ", ".join(refs))
        ev = [f"[{e['label']}](../frontend/{e['url']})" if e.get("url") else f"`{e['label']}`" for e in c.get("evidence", [])]
        if ev:
            L.append("- **공개 증거**: " + ", ".join(ev))
        L.append("")
    for title, key in (("AI 보안 검증", "ai_checks"), ("FAC 특화 검증", "product_checks")):
        L += [f"## {title}", "", "| ID | 검증 | 결과 | 일자 | 내용 |", "|---|---|---|---|---|"]
        for c in d[key]:
            L.append(f"| {c['id']} | {cell(c['name'])} | **{c['status']}** | {c['date'] or '–'} | "
                     + " ".join(filter(None, (cell(c.get(x)) for x in ("result", "found", "fix", "gap")))) + " |")
        L.append("")
    L += ["", "## 발견 사항과 보완 이력", "", "공격 절차, 인증정보, 내부 경로는 싣지 않습니다.", "",
          "| ID | 유형 | 위험도 | 처리 | 위험 | 재검사 | 남은 제한 |", "|---|---|---|---|---|---|---|"]
    for f in d["findings"]:
        st = STATE_KO[f["state"]] + (f" (`{f['fixed_in']}`)" if f.get("fixed_in") else "")
        L.append(f"| {f['id']} | {cell(f['type'])} | {f['severity']} | {st} | {cell(f['risk'])} | {cell(f['retest'])} | {cell(f['residual'])} |")
    L += ["", "## 알려진 한계와 미검증 항목", ""] + [f"- {k(x)}" for x in d["limits"]]
    L += ["", "## 상태 기준", "", "| 상태 | 의미 |", "|---|---|"] + [f"| {s} | {m} |" for s, m in STATUS_KO.items()]
    L += ["", "## 직접 확인하는 방법", "",
          "- 공개 증거: `frontend/data/evidence/` (화면에서는 각 검사를 펼쳐 링크로 열 수 있습니다)",
          "- 무결성: 증거 폴더의 `SHA256SUMS`는 검증 커밋 기준입니다. 설치본은 GitHub Release의 `SHA256SUMS-v<버전>.txt`와 대조하세요: "
          "`tests/security/integrity.sh check SHA256SUMS-v<버전>.txt /opt/fac`",
          "- 검사 다시 실행: `tests/security/run_static.sh`, `run_dast.sh`, `run_observe.sh`, `tests/agent/live_check.py` 다음 `build_trust_data.py` (sudo 불필요, 내부 보고서 참고)", ""]
    return "\n".join(L)


def main() -> None:
    st, prev, za, ob, live = (Path(p) for p in sys.argv[1:6])
    f = facts(st, prev, za, ob, live)
    a = json.loads((ROOT / "tests/security/assessment.json").read_text())
    check_gates(f, a)
    f["valid_days"] = a["valid_days"]
    day = f["date"].replace("-", "") + "-" + f["commit_short"]  # earlier evidence stays published
    ev = ROOT / "frontend/data/evidence" / day
    if ev.exists():
        shutil.rmtree(ev)
    ev.mkdir(parents=True)
    pub = {k: v for k, v in f.items() if not k.startswith("zap_") and k != "live"}
    pub["zap"] = {"version": f["zap_version"], "auth_ratio_pct": f["zap_auth_ratio"],
                  "before": {k: f["zap_before"].get(k) for k in ("by_risk", "requests", "status_codes")},
                  "after": {k: f["zap_after"][k] for k in ("by_risk", "requests", "status_codes")}}
    (ev / "summary.json").write_text(scrub(json.dumps(pub, indent=1, ensure_ascii=False)))
    (ev / "zap-before-alerts.json").write_text(scrub(json.dumps(f["zap_before"]["alerts"], indent=1)))
    (ev / "zap-after-alerts.json").write_text(scrub(json.dumps(f["zap_after"]["alerts"], indent=1)))
    b = json.loads((st / "bandit.json").read_text())["results"]
    (ev / "bandit-findings.json").write_text(scrub(json.dumps(
        [{k: x[k] for k in ("test_id", "issue_severity", "issue_confidence", "filename", "line_number", "issue_text")} for x in b], indent=1)))
    s = json.loads((st / "semgrep.json").read_text())["results"]
    (ev / "semgrep-findings.json").write_text(scrub(json.dumps(
        [{"rule": x["check_id"], "path": x["path"], "line": x["start"]["line"], "severity": x["extra"]["severity"]} for x in s], indent=1)))
    for n in ("runtime", "dev"):
        shutil.copy(st / f"pip-audit-{n}.json", ev / f"pip-audit-{n}.json")
    for n in ("history", "tree"):
        (ev / f"gitleaks-{n}.json").write_text(scrub(rd(st / f"gitleaks-{n}.json", "[]")))
    (ev / "clamscan-summary.txt").write_text(scrub(rd(st / "clamscan.log")) + "\n")
    shutil.copy(st / "SHA256SUMS", ev / "SHA256SUMS")
    (ev / "observe.json").write_text(scrub((ob / "observe.json").read_text()))
    (ev / "behaviour.json").write_text(scrub(json.dumps({k: f[k] for k in f if k.startswith("beh_")}, indent=1)))
    (ev / "ai-live-check.json").write_text(scrub(json.dumps(f["live"], indent=1, ensure_ascii=False)))
    for p in ev.iterdir():  # last line of defence: nothing secret-looking in public evidence
        t = p.read_text()
        gate("fac_session=" not in t and not re.search(r"X-FAC-Session: ?[\w-]{20}", t) and "PRIVATE KEY" not in t and HOME not in t, f"sensitive text in {p.name}")
    base = f"data/evidence/{day}/"
    out = fill({k: v for k, v in a.items() if k not in ("triage", "_doc")}, f)
    out.update(schema=1, product="HackNyang FAC Aegis", version=f["version"], commit=f["commit"], commit_date=f["commit_date"],
               assessed_at=f["assessed_at"], evidence_base=base)
    for c in out["checks"] + out["ai_checks"] + out["product_checks"]:
        for e in c.get("evidence", []):
            if e.get("url") and not e["url"].startswith(("http", "data/")):
                e["url"] = base + e["url"]
    (ROOT / "frontend/data/security-trust.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    (ROOT / "docs/SECURITY_AND_TRUST.md").write_text(markdown(out))
    print(json.dumps({k: pub[k] for k in ("commit", "assessed_at", "bandit_total", "semgrep_total", "gitleaks_history",
                                          "sca_runtime_vulns", "clamav_infected", "obs_external", "pt_backend_passed")}))
    print("statuses:", {c["id"]: c["status"] for c in out["checks"]})


if __name__ == "__main__":
    main()
