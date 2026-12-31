# CLAUDE.md — HackNyang FAC

Guidance for Claude Code working in this repository. Reply to the owner in **Korean**.

## What this is
HackNyang **FAC (Firewall Administration Center)**: an independent Linux NGFW manager (nftables, conntrack, iproute2, tc, tcpdump; optional Suricata/dnsmasq/WireGuard) **and** a hands-on network-security education app (Easy Center labs, Learning Center lessons). Target runtime: Ubuntu 24.04 VMware VM. Product name: **HackNyang FAC Aegis (이지스)**. Brand: the mascot is the home-page card `docs/brand/aegis-card.webp`; `scripts/brand_crop.py` makes `frontend/img/aegis-*.png` from it (never redrawn, see `docs/brand/PROVENANCE.md`), UI accent Firewall Orange `#E87532`. Never copy names/looks of FortiGate, Sophos, pfSense, OPNsense, Arista/Untangle, ntopng — concepts only.

Read first: `PROJECT_STATUS.md` (what works / what's missing / VMware checklist), `docs/REQUIREMENTS.md` (IDs like NET-08, SEC-04), `docs/ARCHITECTURE.md`.

## Commands
```bash
sudo ./run.sh --dev            # dev server http://127.0.0.1:8080, FAC_AUTH=off, data ./data, auto-reload
sudo ./run.sh --test           # all tests (root → kernel/netns integration tests run too)
sudo python3 -m pytest tests/backend -q          # backend only (~10 s)
sudo python3 -m pytest tests/backend/test_lab_integration.py -q   # real kernel
python3 -m pytest tests/e2e -q                   # Playwright GUI/edu (needs chrome/chromium)
FAC_EDU_LAB=1 python3 -m pytest tests/e2e/test_edu_smoke.py -q   # + an edu lab against the real Lab
FAC_EDU_LAB=1 python3 -m pytest tests/e2e/test_edu_labs.py tests/e2e/test_edu_seclabs.py -q  # all Easy labs incl. engine labs (~5 min)
FAC_LAB_PREFIX=t1 sudo python3 -m pytest ...     # own Lab namespaces (fac-fw -> t1-fw) when several test runs share a machine
tests/agent/run_rootless.sh tests/backend/test_agent.py tests/backend/test_agent_security.py -q   # real Lab without sudo (unprivileged namespace)
.venv/bin/python tests/agent/live_check.py <out.json>            # real Claude Code + Codex: attack, failure, recovery (uses the logged-in accounts)
FAC_RUN=tests/rule_model.py tests/agent/run_rootless.sh --minutes 50 --seed 1 --out broken   # try to break the rules of docs/RULES.md (before a release)
FAC_RUN=tests/truth/grade.py tests/agent/run_rootless.sh --cases 250 --packets 40 --seed 1 --out score.json   # answer sheet vs simulator vs kernel; attacks: tests/truth/attacks.py
FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh check 05   # run the stored examples of a course unit again (build = store them)
FAC_RUN=tests/bench/bench.py tests/agent/run_rootless.sh --rounds 7 --out bench.json before=../old after=.   # two versions in turns
gh workflow run machine.yml            # throw-away Ubuntu 22.04 and 24.04: install, HOST apply, rollback, kill, upgrade, uninstall, tests, score, bench
sudo ./run.sh --doctor [--json] [--lang en]     # environment/engine capability check
```
Playwright uses system Chrome: `p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])` in the e2e tests; on the VM install `chromium` or run `python -m playwright install chromium` and adjust if needed.

## Safety rules (important)
- **Never apply to target `host` while developing on a machine you are connected to** unless the owner asks; use target `lab` (namespace `fac-fw`). A host apply without Confirm auto-rolls back after `settings.confirm_timeout_sec` (default 60 s).
- Emergency: `sudo nft delete table inet fac`.
- FAC owns only `table inet fac`. Do not add `flush ruleset` or touch other tables.
- All external commands go through `backend/fac/engine/runner.py:run` with argv lists (no shell). Validate every user string that reaches a command (see regexes in `models.py`, `capture.py`).
- Tests always use their own Lab prefix (`fact` unless `FAC_LAB_PREFIX` is set; `tests/conftest.py`).
- Lab namespaces are machine-global: only one FAC server should manage the Lab at a time. Tests create and destroy their own Lab.

- Never run `tests/machine/check.py` on a machine that is kept: it installs FAC and replaces the firewall of that machine.

## Code map
- `docs/RULES.md` – what the words of a policy mean and what FAC promises. `tests/truth/oracle.py` is the answer sheet written from it: it must never import FAC. Changing a meaning = the document, the oracle and the tests together. A story that broke a rule goes shortened into `tests/stories/`.
- `backend/fac/engine/live.py` – does the kernel hold the configuration (loaded into an empty namespace, both listings compared). Every place that changes the table calls `live.forget()`.
- `backend/fac/models.py` – `FacConfig` (pydantic). Cross-reference validation in `FacConfig._refs`. Add new config fields here first.
- `backend/fac/compiler/nft.py` – config → nft script. Rule comments `fac:pol:<id>`, `fac:nat:<id>`, `fac:sys:<name>`, `fac:log:<id>` are an API: counters, the GUI and edu labs key on them. Changing them requires updating `frontend/js/edu/content/labs.js`, `frontend/js/edu/kit.js` and tests.
- `backend/fac/compiler/fragments/*.py` – nft fragment providers (`fragment(cfg)` → sets/chains/hooks) for ips, appctl, dns, qos. Comment kinds also `fac:ips|app|dns:<id>`.
- `backend/fac/engine/apply.py` – `ApplyManager` + `Applier` plugins (validate → snapshot → apply → confirm/auto-rollback, +60 s extend). Appliers in `backend/fac/appliers/` are auto-discovered, ordered: network 40, nftables 50, forwarding 51, vpn/appctl 55, dns/ips 60, qos 70. A new engine = one applier file.
- Engines: `engine/suricata.py` + `ids.py` (EVE poller, active response `fac_block4/6`), `appctl.py`, `dnsfilter.py` (dnsmasq), `vpn.py` (WireGuard, kernel or wireguard-go), `qos.py` (tc HTB/IFB), `network.py` (iproute2 diff + verify), `analytics.py` (SQLite sampler) + `report.py`. Background processes go through `engine/procs.py`.
- Active response (`engine/ids.py:decide_block`): an alert only repeats what a packet said. Block only what `Evidence` (conntrack, the log of FAC's own resolver) confirms; otherwise cut the pair client/server (`fac_cut4/6`, `app_<id>_c4/6`). `BlockManager.resync` aligns list and kernel after every apply and restore.
- `appliers/forwarding.py` (51) switches IP forwarding on after the ruleset is loaded; `install.sh` never does.
- `backend/fac/api/*.py` – feature routers, auto-registered (optional `setup(app)`); shared deps in `deps.py` (`current_user`, `ctx`).
- `backend/fac/agent/` – AI Agent Boarding (Lab only): `session.py` (Manager: session, proposals, stops, Mission 01), `tools.py` (the 12 tools), `providers.py` (Claude Code / Codex CLI, account switch `FAC_AGENT_USER`), `mcp_server.py` (fac-mcp stdio adapter); routes in `api/agent.py`. Read `docs/AI_AGENT_BOARDING.md` first. Never give a tool a target argument or expose the candidate config.
- `backend/fac/doctor.py` – `run.sh --doctor`.
- `docs/dev-notes/{security-engines,network-engines,ui,edu,qa}.md` – detailed design/verification notes per area (read before changing that area).
- `backend/fac/store.py` – candidate/running/revisions/audit, all bounded. `DRAFT`: requests with `X-FAC-Draft: edu` read and write the practice draft (`candidate-edu.json`), never the admin candidate; the Lab labs use `eduApi` (`frontend/js/api.js`).
- Failed restore = lockdown (`compiler/nft.py:compile_lockdown`, marker rule `fac:sys:lockdown`, `deploy/fac-lockdown.service` at boot). `ApplyManager.alerts` feed the banner; `restore_confirmed` is the retry.
- Session: header `X-FAC-Session` from the login answer (no cookie); tests use `conftest.login`. Downloads go through `api.download`/`api.blob`.
- `backend/fac/engine/system.py` – live readers; parsers are pure `parse_*` functions with unit tests.
- `backend/fac/engine/simulator.py` – must stay consistent with the compiler; `test_simulator_agrees_with_kernel` guards this.
- `backend/fac/engine/lab.py`, `lab_agent.py` – Practice Lab (fw ifaces deliberately named ens33/34/35; internet sites 203.0.113.60–66, lab DNS 203.0.113.50, VPN road user `fac-road`). Use `runner.labns(name)` for namespace names (honors `FAC_LAB_PREFIX`).
- `backend/fac/app.py` – REST API (`create_app` factory; run with `uvicorn --factory fac.app:create_app`). Request models live at module level (needed because of `from __future__ import annotations`).
- `frontend/hn/` – HackNyang Shared Foundation 1.3.0, vendored, never edited (hash lock). The frame (menu, top bar, four looks Classic/Ember/Arena/Dense x light/dark; Classic is the default) is `HN.createShell` in `js/app.js`; FAC's variables are aliases of `--hn-*` in `css/fac-hsf.css`; brand slots in `css/fac.brand.css`; FAC's own parts in the Arena and Dense looks in `css/skins/arena.css` and `dense.css` (fetched only when chosen, every rule starts with `:root[data-skin="…"]`). Page timers: `ctx.every` (HSF `every`); what a page registers after it was left (`ctx.every`, `ctx.onCleanup`) ends at once (`keep` in `route()`); `api.get` lets a page run at most four reads at once and all pages five; `urgent` reads (apply status, login, configuration) do not wait. Read `docs/dev-notes/ui.md` "HackNyang Shared Foundation" first.
- `frontend/` – no build step, no CDN. `js/core.js` (h, t, registerStrings, toast, navigate, theme), `js/state.js`, `js/components/*`, `js/pages/*`, `js/edu/*` (education; depends only on the `ctx` object). Strings: every UI string in ko and en.
- `frontend/js/edu/content/references.json` is generated: `cd frontend/js/edu/content && node export-references.mjs` (test_content checks freshness).

## Conventions
- Python 3.10+ (Ubuntu 22.04 verified; avoid 3.11+ only APIs such as tomllib, datetime.UTC, StrEnum, ExceptionGroup), type hints, small pure functions for anything parseable; tests next to features in `tests/backend/`.
- New engine feature checklist: model field → generator/compiler (pure) → unit test → engine apply via runner (+ rollback story) → API endpoint → GUI page (ko/en) → Learning/Easy content if educational → docs (REQUIREMENTS status, PROJECT_STATUS, CHANGELOG, REFERENCE_MAPPING with official URL).
- Cite official documentation (nftables wiki, man7/manpages.ubuntu.com, docs.suricata.io, kernel docs) for any engine behavior; record in `docs/REFERENCE_MAPPING.md`.
- Keep architecture flat: no DB/daemon/queue unless clearly needed.

## Next priorities (from PROJECT_STATUS)
1. v0.7.0 (2026-12-31; the Firewall Academy, 19 course units: an exception the owner decided after feature development was closed; engine behaviour as in v0.6.0; read `docs/dev-notes/edu.md` section 0 before touching it) follows v0.6.0 (2026-12-27; no new feature: policy = kernel, graded, broken on purpose, checked on throw-away Ubuntu machines) follows v0.5.1 (mascot), v0.5.0 (2026-12-25; HSF 1.3.0, four looks; only screen files changed since v0.4.5) and v0.4.5 (2026-12-23, 51 weaknesses of a full security audit fixed). Feature development is closed, read `NEXT.md` and `docs/TO_VERIFY.md` first. Every audit is recorded in `docs/security/` for the students who read this repository: when, with which tool, what was wrong, why, how it was fixed, in the version that fixes it. Never write down a weakness that is still open, or steps that repeat an attack (`SECURITY.md`). v0.3.0 (tag) is the baseline before AI Agent Boarding and builds on v0.2.1, verified on a VMware Ubuntu 22.04 VM (PROJECT_STATUS §0/§8): kernel features, inline IPS + ET Open, QoS, VLAN, 10k sessions in the Lab. Still open (need extra vNICs, a client VM or a reboot, so the owner runs them): V3/V4 host apply on VMware and after a reboot (`tests/vmware/verify_host_rollback.py`, disposable VM only; without a reboot it passes on GitHub's machines), V5–V8, V18, V19, V20 real client, V23.
2. The VM has only `ens32` (management): never apply to target host from automation.
3. Role separation (SYS-05 admin/learner), HA/config sync remain out of scope so far.
4. Packaging: .deb / OVA for classroom distribution.

---

제품: FAC / 방화벽 네트워크 침입탐지 AI에이전트 교육 / 웹, root 권한
현황: NEXT.md

## 시작할 때

1. `git gate start`를 돌리고 나온 한 장을 읽는다. 앞서 만든 제품들이 덴 일이다. 없다고 나오면 그대로 일한다. `gate`를 모른다고 나오면 새로 받은 폴더다. 한 번만 `git -c alias.gate='!sh memory/gate.sh' gate start`로 시작한다.
2. 현황 글을 읽고 `git log -3`과 맞춰 본다. 다르면 실제가 맞다. 적힌 할 일은 참고이고, 시킨 일만 한다.

## 끝날 때

1. 현황 글을 새로 쓴다. `memory/STATUS.md`라면 30줄 안.
2. 발행한다면 보안 점검부터 한다. `git gate review`를 치면 이번에 볼 곳이 나온다(처음은 저장소 전체, 그다음은 지난 점검 뒤에 바뀐 곳). 찾은 것을 고치고, 고친 곳을 다시 본다.
   - 브랜치에서 일하면 main에 합치기 전에 `/security-review`를 써도 된다.
   - main에 바로 올렸으면 `/security-review`는 볼 것이 없어 0개로 끝난다. 위에서 나온 말로 시킨다.
3. `memory/LOG.md` 맨 위에 그 버전의 세 줄을 쓰고, 코드를 커밋한 다음 아래 둘을 돌린다. 시험 줄과 점검 줄은 이 명령만 적는다.
   - `git gate test 시험명령`
   - `git gate review 바뀐곳 3 1 /security-review` (바뀐곳이나 전체, 찾은 수, 남은 수, 무엇으로). 문서만 고친 것처럼 아주 작은 버전은 `review 건너뜀 까닭`. 안 했으면 했다고 적지 않는다.
4. 커밋하고 태그를 `git push origin v0.1.0`으로 올린 뒤 Release를 만든다. 세 줄, 시험, 점검 가운데 없는 것이 있으면 push가 막힌다. 막히면 나온 까닭대로 고치고 `git tag -d v0.1.0`으로 태그를 지운 뒤 다시 붙인다. `--no-verify`로 건너뛰거나 `gh release create`로 태그를 만들지 않는다.

## 적는 곳

- 이 저장소는 공개다. **안 고친 약점, 집과 VM의 주소, 계정**은 `memory/private/`에만 적는다. Git에 올라가지 않는다. 남은 약점은 점검 줄에 수만 적는다. 고친 약점은 숨기지 않고 LOG와 개발 기록에 적는다.
- 한 장에 나온 글을 공개 파일에 옮기지 않는다.
- 전에 정한 것은 `grep -n 낱말 memory/LOG.md`로 찾는다. 통째로 읽지 않는다.
