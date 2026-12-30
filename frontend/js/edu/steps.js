/* Reusable lab-step primitives. A step is a plain object understood by the
 * Easy Center runner (easy.js):
 *
 *   { title, body, objective?, action: { label, run(k) -> { view, data } }, verify(k, ev) -> { ok, msg, hint },
 *     guess?: { q, options[], answer }, explain?, admin?: { href, label }, interactive?: (k, el) -> node }
 *
 * Every builder below returns such an object, wired to REAL API calls through
 * the lab kit (kit.js). Phase-2 engines (IDS/IPS, DNS filter, WireGuard, QoS,
 * app control) should be taught with endpointStep / configStep / watchStep /
 * compareStep instead of hand-written steps. All strings are {ko, en}. */
import { h } from './dom.js';
import { EDU_TAG } from './kit.js';

export const ok = (msg) => ({ ok: true, msg });
export const no = (msg, hint) => ({ ok: false, msg, hint });
export const has = (hits, rule) => ((hits || {})[rule] || 0) > 0;
/** "Blocked" = the blocking rule counted the packet. A failed connection alone also happens when the server is down. */
export const blocked = (p, rule = 'fac:sys:fwd-default') => !p.ok && has(p.hits, rule);

const needRun = no({ ko: '먼저 버튼을 눌러 실행하세요.', en: 'Run the action first.' });

/* ------------------------------------------------------------ prepare / cleanup */
export const prepStep = {
  title: { ko: '실습 준비 확인', en: 'Get the lab ready' },
  body: {
    ko: '가상 네트워크(fac-lan, fac-wan, fac-dmz, fac-road)와 방화벽 네임스페이스(fac-fw)가 살아 있는지 확인하고, 시작 전 설정을 스냅샷으로 저장한 뒤 실습 기본 규칙을 실습 방화벽에 적용합니다.',
    en: 'Checks that the virtual network (fac-lan, fac-wan, fac-dmz, fac-road) and the firewall namespace (fac-fw) are up, snapshots your current config, then loads the lab baseline rules into the lab firewall.',
  },
  action: {
    label: { ko: '준비하기', en: 'Prepare' },
    async run(k) { const notes = await k.prepare(); return { view: k.view.notes(notes), data: { notes } }; },
  },
  async verify(k) {
    const c = await k.counters();
    return c['fac:sys:fwd-default'] ? ok({ ko: 'fac-fw에 FAC 규칙이 올라가 있습니다.', en: 'FAC rules are loaded in fac-fw.' })
      : no({ ko: 'fac-fw에서 FAC 규칙 테이블을 찾지 못했습니다.', en: 'No FAC table found in fac-fw.' }, { ko: '"준비하기"를 다시 눌러 보세요.', en: 'Press "Prepare" again.' });
  },
};

/** leftovers created by labs: tagged policies/NAT, EDU_* objects */
export function eduLeftovers(cfg) {
  return [
    ...(cfg.policies || []).filter((p) => p.comment === EDU_TAG).map((p) => 'policy ' + p.id),
    ...(cfg.nat || []).filter((n) => n.comment === EDU_TAG).map((n) => 'nat ' + n.id),
    ...(cfg.addresses || []).filter((a) => a.name.startsWith('EDU_')).map((a) => 'address ' + a.name),
    ...(cfg.services || []).filter((a) => a.name.startsWith('EDU_')).map((a) => 'service ' + a.name),
    ...(cfg.routes || []).filter((r) => r.description === EDU_TAG).map((r) => 'route ' + r.destination),
    ...((cfg.app_control || {}).rules || []).filter((r) => r.comment === EDU_TAG).map((r) => 'app rule ' + r.app),
    ...((cfg.wireguard || {}).peers || []).filter((p) => p.name === 'lab-road').map(() => 'vpn peer lab-road'),
  ];
}

export const cleanupStep = {
  title: { ko: '실습 설정 되돌리기', en: 'Put things back' },
  body: {
    ko: '이 실습에서 바꾼 정책·NAT·엔진 설정을 실습 시작 때 저장한 스냅샷으로 되돌리고 다시 적용합니다. 실습이 켠 엔진(Suricata 등)은 원래 상태로 돌아가고, 실습 중 생긴 격리(차단) 항목도 풀립니다. 좋은 관리자는 항상 원상복구까지 확인합니다.',
    en: 'Restores the policies, NAT and engine settings you changed from the snapshot taken at the start, then re-applies them. Engines the lab started (Suricata and friends) go back to their previous state and quarantine entries created during the lab are released. Good admins always verify the rollback too.',
  },
  action: {
    label: { ko: '스냅샷으로 복구', en: 'Restore snapshot' },
    async run(k) { const r = await k.restore(); return { view: k.view.applied(r), data: r }; },
  },
  async verify(k) {
    const left = [...eduLeftovers(await k.config()), ...(k.eng ? await k.eng.leftovers() : [])];
    return !left.length && !k.hasSnapshot() ? ok({ ko: '실습용 변경이 모두 정리되었습니다.', en: 'All lab-only changes are gone.' })
      : no({ ko: '실습용 변경이 아직 남아 있습니다: ' + left.join(', '), en: 'Lab-only changes are still present: ' + left.join(', ') }, { ko: '"스냅샷으로 복구"를 눌러 주세요.', en: 'Press "Restore snapshot".' });
  },
};

/* ------------------------------------------------------------ traffic */
/** classic L3/L4 probe (icmp/tcp/udp) */
export function probeStep({ title, body, label, src, proto, dst, port, expect, verify, explain, guess, objective }) {
  return toolStep({ title, body, label: label || { ko: '진짜 패킷 보내기', en: 'Send a real packet' }, tool: proto === 'icmp' ? 'ping' : proto, args: { src, dst, port }, expect, verify, explain, guess, objective });
}

/** any lab traffic tool: tool = ping|tcp|udp|http|dns|tls|bulk; args = object or (k) => object */
export function toolStep({ title, body, label, tool, args, expect, verify, explain, guess, objective, admin }) {
  return {
    title, body, guess, explain, objective, admin,
    action: {
      label: label || { ko: '보내기', en: 'Send' },
      async run(k) {
        const a = typeof args === 'function' ? args(k) : args;
        const p = await k.run(tool, a);
        k.vars.last = p;
        return { view: k.view.result(p), data: p };
      },
    },
    async verify(k, ev) {
      const p = ev && ev.data;
      if (!p) return needRun;
      if (verify) return verify(p, k);
      return (expect ? p.ok : blocked(p)) ? ok({ ko: expect ? '예상대로 통과했습니다.' : '예상대로 차단되었습니다.', en: expect ? 'Allowed, as expected.' : 'Blocked, as expected.' })
        : no({ ko: expect ? '통과해야 하는데 실패했습니다.' : p.ok ? '차단되어야 하는데 통과했습니다.' : '실패했지만 방화벽이 막은 기록(fac:sys:fwd-default)이 없습니다. 서버가 응답하지 않은 것일 수 있습니다.', en: expect ? 'Expected to pass, but it failed.' : p.ok ? 'Expected a block, but it passed.' : 'It failed, but no firewall rule (fac:sys:fwd-default) blocked it. The server may not be answering.' },
          { ko: '1단계 "준비하기"를 다시 실행해 규칙을 적용했는지 확인하세요.', en: 'Re-run step 1 "Prepare" to make sure the rules are loaded.' });
    },
  };
}

/* ------------------------------------------------------------ config */
/**
 * change(k.cfg, k) edits the candidate config; then (apply !== false) it is applied
 * to the lab. show(k) may return a view (default: compiled lines matching `highlight`).
 */
export function configStep({ title, body, label, change, apply = true, highlight, show, verify, explain, admin, objective, guess }) {
  return {
    title, body, explain, admin, objective, guess,
    action: {
      label,
      async run(k) {
        await change(k.cfg, k);
        const r = apply ? await k.apply() : null;
        let view = null;
        if (show) view = await show(k, r);
        else if (highlight) {
          const c = await k.compile();
          const re = highlight instanceof RegExp ? highlight : new RegExp(highlight);
          view = k.view.rules(c.script.split('\n').filter((l) => re.test(l) || /chain (forward|prerouting|postrouting)/.test(l)).join('\n'), (l) => re.test(l));
        }
        return { view: h('div.edu-stack', r ? k.view.applied(r) : null, view), data: r };
      },
    },
    async verify(k, ev) {
      if (!ev) return needRun;
      return verify ? verify(k, ev) : ok({ ko: '적용되었습니다.', en: 'Applied.' });
    },
  };
}

/**
 * Generic endpoint step for engines added later (phase 2):
 *   endpointStep({ method: 'POST', path: '/ids/rules', body: {...} | (k) => ({...}), show(k, data), verify(k, data) })
 * The CLI panel automatically shows every command the backend ran meanwhile.
 */
export function endpointStep({ title, body, label, method = 'GET', path, payload, show, verify, explain, admin, objective, guess }) {
  return {
    title, body, explain, admin, objective, guess,
    action: {
      label: label || { ko: '실행', en: 'Run' },
      async run(k) {
        const p = typeof path === 'function' ? path(k) : path;
        const b = typeof payload === 'function' ? payload(k) : payload;
        const data = await k.endpoint(method, p, b);
        return { view: show ? await show(k, data) : k.view.json(data), data };
      },
    },
    async verify(k, ev) { if (!ev) return needRun; return verify ? verify(k, ev.data) : ok({ ko: '응답을 받았습니다.', en: 'Got a response.' }); },
  };
}

/** run the simulator (prediction) for a packet */
export function simStep({ title, body, label, packet, verify, explain, guess, objective }) {
  return {
    title, body, explain, guess, objective,
    action: {
      label: label || { ko: '시뮬레이션', en: 'Simulate' },
      async run(k) { const r = await k.simulate(typeof packet === 'function' ? packet(k) : packet); k.vars.sim = r; return { view: h('div.edu-stack', k.view.sim(r), k.view.evaluated(r)), data: r }; },
    },
    async verify(k, ev) { if (!ev) return needRun; return verify(ev.data, k); },
  };
}

/** watch counters while something runs (e.g. a bulk download) */
export function watchStep({ title, body, label, keys, during, seconds = 3, verify, explain, objective, guess }) {
  return {
    title, body, explain, objective, guess,
    action: {
      label,
      async run(k) {
        const live = h('div.edu-live-counters', keys.map((key) => h('span.edu-chip.is-info', h('code', key), h('b', { dataset: { key } }, '…'))));
        const { series, result } = await k.watchCounters(keys, { seconds, during: during ? () => during(k) : null });
        const views = [live, ...keys.map((key) => k.view.series(series, key))];
        keys.forEach((key) => { const b = live.querySelector(`[data-key="${key}"]`); if (b) b.textContent = `Δ ${series[series.length - 1][key] - series[0][key]}`; });
        if (result && result.tool) views.push(k.view.result(result));
        return { view: h('div.edu-stack', views), data: { series, result } };
      },
    },
    async verify(k, ev) { if (!ev) return needRun; return verify(ev.data, k); },
  };
}

/** before/after comparison of values remembered in k.vars by earlier steps */
export function compareStep({ title, body, label, rows, verify, explain, objective }) {
  return {
    title, body, explain, objective,
    action: {
      label: label || { ko: '전후 비교', en: 'Compare' },
      async run(k) { const r = await rows(k); return { view: k.view.compare(r), data: r }; },
    },
    async verify(k, ev) { if (!ev) return needRun; return verify ? verify(ev.data, k) : ok({ ko: '비교 완료', en: 'Compared' }); },
  };
}

/** a step that only shows information (e.g. compiled ruleset, sessions, logs) */
export function showStep({ title, body, label, show, verify, explain, admin, objective, guess }) {
  return {
    title, body, explain, admin, objective, guess,
    action: { label, async run(k) { const { view, data } = await show(k); return { view, data }; } },
    async verify(k, ev) { if (!ev) return needRun; return verify(ev.data, k); },
  };
}
