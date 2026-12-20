// Packet flow simulator v2: predict with POST /api/simulate, then (Practice Lab) send the same packet
// for real with POST /api/lab/probe and overlay the kernel rule hits + conntrack tuple on the prediction.
import { h, t, registerStrings, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, btn, callout, cliBox, errMsg } from '../components/ui.js';
import { field, input, select, toggle } from '../components/form.js';
import { createPipeline } from '../components/pipeline.js';
import { getConfig, tq } from '../state.js';
import { zoneModel } from '../components/netmodel.js';

registerStrings('ko', {
  'sim.desc': '패킷 하나가 방화벽을 지나는 과정을 예측하고, 실습 랩에서는 같은 패킷을 실제로 보내 커널 결과와 비교합니다.',
  'sim.packet': '패킷', 'sim.inIf': '들어오는 인터페이스', 'sim.sport': '출발 포트', 'sim.dport': '목적 포트', 'sim.useRunning': '실행 중인 구성으로 계산', 'sim.run': '예측 실행',
  'sim.real': '실제 패킷 보내기', 'sim.realHint': '실습 랩 대상에서만 실제 패킷을 보낼 수 있습니다.', 'sim.fromHost': '실제 패킷을 보낼 랩 호스트', 'sim.custom': '직접 입력',
  'sim.presets': '예시', 'sim.pipeline': '처리 파이프라인', 'sim.pipelineSub': '단계를 누르면 상세가 바뀝니다',
  'sim.cli': '예측과 실측이 다르면 무엇이 원인일까요? 러닝 센터의 "첫 일치 우선" 레슨에서 이유를 확인하세요.',
  'sim.notEval': '이 예측은 정책과 NAT만 계산합니다. 켜져 있는 다음 기능은 계산하지 않아서 실제 결과가 다를 수 있습니다: {list}',
  'sim.ne.app_control': '앱 제어', 'sim.ne.dns_filter': 'DNS 필터', 'sim.ne.quarantine': '자동 격리', 'sim.ne.inline_ips': '인라인 IPS',
  'sim.realSent': '실제 패킷을 보냈습니다: {s}', 'sim.noRealSrc': '출발지 IP가 랩 호스트와 일치하지 않아 {h}에서 보냅니다.',
});
registerStrings('en', {
  'sim.desc': 'Predict how one packet crosses the firewall; in the Practice Lab, send the same packet for real and compare with the kernel.',
  'sim.packet': 'Packet', 'sim.inIf': 'Inbound interface', 'sim.sport': 'Source port', 'sim.dport': 'Destination port', 'sim.useRunning': 'Use the running configuration', 'sim.run': 'Predict',
  'sim.real': 'Send real packet', 'sim.realHint': 'Real packets can be sent only when the target is the Practice Lab.', 'sim.fromHost': 'Lab host for the real packet', 'sim.custom': 'custom',
  'sim.presets': 'Examples', 'sim.pipeline': 'Processing pipeline', 'sim.pipelineSub': 'click a stage for details',
  'sim.cli': 'When prediction and kernel disagree, why? The "first match wins" lesson in the Learning Center explains.',
  'sim.notEval': 'This prediction covers policies and NAT only. These enabled features are not evaluated and can change the real result: {list}',
  'sim.ne.app_control': 'application control', 'sim.ne.dns_filter': 'DNS filter', 'sim.ne.quarantine': 'automatic quarantine', 'sim.ne.inline_ips': 'inline IPS',
  'sim.realSent': 'Real packet sent: {s}', 'sim.noRealSrc': 'The source IP is not a lab host, so the packet is sent from {h}.',
});

export async function renderSimulator(el, ctx) {
  const tg = target.get();
  el.append(pageHead(t('page.simulator'), t('sim.desc')));
  const cfg = await getConfig();
  let ifaces = [];
  try { ifaces = (await api.get('/interfaces' + tq())).map((i) => i.name).filter((n) => n !== 'lo'); } catch { /* fall back to config */ }
  let lab = null;
  try { lab = await api.get('/lab'); } catch { /* optional */ }
  const labOn = tg === 'lab' && lab?.up;
  const hosts = labOn ? lab.topology.nodes.filter((n) => ['wan', 'lan', 'dmz'].includes(n.role)) : [];
  const fwIfs = labOn ? lab.topology.nodes.find((n) => n.role === 'firewall').interfaces : [];
  const ifOfHost = (id) => fwIfs.find((i) => i.peer === id)?.name;
  const zoneIfs = cfg.zones.flatMap((z) => z.interfaces.map((i) => [i, z.name]));
  const allIfs = [...new Set([...zoneIfs.map((x) => x[0]), ...ifaces])];
  const zoneOf = Object.fromEntries(zoneIfs);
  const c = {
    src: input('203.0.113.50', { class: 'input mono' }), dst: input('203.0.113.1', { class: 'input mono' }),
    proto: select(['tcp', 'udp', 'icmp'], 'tcp'), sport: input(40000, { type: 'number', min: 1, max: 65535 }), dport: input(80, { type: 'number', min: 1, max: 65535 }),
    in_if: select(allIfs.map((i) => [i, zoneOf[i] ? `${i} (${zoneOf[i]})` : i]), allIfs.includes('ens33') ? 'ens33' : allIfs[0]),
    use_running: toggle(t('sim.useRunning'), false),
    host: select([['', t('sim.custom')], ...hosts.map((n) => [n.id, `${n.label} · ${n.ip}`])], labOn ? 'fac-wan' : '', { disabled: !labOn }),
  };
  c.host.addEventListener('change', () => {
    const n = hosts.find((x) => x.id === c.host.value);
    if (n) { c.src.value = n.ip; const i = ifOfHost(n.id); if (i && allIfs.includes(i)) c.in_if.value = i; }
  });
  const qp = ctx.query || new URLSearchParams();
  if (qp.get('src')) {
    c.src.value = qp.get('src'); c.dst.value = qp.get('dst') || c.dst.value; c.proto.value = qp.get('proto') || 'tcp'; c.dport.value = qp.get('dport') || '';
    const zm = zoneModel(cfg, ifaces.map((n) => ({ name: n, addresses: [] })).length ? await api.get('/interfaces' + tq()).catch(() => []) : [], lab);
    const inIf = zm.ifOfIp(c.src.value) || zm.wan?.interfaces?.[0];
    if (inIf && allIfs.includes(inIf)) c.in_if.value = inIf;
    const hn = hosts.find((n) => n.ip === c.src.value); c.host.value = hn ? hn.id : '';
  }
  const presets = [
    ['Internet → Web (DNAT)', 'fac-wan', '203.0.113.50', '203.0.113.1', 'tcp', 80, 'ens33'],
    ['LAN → Internet HTTP', 'fac-lan', '192.168.10.10', '203.0.113.60', 'tcp', 80, 'ens34'],
    ['DMZ → LAN SSH', 'fac-dmz', '172.16.10.10', '192.168.10.10', 'tcp', 22, 'ens35'],
    ['LAN → DMZ 8080', 'fac-lan', '192.168.10.10', '172.16.10.10', 'tcp', 8080, 'ens34'],
    ['LAN → DNS', 'fac-lan', '192.168.10.10', '203.0.113.50', 'udp', 53, 'ens34'],
  ];
  const pipe = createPipeline({ policies: cfg.policies });
  ctx.onCleanup(() => pipe.destroy());
  const cli = h('div');
  const limits = h('div', { role: 'status' });

  const body = () => ({ src: c.src.getValue(), dst: c.dst.getValue(), proto: c.proto.getValue(), sport: c.sport.getValue() || 40000,
    dport: c.proto.getValue() === 'icmp' ? null : c.dport.getValue(), in_if: c.in_if.getValue(), target: tg, use_running: c.use_running.getValue() });
  async function predict() {
    let r;
    try { r = await api.post('/simulate', body()); } catch (e) { toast(errMsg(e), 'error'); return null; }
    pipe.setResult(r);
    limits.replaceChildren(r.not_evaluated?.length ? callout('warn', 'alert', h('p', t('sim.notEval', { list: r.not_evaluated.map((x) => t('sim.ne.' + x)).join(', ') }))) : '');
    return r;
  }
  async function real() {
    let hostId = c.host.value || hosts.find((n) => n.ip === c.src.getValue())?.id;
    if (!hostId) { hostId = 'fac-lan'; toast(t('sim.noRealSrc', { h: hostId }), 'warn'); }
    const n = hosts.find((x) => x.id === hostId);
    if (n) { c.src.value = n.ip; const i = ifOfHost(n.id); if (i && allIfs.includes(i)) c.in_if.value = i; }
    const sim = await predict();
    if (!sim) return;
    const pb = { src: hostId, proto: c.proto.getValue(), dst: c.dst.getValue(), port: c.proto.getValue() === 'icmp' ? null : c.dport.getValue() };
    const p = await api.post('/lab/probe', pb);
    await new Promise((res) => setTimeout(res, window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 3400));
    if (!ctx.isCurrent()) return;
    pipe.overlay(p);
    cli.replaceChildren(cliBox([p.command, 'ip netns exec fac-fw nft list table inet fac', 'ip netns exec fac-fw conntrack -L -o extended'].filter(Boolean), { open: false }));
  }

  const runB = btn(t('sim.run'), { kind: labOn ? null : 'primary', icon: 'play', onclick: predict, attrs: { 'data-testid': 'sim-run' } });
  const realB = btn(t('sim.real'), { kind: 'primary', icon: 'bolt', onclick: real, disabled: !labOn, title: labOn ? null : t('sim.realHint'), attrs: { 'data-testid': 'sim-real' } });
  const form = h('div.stack', { style: { gap: '12px' } },
    h('div.row.wrap', h('span.faint', { style: { fontSize: '12px' } }, t('sim.presets')), presets.map(([l, hid, s, d, p, dp, i]) => h('button.btn.sm', { type: 'button', onclick: () => {
      c.src.value = s; c.dst.value = d; c.proto.value = p; c.dport.value = dp; if (allIfs.includes(i)) c.in_if.value = i; if (labOn) c.host.value = hid; predict();
    } }, l))),
    h('div.sim-grid',
      field(t('sim.fromHost'), c.host), field(t('common.source'), c.src), field(t('common.destination'), c.dst), field(t('common.protocol'), c.proto),
      field(t('sim.sport'), c.sport), field(t('sim.dport'), c.dport), field(t('sim.inIf'), c.in_if)),
    h('div.row.wrap', c.use_running, h('span.grow'), !labOn ? h('span.faint', { style: { fontSize: '12px' } }, t('sim.realHint')) : null, runB, realB));
  el.append(h('div.stack', { style: { gap: '14px' } },
    panel(t('sim.packet'), form),
    limits,
    scope(t('sim.pipeline'), pipe.el, { sub: t('sim.pipelineSub') }),
    cli,
    callout('', 'learn', h('p', t('sim.cli'), ' ', h('a', { href: '#/learn' }, t('page.learn'))))));
  predict();
}
