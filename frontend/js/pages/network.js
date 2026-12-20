// Network: interfaces (live + managed), zones, routes (live + static), topology, practice lab.
import { h, t, registerStrings, toast, navigate } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, chip, tags, fmtBytes, fmtNum, fmtBps, errorState, empty, btn, cliBox, callout, codeBlock, errMsg, loading } from '../components/ui.js';
import { mountLiveTopology, createTopology } from '../components/topology.js';
import { heatmap, sparkline } from '../components/charts.js';
import { live } from '../components/live.js';
import { aggregatePairs } from '../components/netmodel.js';
import { natViz, tupleViz } from '../components/natviz.js';
import { dataTable } from '../components/table.js';
import { crudSection } from '../components/crud.js';
import { field, input, select, toggle, listInput, multiSelect } from '../components/form.js';
import { getConfig, tq, onConfig } from '../state.js';
import { netPlanPanel } from '../components/netplan.js';
import { confirmDialog } from '../components/overlay.js';

registerStrings('ko', {
  'if.desc': '커널에서 실시간으로 읽은 인터페이스와, FAC가 관리하는 주소·VLAN 설정입니다.',
  'if.live': '실시간 인터페이스', 'if.liveSub': 'ip -j addr show', 'if.managed': '관리 대상 인터페이스 설정', 'if.managedSub': 'iproute2로 적용(네트워크 적용)',
  'if.state': '링크', 'if.kind': '종류', 'if.mac': 'MAC', 'if.addresses': '주소', 'if.zone': '존', 'if.rx': '수신', 'if.tx': '송신', 'if.errors': '오류/드롭',
  'if.add': '인터페이스 설정 추가', 'if.vlanParent': 'VLAN 부모 인터페이스', 'if.vlanId': 'VLAN ID', 'if.mtu': 'MTU', 'if.addrHint': 'CIDR 형식, 한 줄에 하나 (예: 192.168.10.1/24)',
  'if.vlanHint': 'VLAN 하위 인터페이스를 만들려면 부모와 ID를 모두 입력하세요 (예: ens34 + 20 → 이름 ens34.20).',
  'if.noManaged': '관리 중인 인터페이스 설정이 없습니다',
  'if.noManagedText': '주소나 VLAN을 FAC로 관리하려면 추가하세요. 없으면 OS 설정을 그대로 사용합니다.',
  'zone.desc': '존은 인터페이스를 묶은 보안 영역입니다. 정책은 "어느 존에서 어느 존으로"를 기준으로 작성합니다.',
  'zone.ifMissing': '대상에 없음', 'zone.ifMissingHint': '현재 적용 대상에 이 인터페이스가 없습니다. 이 존의 규칙은 패킷과 일치하지 않습니다. 실제 이름(ip -br link)으로 바꾸세요.', 'zone.role': '역할', 'zone.interfaces': '인터페이스', 'zone.add': '존 추가', 'zone.empty': '존이 없습니다', 'zone.emptyText': 'WAN, LAN, DMZ처럼 인터페이스를 묶어 정책의 기준으로 삼으세요.',
  'zone.nameHint': '영문자로 시작, 최대 31자',
  'route.desc': '커널 라우팅 테이블(실시간)과 FAC가 관리하는 정적 경로입니다.', 'route.live': '라우팅 테이블', 'route.static': '정적 경로',
  'route.dst': '목적지', 'route.gw': '게이트웨이', 'route.dev': '장치', 'route.proto': '출처', 'route.metric': '메트릭', 'route.scope': '범위', 'route.table': '테이블',
  'route.add': '정적 경로 추가', 'route.empty': '정적 경로가 없습니다', 'route.emptyText': '기본 경로 외에 다른 네트워크로 가는 길을 지정할 때 추가하세요.', 'route.direct': '직접 연결',
  'topo.desc': '존과 인터페이스가 방화벽에 어떻게 연결되는지 보여줍니다.', 'topo.labDesc': '실습 랩의 네임스페이스 구성입니다. 각 호스트는 veth로 방화벽(fac-fw)에 연결됩니다.',
  'topo.firewall': 'FAC 방화벽', 'topo.live': '실시간 토폴로지', 'topo.pairs': '존 간 세션 매트릭스', 'topo.pairsSub': '칸을 누르면 해당 세션 목록', 'topo.pairList': '존 쌍 순위', 'topo.pair': '존 쌍', 'topo.from': '출발', 'topo.to': '도착', 'topo.ifaces': '인터페이스 실시간 처리량', 'topo.last3m': '최근 3분', 'topo.noZone': '존 미지정', 'topo.services': '서비스', 'topo.gw': '게이트웨이',
  'lab.desc': '리눅스 네트워크 네임스페이스로 만든 격리된 실습 네트워크입니다. 호스트 방화벽을 건드리지 않고 정책을 실험할 수 있습니다.',
  'lab.up': '실행 중', 'lab.down': '중지됨', 'lab.create': '랩 만들기', 'lab.destroy': '랩 삭제', 'lab.created': '실습 랩을 만들었습니다', 'lab.destroyed': '실습 랩을 삭제했습니다',
  'lab.destroyConfirm': '실습 네임스페이스(fac-fw, fac-lan, fac-wan, fac-dmz)를 모두 삭제할까요?', 'lab.probe': '연결 테스트', 'lab.probeDesc': '랩 호스트에서 실제 패킷을 보내고, 어떤 룰이 적중했고 어떤 세션이 생겼는지 확인합니다.',
  'lab.from': '보내는 호스트', 'lab.send': '보내기', 'lab.result': '결과', 'lab.ok': '연결 성공', 'lab.fail': '연결 실패', 'lab.reply': '응답한 서버',
  'lab.seenSrc': '서버가 본 출발지', 'lab.ruleHits': '적중한 룰', 'lab.conntrack': '생성된 세션', 'lab.namespaces': '네임스페이스', 'lab.switch': '대상을 실습 랩으로 전환',
  'lab.gen': '트래픽 생성기', 'lab.genDesc': '랩 호스트에서 실제 트래픽을 만들어 대시보드·토폴로지·세션에서 바로 확인합니다.', 'lab.genWeb': '웹 접속', 'lab.genDns': 'DNS 조회', 'lab.genTls': 'TLS(SNI) 접속', 'lab.genVideo': '영상 스트리밍 5초', 'lab.genMalware': '악성 사이트 접속',
  'lab.emptyTitle': '실습 랩이 아직 없습니다', 'lab.emptyText': '랩을 만들면 WAN/LAN/DMZ 호스트와 방화벽 네임스페이스가 생성됩니다. 몇 초 걸립니다.',
});
registerStrings('en', {
  'if.desc': 'Interfaces read live from the kernel, plus the addresses and VLANs FAC manages.',
  'if.live': 'Live interfaces', 'if.liveSub': 'ip -j addr show', 'if.managed': 'Managed interface settings', 'if.managedSub': 'applied with iproute2 (Apply network)',
  'if.state': 'Link', 'if.kind': 'Kind', 'if.mac': 'MAC', 'if.addresses': 'Addresses', 'if.zone': 'Zone', 'if.rx': 'RX', 'if.tx': 'TX', 'if.errors': 'Err/drop',
  'if.add': 'Add interface settings', 'if.vlanParent': 'VLAN parent interface', 'if.vlanId': 'VLAN ID', 'if.mtu': 'MTU', 'if.addrHint': 'CIDR, one per line (e.g. 192.168.10.1/24)',
  'if.vlanHint': 'To create a VLAN sub-interface set both parent and ID (e.g. ens34 + 20, named ens34.20).',
  'if.noManaged': 'No managed interface settings',
  'if.noManagedText': 'Add one to manage addresses or VLANs with FAC. Otherwise the OS settings stay as they are.',
  'zone.desc': 'A zone groups interfaces into a security area. Policies are written as "from zone to zone".',
  'zone.ifMissing': 'not on target', 'zone.ifMissingHint': 'This interface does not exist on the current target, so rules for this zone match no packets. Rename it to a real interface (ip -br link).', 'zone.role': 'Role', 'zone.interfaces': 'Interfaces', 'zone.add': 'Add zone', 'zone.empty': 'No zones yet', 'zone.emptyText': 'Group interfaces into WAN, LAN, DMZ and write policies between them.',
  'zone.nameHint': 'Starts with a letter, up to 31 characters',
  'route.desc': 'The kernel routing table (live) and the static routes FAC manages.', 'route.live': 'Routing table', 'route.static': 'Static routes',
  'route.dst': 'Destination', 'route.gw': 'Gateway', 'route.dev': 'Device', 'route.proto': 'Origin', 'route.metric': 'Metric', 'route.scope': 'Scope', 'route.table': 'Table',
  'route.add': 'Add static route', 'route.empty': 'No static routes', 'route.emptyText': 'Add one to reach networks beyond the default route.', 'route.direct': 'directly connected',
  'topo.desc': 'How zones and interfaces attach to the firewall.', 'topo.labDesc': 'The Practice Lab namespaces. Each host is attached to the firewall (fac-fw) with a veth pair.',
  'topo.firewall': 'FAC firewall', 'topo.live': 'Live topology', 'topo.pairs': 'Zone pair matrix', 'topo.pairsSub': 'click a cell for its sessions', 'topo.pairList': 'Zone pairs', 'topo.pair': 'Zone pair', 'topo.from': 'from', 'topo.to': 'to', 'topo.ifaces': 'Live interface throughput', 'topo.last3m': 'last 3 min', 'topo.noZone': 'no zone', 'topo.services': 'services', 'topo.gw': 'gateway',
  'lab.desc': 'An isolated practice network built from Linux network namespaces. Experiment with policies without touching the host firewall.',
  'lab.up': 'Running', 'lab.down': 'Stopped', 'lab.create': 'Create lab', 'lab.destroy': 'Destroy lab', 'lab.created': 'Practice Lab created', 'lab.destroyed': 'Practice Lab destroyed',
  'lab.destroyConfirm': 'Delete all practice namespaces (fac-fw, fac-lan, fac-wan, fac-dmz)?', 'lab.probe': 'Connection test', 'lab.probeDesc': 'Send a real packet from a lab host, then see which rules it hit and which session it created.',
  'lab.from': 'From host', 'lab.send': 'Send', 'lab.result': 'Result', 'lab.ok': 'Connected', 'lab.fail': 'Failed', 'lab.reply': 'Answered by',
  'lab.seenSrc': 'Source seen by server', 'lab.ruleHits': 'Rules hit', 'lab.conntrack': 'Sessions created', 'lab.namespaces': 'Namespaces', 'lab.switch': 'Switch target to Practice Lab',
  'lab.gen': 'Traffic generator', 'lab.genDesc': 'Create real traffic from the lab hosts and watch it on the dashboard, topology and sessions.', 'lab.genWeb': 'Browse web', 'lab.genDns': 'DNS lookup', 'lab.genTls': 'TLS (SNI) connect', 'lab.genVideo': 'Stream video 5 s', 'lab.genMalware': 'Visit malware site',
  'lab.emptyTitle': 'The Practice Lab is not built yet', 'lab.emptyText': 'Creating it sets up WAN/LAN/DMZ hosts and a firewall namespace. It takes a few seconds.',
});

const ROLES = ['wan', 'lan', 'dmz', 'guest', 'mgmt', 'vpn', 'custom'];
const ROLE_KIND = { wan: 'info', lan: 'ok', dmz: 'warn', guest: 'nat', mgmt: 'brand', vpn: 'ips', custom: 'plain' };
const nsPrefix = () => (target.get() === 'lab' ? 'ip netns exec fac-fw ' : '');

/* ------------------------------------------------------------------ interfaces */
export async function renderInterfaces(el, ctx) {
  el.append(pageHead(t('page.interfaces'), t('if.desc'), [
    btn(t('common.refresh'), { icon: 'refresh', onclick: () => loadLive() })]));
  const liveWrap = h('div', loading(3));
  const cfg = await getConfig();
  const zoneOf = (n) => cfg.zones.find((z) => z.interfaces.includes(n));
  const live = dataTable({
    search: true, rows: [], caption: t('if.live'),
    columns: [
      { key: 'name', label: t('common.name'), render: (r) => h('div', h('strong.mono', r.name), r.parent ? h('div.faint', '@' + r.parent) : null) },
      { key: 'state', label: t('if.state'), render: (r) => chip(r.state, r.state === 'UP' ? 'ok' : r.state === 'DOWN' ? 'bad' : 'plain') },
      { key: 'zone', label: t('if.zone'), text: (r) => zoneOf(r.name)?.name, render: (r) => { const z = zoneOf(r.name); return z ? chip(z.name, ROLE_KIND[z.role]) : h('span.faint', '–'); } },
      { key: 'kind', label: t('if.kind'), render: (r) => h('span', r.kind || 'ether', r.vlan_id ? h('span.chip.info.plain', { style: { marginLeft: '6px' } }, 'VLAN ' + r.vlan_id) : null) },
      { key: 'addresses', label: t('if.addresses'), text: (r) => r.addresses.join(' '), render: (r) => h('div.tags', r.addresses.map((a) => h('span.tag', a))) },
      { key: 'mac', label: t('if.mac'), cls: 'mono' },
      { key: 'mtu', label: 'MTU', num: true },
      { key: 'rx', label: t('if.rx'), num: true, sort: (r) => r.stats.rx_bytes, render: (r) => fmtBytes(r.stats.rx_bytes) },
      { key: 'tx', label: t('if.tx'), num: true, sort: (r) => r.stats.tx_bytes, render: (r) => fmtBytes(r.stats.tx_bytes) },
      { key: 'err', label: t('if.errors'), num: true, sort: (r) => r.stats.rx_errors + r.stats.tx_errors, render: (r) => `${r.stats.rx_errors + r.stats.tx_errors} / ${r.stats.rx_dropped + r.stats.tx_dropped}` },
    ],
  });
  let liveNames = [];
  async function loadLive() {
    try {
      const rows = await api.get('/interfaces' + tq());
      liveNames = rows.map((r) => r.name);
      live.update(rows);
      liveWrap.replaceChildren(live.el);
    } catch (e) { liveWrap.replaceChildren(errorState(e, loadLive)); }
  }
  await loadLive();
  const crud = crudSection({
    section: 'interfaces', keyField: 'name', addLabel: t('if.add'), title: t('if.managed'), sub: t('if.managedSub'),
    emptyTitle: t('if.noManaged'), emptyText: t('if.noManagedText'),
    columns: [
      { key: 'name', label: t('common.name'), render: (r) => h('strong.mono', r.name) },
      { key: 'enabled', label: t('common.status'), render: (r) => (r.enabled ? chip(t('common.enabled'), 'ok') : chip(t('common.disabled'), 'plain')) },
      { key: 'addresses', label: t('if.addresses'), text: (r) => r.addresses.join(' '), render: (r) => h('div.tags', r.addresses.map((a) => h('span.tag', a))) },
      { key: 'vlan', label: 'VLAN', render: (r) => (r.vlan_id ? `${r.vlan_parent} / ${r.vlan_id}` : '–') },
      { key: 'mtu', label: 'MTU', num: true, render: (r) => r.mtu || '–' },
      { key: 'description', label: t('common.description') },
    ],
    form: (it) => {
      const c = {
        name: input(it?.name, { class: 'input mono', required: true, maxlength: 15 }), description: input(it?.description),
        addresses: listInput(it?.addresses, { placeholder: '192.168.20.1/24' }), vlan_parent: select([['', '–'], ...liveNames.map((n) => [n, n])], it?.vlan_parent || ''),
        vlan_id: input(it?.vlan_id, { type: 'number', min: 1, max: 4094 }), mtu: input(it?.mtu, { type: 'number', min: 576, max: 9216 }), enabled: toggle(t('common.enabled'), it ? it.enabled : true),
      };
      return {
        body: h('div.form-grid', field(t('common.name'), c.name), field('MTU', c.mtu), field(t('common.description'), c.description, { full: true }),
          field(t('if.addresses'), c.addresses, { hint: t('if.addrHint'), full: true }),
          h('div.form-section', 'VLAN (802.1Q)'), field(t('if.vlanParent'), c.vlan_parent), field(t('if.vlanId'), c.vlan_id),
          h('div.hint.full', { style: { fontSize: '12px', color: 'var(--text-3)' } }, t('if.vlanHint')), h('div.full', c.enabled)),
        read: () => ({ name: c.name.getValue(), description: c.description.getValue(), addresses: c.addresses.getValue(),
          vlan_parent: c.vlan_parent.getValue() || null, vlan_id: c.vlan_id.getValue(), mtu: c.mtu.getValue(), enabled: c.enabled.getValue() }),
      };
    },
  });
  const cli = h('div');
  const loadCli = async () => { try { const s = await api.get('/compile/services'); cli.replaceChildren(cliBox(s.network.map((c) => nsPrefix() + c), { note: 'network.plan()' })); } catch { /* ignore */ } };
  loadCli();
  const np = netPlanPanel(ctx, { kind: 'interfaces' });
  el.append(h('div.stack', { style: { gap: '16px' } },
    panel(t('if.live'), liveWrap, { flush: true, sub: nsPrefix() + t('if.liveSub') }), crud.el, np.el, cli));
  ctx.onCleanup(onConfig(() => np.reload()));
}

/* ------------------------------------------------------------------ zones */
export async function renderZones(el) {
  el.append(pageHead(t('page.zones'), t('zone.desc')));
  let liveNames = [];
  try { liveNames = (await api.get('/interfaces' + tq())).map((i) => i.name).filter((n) => n !== 'lo'); } catch { /* optional */ }
  const crud = crudSection({
    section: 'zones', keyField: 'name', addLabel: t('zone.add'), emptyTitle: t('zone.empty'), emptyText: t('zone.emptyText'),
    columns: [
      { key: 'name', label: t('common.name'), render: (r) => h('strong', r.name) },
      { key: 'role', label: t('zone.role'), render: (r) => chip(r.role.toUpperCase(), ROLE_KIND[r.role]) },
      { key: 'interfaces', label: t('zone.interfaces'), text: (r) => r.interfaces.join(' '), render: (r) => (r.interfaces.length ? h('div.tags', r.interfaces.map((i) => (liveNames.length && !liveNames.includes(i) ? h('span.tag.missing', { title: t('zone.ifMissingHint') }, i, h('small', ' · ' + t('zone.ifMissing'))) : h('span.tag', i)))) : h('span.faint', '–')) },
      { key: 'policies', label: t('page.policies'), num: true, sort: false, render: (r) => { const c = crud.cfg(); return c ? c.policies.filter((p) => p.src_zone === r.name || p.dst_zone === r.name).length : ''; } },
      { key: 'description', label: t('common.description') },
    ],
    form: (it, cfg) => {
      const used = new Map(cfg.zones.flatMap((z) => z.interfaces.map((i) => [i, z.name])));
      const names = [...new Set([...liveNames, ...cfg.interfaces.map((i) => i.name), ...cfg.zones.flatMap((z) => z.interfaces)])];
      const c = {
        name: input(it?.name, { required: true, maxlength: 31 }), role: select(ROLES.map((r) => [r, r.toUpperCase()]), it?.role || 'custom'),
        interfaces: multiSelect(names.map((n) => ({ value: n, desc: used.get(n) && used.get(n) !== it?.name ? used.get(n) : '' })), it?.interfaces || [], { any: false, label: t('zone.interfaces') }),
        description: input(it?.description),
      };
      return {
        body: h('div.form-grid', field(t('common.name'), c.name, { hint: t('zone.nameHint') }), field(t('zone.role'), c.role),
          field(t('zone.interfaces'), c.interfaces, { full: true }), field(t('common.description'), c.description, { full: true })),
        read: () => ({ name: c.name.getValue(), role: c.role.getValue(), interfaces: c.interfaces.getValue(), description: c.description.getValue() }),
      };
    },
  });
  el.append(crud.el);
}

/* ------------------------------------------------------------------ routes */
export async function renderRoutes(el, ctx) {
  el.append(pageHead(t('page.routes'), t('route.desc')));
  const liveWrap = h('div', loading(3));
  const live = dataTable({
    search: true, rows: [], caption: t('route.live'),
    columns: [
      { key: 'dst', label: t('route.dst'), cls: 'mono', render: (r) => h('strong', r.dst) },
      { key: 'gateway', label: t('route.gw'), cls: 'mono', render: (r) => r.gateway || h('span.faint', t('route.direct')) },
      { key: 'dev', label: t('route.dev'), cls: 'mono' },
      { key: 'protocol', label: t('route.proto'), render: (r) => chip(r.protocol || '–', r.protocol === 'static' || r.protocol === '250' ? 'brand' : 'plain') },
      { key: 'scope', label: t('route.scope') }, { key: 'prefsrc', label: 'src', cls: 'mono' },
      { key: 'metric', label: t('route.metric'), num: true, render: (r) => r.metric ?? '–' }, { key: 'table', label: t('route.table') },
    ],
  });
  try { live.update(await api.get('/routes' + tq())); liveWrap.replaceChildren(live.el); } catch (e) { liveWrap.replaceChildren(errorState(e)); }
  const crud = crudSection({
    section: 'routes', keyField: 'destination', addLabel: t('route.add'), title: t('route.static'), emptyTitle: t('route.empty'), emptyText: t('route.emptyText'),
    columns: [
      { key: 'destination', label: t('route.dst'), cls: 'mono', render: (r) => h('strong', r.destination) },
      { key: 'gateway', label: t('route.gw'), cls: 'mono', render: (r) => r.gateway || '–' }, { key: 'interface', label: t('common.interface'), cls: 'mono', render: (r) => r.interface || '–' },
      { key: 'metric', label: t('route.metric'), num: true }, { key: 'description', label: t('common.description') },
    ],
    form: (it) => {
      const c = { destination: input(it?.destination, { class: 'input mono', placeholder: '10.20.0.0/16' }), gateway: input(it?.gateway, { class: 'input mono', placeholder: '192.168.10.254' }),
        interface: input(it?.interface, { class: 'input mono' }), metric: input(it?.metric ?? 100, { type: 'number', min: 0 }), description: input(it?.description) };
      return {
        body: h('div.form-grid', field(t('route.dst'), c.destination, { full: true }), field(t('route.gw'), c.gateway), field(t('common.interface'), c.interface),
          field(t('route.metric'), c.metric), field(t('common.description'), c.description, { full: true })),
        read: () => ({ destination: c.destination.getValue(), gateway: c.gateway.getValue() || null, interface: c.interface.getValue() || null, metric: c.metric.getValue() ?? 100, description: c.description.getValue() }),
      };
    },
  });
  const np = netPlanPanel(ctx, { kind: 'routes' });
  ctx.onCleanup(onConfig(() => np.reload()));
  el.append(h('div.stack', { style: { gap: '16px' } }, panel(t('route.live'), liveWrap, { flush: true, sub: nsPrefix() + 'ip -j route show table all' }), crud.el, np.el,
    cliBox([nsPrefix() + 'ip -j route show table all'])));
}

/* ------------------------------------------------------------------ topology */
export async function renderTopology(el, ctx) {
  const tg = target.get();
  el.append(pageHead(t('page.topology'), tg === 'lab' ? t('topo.labDesc') : t('topo.desc'), [btn(t('page.lab'), { icon: 'lab', onclick: () => navigate('#/lab') })], { live: true }));
  const body = h('div', loading(3));
  el.append(body);
  let topo;
  try {
    topo = await mountLiveTopology(ctx, { onSelect: (s) => {
      if (s.type === 'zone' || s.type === 'link') navigate('#/sessions?zone=' + encodeURIComponent(s.zone || s.iface || ''));
      else if (s.type === 'site') navigate('#/sessions?q=' + encodeURIComponent(s.site.ip));
    } });
  } catch (e) { body.replaceChildren(errorState(e)); return; }
  const lab = topo.model().lab;
  const pairsHm = heatmap({ format: fmtNum, color: 'var(--cat-1)', rowLabel: t('topo.from'), colLabel: t('topo.to'), ariaLabel: t('topo.pairs'),
    onCell: (r, c) => navigate(`#/sessions?pair=${encodeURIComponent(r + '→' + c)}`) });
  const pairRows = dataTable({ rows: [], footer: false, caption: t('topo.pairs'), sortKey: 'sessions', sortDir: -1, columns: [
    { key: 'key', label: t('topo.pair'), render: (r) => h('a', { href: `#/sessions?pair=${encodeURIComponent(r.key)}` }, r.key) },
    { key: 'sessions', label: t('page.sessions'), num: true, render: (r) => fmtNum(r.sessions) },
    { key: 'bytes', label: t('common.bytes'), num: true, render: (r) => fmtBytes(r.bytes) }] });
  const ifRows = dataTable({ rows: [], footer: false, caption: t('if.live'), columns: [
    { key: 'name', label: t('common.interface'), render: (r) => h('span.zpair', h('i.zdot', { style: { background: r.color } }), h('strong.mono', r.name)) },
    { key: 'zone', label: t('if.zone') },
    { key: 'spark', label: t('topo.last3m'), sort: false, render: (r) => sparkline(r.hist, { width: 120, height: 22, color: r.color, label: r.name }) },
    { key: 'rx', label: t('if.rx'), num: true, render: (r) => fmtBps(r.rx) }, { key: 'tx', label: t('if.tx'), num: true, render: (r) => fmtBps(r.tx) }] });
  body.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    scope(t('topo.live'), topo.el, { flush: true, sub: tg === 'lab' ? 'ip netns exec fac-fw' : t('target.host') }),
    tg === 'lab' && !(lab && lab.up) ? callout('warn', 'lab', h('p', t('lab.emptyText')), h('p', h('a', { href: '#/lab' }, t('lab.create')))) : null,
    h('div.dash',
      h('div.c-4', panel(t('topo.pairs'), pairsHm.el, { sub: t('topo.pairsSub') })),
      h('div.c-3', panel(t('topo.pairList'), pairRows.el, { flush: true })),
      h('div.c-5', panel(t('topo.ifaces'), ifRows.el, { flush: true }))),
    cliBox([nsPrefix() + 'ip -j addr show', nsPrefix() + 'cat /proc/net/dev', nsPrefix() + 'conntrack -L -o extended'])));
  ctx.onCleanup(live.subscribe('sessions', (d) => {
    const zm = topo.model().zm;
    if (!zm) return;
    const pairs = aggregatePairs(d.sessions || [], zm);
    const names = [...new Set([...zm.zones.map((z) => z.name), ...pairs.map((p) => p.from)])].filter((x) => x && x !== '?' && x !== 'FW');
    pairsHm.update(names, [...names, 'FW'], (r, c) => pairs.find((p) => p.from === r && p.to === c)?.sessions || 0);
    pairRows.update(pairs);
  }));
  ctx.onCleanup(live.subscribe('throughput', (d, hist) => {
    const zm = topo.model().zm;
    ifRows.update(Object.entries(d.rates || {}).filter(([n]) => n !== 'lo').map(([n, r]) => {
      const z = zm?.zoneOfIf(n);
      return { name: n, zone: z?.name || '–', color: z?.color || 'var(--text-3)', rx: r.rx_bps, tx: r.tx_bps, hist: (hist?.[n] || []).map((p) => p.rx + p.tx) };
    }));
  }));
}

export function topologySvg(cfg, links, lab, maxHeight = '560px') {
  const labNodes = lab && lab.up ? Object.fromEntries(lab.topology.nodes.map((n) => [n.id, n])) : {};
  const fwIfs = lab && lab.up ? lab.topology.nodes.find((n) => n.role === 'firewall').interfaces
    : links.filter((l) => l.name !== 'lo').map((l) => ({ name: l.name, ip: l.addresses[0] || '', peer: null }));
  cfg.zones.forEach((z) => z.interfaces.forEach((i) => { if (!fwIfs.find((f) => f.name === i)) fwIfs.push({ name: i, ip: (cfg.interfaces.find((c) => c.name === i)?.addresses || [])[0] || '', peer: null, missing: true }); }));
  const n = Math.max(1, fwIfs.length);
  const colW = 230, W = Math.max(760, n * colW + 40), fwW = Math.min(W - 80, n * colW - 30);
  const H = 480;
  const fwX = (W - fwW) / 2, fwY = 30, fwH = 92;
  const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': t('page.topology'), style: { maxHeight } });
  svg.append(h('rect', { x: fwX, y: fwY, width: fwW, height: fwH, rx: 16, fill: 'var(--fac-ink)' }),
    h('text', { x: fwX + 22, y: fwY + 36, fill: '#fff', 'font-family': 'var(--font-mono)', 'font-size': 20, 'font-weight': 700 }, '>_'),
    h('text', { x: fwX + 58, y: fwY + 34, fill: '#fff', 'font-size': 15, 'font-weight': 700 }, t('topo.firewall') + (lab && lab.up ? ' (fac-fw)' : '')),
    h('text', { x: fwX + 58, y: fwY + 54, fill: '#8D98A5', 'font-size': 12 }, 'nftables · conntrack · NAT'));
  fwIfs.forEach((f, i) => {
    const cx = (W - n * colW) / 2 + colW * i + colW / 2;
    const zone = cfg.zones.find((z) => z.interfaces.includes(f.name));
    const role = zone?.role || 'custom';
    const color = { wan: 'var(--info)', lan: 'var(--ok)', dmz: 'var(--warn)', guest: 'var(--nat)', vpn: 'var(--ips)' }[role] || 'var(--text-3)';
    const pillY = fwY + fwH - 14;
    svg.append(h('line', { class: 'link', x1: cx, y1: pillY + 28, x2: cx, y2: 220, style: { stroke: color } }),
      h('rect', { class: 'ifpill', x: cx - 92, y: pillY, width: 184, height: 28, rx: 14, style: { stroke: color }, 'stroke-width': 2 }),
      h('text', { x: cx, y: pillY + 18, 'text-anchor': 'middle', class: 't3', style: { fill: 'var(--text)', fontWeight: 600 } }, f.name + (f.ip ? '  ' + f.ip : '')));
    // zone box
    const zx = cx - colW / 2 + 12, zy = 220, zw = colW - 24, zh = 228;
    svg.append(h('rect', { class: 'zone-box', x: zx, y: zy, width: zw, height: zh, rx: 12, 'stroke-dasharray': zone ? null : '5 4' }),
      h('rect', { x: zx, y: zy, width: zw, height: 6, rx: 3, fill: color }),
      h('text', { x: zx + 14, y: zy + 30, class: 't1' }, zone ? zone.name : t('topo.noZone')),
      h('text', { x: zx + zw - 14, y: zy + 30, class: 't2', 'text-anchor': 'end' }, zone ? role.toUpperCase() : ''),
      h('text', { x: zx + 14, y: zy + 48, class: 't2' }, zone?.description ? zone.description.slice(0, 30) : ''));
    const peer = f.peer && labNodes[f.peer];
    if (peer) {
      svg.append(h('rect', { x: zx + 14, y: zy + 64, width: zw - 28, height: 144, rx: 10, fill: 'var(--surface)', stroke: 'var(--border)' }),
        h('text', { x: zx + 26, y: zy + 88, class: 't1', style: { fontSize: '12.5px' } }, peer.label),
        h('text', { x: zx + 26, y: zy + 106, class: 't3' }, `${peer.id} · eth0`),
        h('text', { x: zx + 26, y: zy + 128, class: 't3', style: { fill: 'var(--text)' } }, peer.ip),
        h('text', { x: zx + 26, y: zy + 146, class: 't3' }, peer.gw ? `${t('topo.gw')} ${peer.gw}` : ''),
        h('text', { x: zx + 26, y: zy + 168, class: 't2' }, t('topo.services')),
        h('text', { x: zx + 26, y: zy + 184, class: 't3' }, (peer.services || []).slice(0, 2).join(' ')),
        (peer.services || []).length > 2 ? h('text', { x: zx + 26, y: zy + 198, class: 't3' }, peer.services.slice(2, 4).join(' ')) : null);
    } else {
      const nets = cfg.addresses.filter((a) => a.type === 'network' && f.ip && a.value.some((v) => sameNet(v, f.ip))).map((a) => a.name);
      svg.append(h('text', { x: zx + 14, y: zy + 80, class: 't3' }, f.missing ? '(not on target)' : ''),
        ...nets.slice(0, 3).map((nm, k) => h('text', { x: zx + 14, y: zy + 104 + k * 18, class: 't3' }, nm)));
    }
  });
  return h('div.topo', { style: { overflowX: 'auto' } }, svg);
}
function sameNet(cidr, ifcidr) {
  try {
    const [a, m] = cidr.split('/'); const [b] = ifcidr.split('/');
    const toN = (ip) => ip.split('.').reduce((x, y) => (x << 8) + Number(y), 0) >>> 0;
    const bits = Number(m ?? 32); const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (toN(a) & mask) === (toN(b) & mask);
  } catch { return false; }
}

/* ------------------------------------------------------------------ practice lab */
export async function renderLab(el, ctx) {
  const body = h('div', loading(3));
  el.append(pageHead(t('page.lab'), t('lab.desc')), body);
  async function load() {
    let st;
    try { st = await api.get('/lab'); } catch (e) { body.replaceChildren(errorState(e, load)); return; }
    if (!st.up) {
      body.replaceChildren(panel(null, empty(t('lab.emptyTitle'), t('lab.emptyText'),
        btn(t('lab.create'), { kind: 'primary', icon: 'lab', attrs: { 'data-testid': 'lab-create' }, onclick: async () => {
          const r = await api.post('/lab/create');
          window.dispatchEvent(new CustomEvent('fac:lab'));
          if (r.ok) toast(t('lab.created'), 'ok'); else toast(r.error || (r.steps || []).filter((s) => !s.ok).map((s) => s.err).join('; '), 'error');
          lastCmds = (r.steps || []).map((s) => s.cmd);
          load();
        } }))));
      return;
    }
    const cfg = await getConfig();
    const labTopo = createTopology({ onSelect: (s) => { if (s.type === 'site') { probeFill && probeFill(s.site); } } });
    ctx.onCleanup(() => labTopo.destroy());
    const head = h('div.stack', { style: { gap: '14px' } }, panel(t('common.status'), h('div.stack',
      h('div.row.wrap', chip(t('lab.up'), 'ok'), h('span.muted', t('lab.namespaces') + ':'), st.namespaces.map((n) => h('span.tag', n)),
        h('span.grow'),
        target.get() !== 'lab' ? btn(t('lab.switch'), { kind: 'primary', onclick: () => target.set('lab') }) : null,
        btn(t('lab.destroy'), { kind: 'danger', icon: 'trash', onclick: async () => {
          if (!(await confirmDialog({ title: t('lab.destroy'), text: t('lab.destroyConfirm'), confirmLabel: t('lab.destroy'), danger: true }))) return;
          const r = await api.post('/lab/destroy'); window.dispatchEvent(new CustomEvent('fac:lab'));
          toast(r.ok !== false ? t('lab.destroyed') : r.error, r.ok !== false ? 'ok' : 'error'); load();
        } })))),
      scope(t('topo.live'), labTopo.el, { flush: true, sub: 'fac-fw · fac-wan · fac-lan · fac-dmz' }));
    labTopo.update({ cfg, lab: st, ifaces: [], forceLab: true });
    if (target.get() === 'lab') { ctx.onCleanup(live.subscribe('throughput', (d) => labTopo.update({ rates: d.rates }))); ctx.onCleanup(live.subscribe('sessions', (d) => labTopo.update({ sessions: d.sessions }))); }
    const pp = probePanel(st);
    probeFill = pp.fill;
    body.replaceChildren(h('div.stack', { style: { gap: '16px' } }, head, h('div.dash', h('div.c-7', pp.el), h('div.c-5', trafficPanel())), lastCmds.length ? cliBox(lastCmds) : null));
  }
  let lastCmds = [];
  let probeFill = null;
  await load();
}

function probePanel(st) {
  const hosts = st.topology.nodes.filter((n) => n.role !== 'firewall');
  const src = select(hosts.map((n) => [n.id, `${n.label} (${n.ip})`]), 'fac-lan');
  const proto = select(['tcp', 'udp', 'icmp'], 'tcp');
  const dst = input('203.0.113.50', { class: 'input mono' });
  const port = input(80, { type: 'number', min: 1, max: 65535 });
  const out = h('div');
  const presets = [
    ['LAN → WAN :80', 'fac-lan', 'tcp', '203.0.113.50', 80], ['WAN → FW :80 (DNAT)', 'fac-wan', 'tcp', '203.0.113.1', 80],
    ['DMZ → LAN :22', 'fac-dmz', 'tcp', '192.168.10.10', 22], ['LAN → DMZ :8080', 'fac-lan', 'tcp', '172.16.10.10', 8080]];
  const send = btn(t('lab.send'), { kind: 'primary', icon: 'play', onclick: async () => {
    const r = await api.post('/lab/probe', { src: src.value, proto: proto.value, dst: dst.getValue(), port: proto.value === 'icmp' ? null : port.getValue() });
    const res = r.result || {};
    out.replaceChildren(h('div.stack', { style: { marginTop: '14px' } },
      h('div.row', res.ok ? h('span.verdict', chip(t('lab.ok'), 'ok')) : h('span.verdict', chip(t('lab.fail'), 'bad')), h('span.muted', res.error || (res.ms != null ? res.ms + ' ms' : ''))),
      res.reply ? h('dl.kv', h('dt', t('lab.reply')), h('dd.mono', `${res.reply.server} :${res.reply.port}`), h('dt', t('lab.seenSrc')), h('dd.mono', `${res.reply.seen_src}:${res.reply.seen_sport ?? ''}`)) : null,
      h('div.grid.c2',
        h('div', h('h3', { style: { fontSize: '13px', margin: '0 0 6px' } }, t('lab.ruleHits')),
          dataTable({ rows: r.rule_hits || [], footer: false, columns: [{ key: 'rule', label: 'rule', cls: 'mono' }, { key: 'chain', label: 'chain' }, { key: 'packets', label: '+pkts', num: true }] }).el),
        h('div', h('h3', { style: { fontSize: '13px', margin: '0 0 6px' } }, t('lab.conntrack')),
          (r.conntrack || []).length ? h('div.stack', { style: { gap: '8px' } }, r.conntrack.slice(0, 3).map((c) => tupleViz(c, { compact: true }))) : h('span.faint', '–'))),
      cliBox([r.command].filter(Boolean), { open: true })));
  } });
  const fill = (site) => { src.value = 'fac-lan'; proto.value = 'tcp'; dst.value = site.ip; port.value = 80; dst.focus(); };
  return { fill, el: panel(t('lab.probe'), h('div',
    h('p.muted', { style: { margin: '0 0 12px' } }, t('lab.probeDesc')),
    h('div.row.wrap', { style: { marginBottom: '10px' } }, presets.map(([l, s, p, d, pt]) => h('button.btn.sm', { type: 'button', onclick: () => { src.value = s; proto.value = p; dst.value = d; port.value = pt; } }, l))),
    h('div.row.wrap', { style: { alignItems: 'flex-end', gap: '10px' } },
      h('div', { style: { width: '240px' } }, field(t('lab.from'), src)), h('div', { style: { width: '100px' } }, field(t('common.protocol'), proto)),
      h('div', { style: { width: '180px' } }, field(t('common.destination'), dst)), h('div', { style: { width: '100px' } }, field(t('common.port'), port)), send),
    out)) };
}

/* Lab traffic generators (real traffic from lab namespaces): browse, DNS, TLS SNI, bulk download. */
function trafficPanel() {
  const out = h('div.stack', { style: { gap: '8px', marginTop: '10px' } });
  const run = (label, path, body) => btn(label, { sm: true, onclick: async () => {
    const r = await api.post('/lab/' + path, body);
    const res = r.result || {};
    out.prepend(h('div.gen-row', h('span.chip', { class: res.ok ? 'ok' : 'bad' }, res.ok ? 'OK' : t('lab.fail')), h('strong', label),
      h('span.faint.mono', res.mbps ? `${res.mbps} Mbps` : res.status ? `HTTP ${res.status}` : res.answers?.length ? res.answers.join(' ') : (res.error || (res.ms != null ? res.ms + ' ms' : ''))),
      h('span.grow'), h('span.faint', (r.rule_hits || []).filter((x) => x.packets && x.rule !== 'fac:sys:est').map((x) => x.rule.replace('fac:', '')).join(' · '))));
    while (out.children.length > 6) out.lastChild.remove();
  } });
  return panel(t('lab.gen'), h('div', h('p.muted', { style: { margin: '0 0 10px' } }, t('lab.genDesc')),
    h('div.row.wrap',
      run(t('lab.genWeb'), 'http', { src: 'fac-lan', ip: '203.0.113.60', host: 'www.example.com' }),
      run(t('lab.genDns'), 'dns', { src: 'fac-lan', name: 'chat.meowtalk.example' }),
      run(t('lab.genTls'), 'tls', { src: 'fac-lan', ip: '203.0.113.63', sni: 'chat.meowtalk.example' }),
      run(t('lab.genVideo'), 'bulk', { src: 'fac-lan', ip: '203.0.113.62', seconds: 5 }),
      run(t('lab.genMalware'), 'http', { src: 'fac-lan', ip: '203.0.113.66', host: 'malware.badcat.example' })),
    out), { sub: '/api/lab/http · dns · tls · bulk' });
}
