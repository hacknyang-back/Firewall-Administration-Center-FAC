// WireGuard VPN v0.2: live server status (wg show dump via /api/vpn/status), tunnel map with real handshakes and
// transfer, peers (add -> one-time client config, enable/disable, delete, re-download config), server key rotation,
// VPN zone helper, server settings (candidate) and the Practice Lab road-warrior exercise (setup / connect / probe).
// Deep links: #/vpn?peer=<name> (highlight), #/vpn?tab=settings
import { h, t, registerStrings, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, chip, btn, iconBtn, errorState, empty, callout, cliBox, codeBlock, errMsg, loading, copy, fmtBytes } from '../components/ui.js';
import { field, input, select, toggle, listInput, textarea } from '../components/form.js';
import { kpiStrip } from '../components/kpi.js';
import { dataTable } from '../components/table.js';
import { openDrawer, openModal, confirmDialog } from '../components/overlay.js';
import { engineBar, poller, saveSection, applyHint, nsCmd, relTime, kvGrid, miniH } from '../components/engines.js';
import { getConfig, invalidateConfig, refreshApply } from '../state.js';
import { icon } from '../components/icons.js';

registerStrings('ko', {
  'vpn.desc': 'WireGuard 원격 접속 VPN입니다. 피어(노트북·원격 사이트)마다 키 쌍과 터널 주소를 발급하고, 실제 핸드셰이크와 송수신량을 실시간으로 보여줍니다.',
  'vpn.tStatus': '터널·피어', 'vpn.tSettings': '서버 설정', 'vpn.tLab': '실습: 원격 사용자',
  'vpn.wg': 'WireGuard', 'vpn.ifL': '인터페이스', 'vpn.portL': '수신 포트', 'vpn.zoneL': '존', 'vpn.peersL': '피어', 'vpn.pubL': '서버 공개 키',
  'vpn.modeKernel': '커널 모듈', 'vpn.modeUser': '사용자 공간(wireguard-go)', 'vpn.modeNone': '사용 불가',
  'vpn.notInstalled': 'WireGuard를 사용할 수 없습니다', 'vpn.notInstalledText': '커널 wireguard 모듈도 wireguard-go도 없습니다. 설치: apt install wireguard-tools wireguard-go',
  'vpn.off': 'WireGuard가 꺼져 있습니다', 'vpn.offText': '서버 설정에서 켜고 적용하면 {if} 인터페이스가 만들어집니다.',
  'vpn.noZone': '{if}가 어느 존에도 없습니다', 'vpn.noZoneText': '존이 없으면 터널로 들어온 트래픽이 정책에 걸리지 않고 기본 차단됩니다. VPN 존을 만들어 넣으세요.', 'vpn.makeZone': 'VPN 존에 넣기',
  'vpn.zoneDone': '{zone} 존에 넣었습니다. 정책(VPN → LAN)을 추가하고 적용하세요.',
  'vpn.notApplied': '아직 적용되지 않았습니다', 'vpn.notAppliedText': '후보 구성에는 WireGuard가 켜져 있지만 {if} 인터페이스가 없습니다. 적용하면 만들어집니다.',
  'vpn.map': '터널 지도', 'vpn.mapSub': '실제 wg show 결과 · 3초마다 갱신', 'vpn.fw': 'FAC 방화벽', 'vpn.internet': '인터넷 (UDP, 암호화)', 'vpn.noPeersMap': '피어를 추가하면 여기에 터널이 그려집니다',
  'vpn.hsOk': '연결됨', 'vpn.hsStale': '오래됨', 'vpn.hsNever': '핸드셰이크 없음', 'vpn.hsDisabled': '사용 안 함',
  'vpn.kConnected': '연결된 피어', 'vpn.kRx': '수신 (피어→방화벽)', 'vpn.kTx': '송신 (방화벽→피어)', 'vpn.kLast': '최근 핸드셰이크',
  'vpn.peers': '피어', 'vpn.addPeer': '피어 추가', 'vpn.colName': '이름', 'vpn.colAddr': '터널 주소', 'vpn.colState': '상태', 'vpn.colEndpoint': '실제 엔드포인트', 'vpn.colHs': '핸드셰이크', 'vpn.colRx': '수신', 'vpn.colTx': '송신',
  'vpn.noPeers': '피어가 없습니다', 'vpn.noPeersText': '접속할 노트북이나 원격 사이트를 피어로 추가하세요. FAC가 키 쌍과 클라이언트 설정을 만들어 줍니다.',
  'vpn.cfgDl': '클라이언트 설정', 'vpn.disable': '사용 안 함', 'vpn.enable': '사용', 'vpn.delPeer': '피어 {name} 삭제', 'vpn.delPeerText': '이 피어는 더 이상 접속할 수 없습니다. 적용해야 실제로 반영됩니다.',
  'vpn.unknownPeers': '구성에 없는 피어 {n}개가 인터페이스에 있습니다(수동 추가?)',
  'vpn.newPeer': '새 피어', 'vpn.pName': '이름', 'vpn.pNameHint': '영문으로 시작, 영문·숫자·-·_ (예: alice-laptop)', 'vpn.pKey': '공개 키 (선택)',
  'vpn.pKeyHint': '비워 두면 FAC가 키 쌍을 만들고 개인 키를 설정 파일에 한 번만 넣어 줍니다. 클라이언트에서 직접 만든 키가 있으면 공개 키만 붙여 넣으세요.',
  'vpn.pAddr': '터널 주소 (선택)', 'vpn.pAddrHint': '비워 두면 다음 빈 주소(/32)', 'vpn.pExtra': '피어 뒤의 네트워크 (사이트 간)', 'vpn.pExtraHint': '원격 사이트의 LAN 대역. 원격 사용자는 비워 두세요.',
  'vpn.pKeep': 'Keepalive (초)', 'vpn.pEndpoint': '엔드포인트 (선택)', 'vpn.pEndpointHint': '원격 사용자는 비워 둡니다(피어가 먼저 접속).', 'vpn.pDesc': '설명', 'vpn.create': '피어 만들기',
  'vpn.cfgTitle': '{name} 클라이언트 설정', 'vpn.secretWarn': '개인 키는 지금 한 번만 표시됩니다',
  'vpn.secretWarnText': 'FAC는 이 피어의 개인 키를 저장하지 않습니다. 지금 복사하거나 내려받아 클라이언트에 안전하게 옮기세요. 잃어버리면 피어를 지우고 다시 만들어야 합니다.',
  'vpn.noSecret': '개인 키 자리는 비어 있습니다. 클라이언트에서 만든 개인 키를 PrivateKey 줄에 넣으세요.',
  'vpn.cfgNext': '다음 단계: 적용 → 클라이언트에서 wg-quick up 또는 WireGuard 앱에서 파일 가져오기', 'vpn.download': '내려받기', 'vpn.cfgReDl': '이 설정에는 개인 키가 없습니다(FAC가 저장하지 않음).',
  'vpn.server': '서버', 'vpn.enabledL': 'WireGuard 사용', 'vpn.iface': '인터페이스', 'vpn.port': '수신 포트(UDP)', 'vpn.address': '터널 주소(서버)', 'vpn.mtu': 'MTU',
  'vpn.endpointHost': '공개 주소 (클라이언트가 접속할 곳)', 'vpn.endpointHostHint': '비우면 실습 랩은 203.0.113.1, 호스트는 <firewall-public-ip> 자리표시', 'vpn.clientDns': '클라이언트 DNS',
  'vpn.clientRoutes': '클라이언트 경로 (AllowedIPs)', 'vpn.clientRoutesHint': '비우면 VPN 대역 + LAN/DMZ 존 대역(split tunnel). 0.0.0.0/0 = 전체 터널',
  'vpn.saved': 'VPN 설정을 후보 구성에 저장했습니다', 'vpn.key': '서버 키', 'vpn.nextKey': '새 키가 적용을 기다리고 있습니다. 적용할 때까지 지금 키가 그대로 쓰이고, 적용한 뒤에는 모든 클라이언트에 새 공개 키를 넣어야 합니다.', 'vpn.keyText': '개인 키는 {path}에 0600으로 보관되고 화면이나 API로 나가지 않습니다.',
  'vpn.rotate': '키 교체', 'vpn.rotateQ': '서버 키를 교체할까요?', 'vpn.rotateText': '적용하면 모든 클라이언트 설정의 PublicKey를 새 키로 바꿔야 다시 접속됩니다.',
  'vpn.rotated': '새 서버 키를 만들었습니다. 적용 후 클라이언트 설정을 다시 배포하세요.', 'vpn.preview': '생성된 서버 설정', 'vpn.noKeyYet': '적용하면 생성',
  'vpn.labTitle': '원격 사용자(road warrior) 실습', 'vpn.labText': '실습 랩의 fac-road 네임스페이스는 인터넷 쪽(203.0.113.80)에 있는 원격 노트북입니다. FAC가 만든 클라이언트 설정으로 실제 WireGuard 터널을 올리고, 터널 안으로 LAN 서버에 접속해 봅니다.',
  'vpn.s1': '실습 피어 준비', 'vpn.s1t': 'WireGuard 켜기 · wg0을 VPN 존에 넣기 · 피어 lab-road 생성 (후보 구성)',
  'vpn.s2': '실습 랩에 적용', 'vpn.s2t': '방화벽 네임스페이스에 wg0이 생기고 UDP {port}을 엽니다',
  'vpn.s3': '터널 연결', 'vpn.s3t': 'fac-road에서 클라이언트 설정으로 wgroad를 올리고 핸드셰이크',
  'vpn.s4': '터널 안으로 접속', 'vpn.s4t': 'fac-road → 192.168.10.10 (LAN). 서버가 본 출발지가 10.99.0.x이면 터널을 통과한 것',
  'vpn.setup': '준비', 'vpn.applyLab': '적용', 'vpn.connect': '연결', 'vpn.disconnect': '연결 끊기', 'vpn.probe': '접속 시험',
  'vpn.policyWarn': '{zone} 존에서 나가는 정책이 없습니다. 방화벽 정책에 {zone} → LAN (SSH, PING 허용)을 추가하세요. 없으면 터널 트래픽이 기본 차단됩니다.',
  'vpn.addPolicy': 'VPN → LAN 정책 추가', 'vpn.policyAdded': '정책 VPN-to-LAN을 후보 구성에 추가했습니다',
  'vpn.client': '원격 노트북 (fac-road)', 'vpn.clientDown': '터널이 내려가 있습니다', 'vpn.seenSrc': '서버가 본 출발지', 'vpn.viaTunnel': '터널 경유', 'vpn.notTunnel': '터널 밖',
  'vpn.probeFail': '응답 없음', 'vpn.labOnly': '이 실습은 대상이 "실습 랩"일 때만 동작합니다.', 'vpn.labDown': '실습 랩이 실행 중이 아닙니다. 실습 랩 페이지에서 먼저 만드세요.',
  'vpn.connected': '터널이 연결되었습니다', 'vpn.hsWait': '핸드셰이크 대기 중…',
});
registerStrings('en', {
  'vpn.desc': 'WireGuard remote-access VPN. Every peer (laptop or remote site) gets a key pair and a tunnel address; live handshakes and transfer come straight from the interface.',
  'vpn.tStatus': 'Tunnels & peers', 'vpn.tSettings': 'Server settings', 'vpn.tLab': 'Lab: remote user',
  'vpn.wg': 'WireGuard', 'vpn.ifL': 'Interface', 'vpn.portL': 'Listen port', 'vpn.zoneL': 'Zone', 'vpn.peersL': 'Peers', 'vpn.pubL': 'Server public key',
  'vpn.modeKernel': 'kernel module', 'vpn.modeUser': 'userspace (wireguard-go)', 'vpn.modeNone': 'unavailable',
  'vpn.notInstalled': 'WireGuard is not available', 'vpn.notInstalledText': 'Neither the kernel wireguard module nor wireguard-go was found. Install: apt install wireguard-tools wireguard-go',
  'vpn.off': 'WireGuard is off', 'vpn.offText': 'Turn it on under Server settings and apply; FAC then creates interface {if}.',
  'vpn.noZone': '{if} is in no zone', 'vpn.noZoneText': 'Without a zone, traffic arriving through the tunnel matches no policy and hits the default drop. Put it in a VPN zone.', 'vpn.makeZone': 'Put in a VPN zone',
  'vpn.zoneDone': 'Added to zone {zone}. Add a policy (VPN → LAN) and apply.',
  'vpn.notApplied': 'Not applied yet', 'vpn.notAppliedText': 'WireGuard is on in the candidate, but interface {if} does not exist. Apply to create it.',
  'vpn.map': 'Tunnel map', 'vpn.mapSub': 'live wg show data · refreshes every 3 s', 'vpn.fw': 'FAC firewall', 'vpn.internet': 'Internet (UDP, encrypted)', 'vpn.noPeersMap': 'Add a peer to draw its tunnel here',
  'vpn.hsOk': 'connected', 'vpn.hsStale': 'stale', 'vpn.hsNever': 'no handshake', 'vpn.hsDisabled': 'disabled',
  'vpn.kConnected': 'Connected peers', 'vpn.kRx': 'Received (peer → firewall)', 'vpn.kTx': 'Sent (firewall → peer)', 'vpn.kLast': 'Latest handshake',
  'vpn.peers': 'Peers', 'vpn.addPeer': 'Add peer', 'vpn.colName': 'Name', 'vpn.colAddr': 'Tunnel address', 'vpn.colState': 'State', 'vpn.colEndpoint': 'Live endpoint', 'vpn.colHs': 'Handshake', 'vpn.colRx': 'Received', 'vpn.colTx': 'Sent',
  'vpn.noPeers': 'No peers yet', 'vpn.noPeersText': 'Add the laptops or remote sites that will connect. FAC creates the key pair and the client configuration.',
  'vpn.cfgDl': 'Client config', 'vpn.disable': 'Disable', 'vpn.enable': 'Enable', 'vpn.delPeer': 'Delete peer {name}', 'vpn.delPeerText': 'This peer will no longer be able to connect once you apply.',
  'vpn.unknownPeers': '{n} peer(s) on the interface are not in the configuration (added by hand?)',
  'vpn.newPeer': 'New peer', 'vpn.pName': 'Name', 'vpn.pNameHint': 'Starts with a letter; letters, digits, - and _ (e.g. alice-laptop)', 'vpn.pKey': 'Public key (optional)',
  'vpn.pKeyHint': 'Leave empty and FAC generates a key pair and puts the private key into the config file, once. If the client made its own keys, paste only its public key.',
  'vpn.pAddr': 'Tunnel address (optional)', 'vpn.pAddrHint': 'Empty = next free /32', 'vpn.pExtra': 'Networks behind the peer (site-to-site)', 'vpn.pExtraHint': 'LAN ranges of a remote site. Leave empty for road warriors.',
  'vpn.pKeep': 'Keepalive (s)', 'vpn.pEndpoint': 'Endpoint (optional)', 'vpn.pEndpointHint': 'Leave empty for road warriors (the peer connects first).', 'vpn.pDesc': 'Description', 'vpn.create': 'Create peer',
  'vpn.cfgTitle': 'Client configuration for {name}', 'vpn.secretWarn': 'The private key is shown only this once',
  'vpn.secretWarnText': 'FAC does not store this peer’s private key. Copy or download the file now and move it to the client securely. If it is lost, delete the peer and create it again.',
  'vpn.noSecret': 'The private key line is a placeholder. Put the private key generated on the client into the PrivateKey line.',
  'vpn.cfgNext': 'Next: apply, then run wg-quick up on the client or import the file into the WireGuard app', 'vpn.download': 'Download', 'vpn.cfgReDl': 'This file has no private key (FAC does not keep it).',
  'vpn.server': 'Server', 'vpn.enabledL': 'Enable WireGuard', 'vpn.iface': 'Interface', 'vpn.port': 'Listen port (UDP)', 'vpn.address': 'Tunnel address (server)', 'vpn.mtu': 'MTU',
  'vpn.endpointHost': 'Public address (where clients connect)', 'vpn.endpointHostHint': 'Empty: 203.0.113.1 in the lab, a <firewall-public-ip> placeholder on the host', 'vpn.clientDns': 'Client DNS',
  'vpn.clientRoutes': 'Client routes (AllowedIPs)', 'vpn.clientRoutesHint': 'Empty = VPN range + LAN/DMZ zone ranges (split tunnel). 0.0.0.0/0 = full tunnel',
  'vpn.saved': 'VPN settings saved to the candidate', 'vpn.key': 'Server key', 'vpn.nextKey': 'A new key waits for the next apply. Until then the current key stays in use; afterwards every client needs the new public key.', 'vpn.keyText': 'The private key is kept in {path} (mode 0600) and never leaves the server through the UI or API.',
  'vpn.rotate': 'Rotate key', 'vpn.rotateQ': 'Rotate the server key?', 'vpn.rotateText': 'After you apply, every client configuration needs the new PublicKey before it can connect again.',
  'vpn.rotated': 'New server key created. Apply, then redistribute the client configurations.', 'vpn.preview': 'Generated server configuration', 'vpn.noKeyYet': 'created on apply',
  'vpn.labTitle': 'Road-warrior exercise', 'vpn.labText': 'The fac-road namespace in the Practice Lab is a remote laptop on the Internet side (203.0.113.80). It brings up a real WireGuard tunnel with the client configuration FAC generates and reaches a LAN server through it.',
  'vpn.s1': 'Prepare the lab peer', 'vpn.s1t': 'Enable WireGuard · put wg0 in a VPN zone · create peer lab-road (candidate)',
  'vpn.s2': 'Apply to the Practice Lab', 'vpn.s2t': 'Creates wg0 in the firewall namespace and opens UDP {port}',
  'vpn.s3': 'Connect the tunnel', 'vpn.s3t': 'fac-road brings up wgroad from the client config and handshakes',
  'vpn.s4': 'Reach the LAN through it', 'vpn.s4t': 'fac-road → 192.168.10.10 (LAN). If the server sees a 10.99.0.x source, the packet came through the tunnel',
  'vpn.setup': 'Prepare', 'vpn.applyLab': 'Apply', 'vpn.connect': 'Connect', 'vpn.disconnect': 'Disconnect', 'vpn.probe': 'Test access',
  'vpn.policyWarn': 'No policy leaves zone {zone}. Add {zone} → LAN (allow SSH, PING) under Firewall policies, otherwise tunnel traffic hits the default drop.',
  'vpn.addPolicy': 'Add VPN → LAN policy', 'vpn.policyAdded': 'Policy VPN-to-LAN added to the candidate',
  'vpn.client': 'Remote laptop (fac-road)', 'vpn.clientDown': 'The tunnel is down', 'vpn.seenSrc': 'Source seen by the server', 'vpn.viaTunnel': 'through the tunnel', 'vpn.notTunnel': 'outside the tunnel',
  'vpn.probeFail': 'no answer', 'vpn.labOnly': 'This exercise works only when the target is "Practice Lab".', 'vpn.labDown': 'The Practice Lab is not running. Build it on the Practice Lab page first.',
  'vpn.connected': 'Tunnel connected', 'vpn.hsWait': 'waiting for handshake…',
});

const STALE = 180; // WireGuard rekeys every 2 min; no handshake for 3 min = not connected
const short = (k) => (k ? k.slice(0, 10) + '…' + k.slice(-4) : '–');
const LAB_PEER = 'lab-road';

export function peerState(p) {
  if (p.enabled === false) return 'disabled';
  const l = p.live;
  if (!l || !l.latest_handshake) return 'never';
  return l.handshake_age != null && l.handshake_age < STALE ? 'ok' : 'stale';
}
const ST_CHIP = { ok: 'accept', stale: 'warn', never: 'muted', disabled: 'muted' };
const ST_TXT = { ok: 'vpn.hsOk', stale: 'vpn.hsStale', never: 'vpn.hsNever', disabled: 'vpn.hsDisabled' };

export async function renderVpn(el, ctx) {
  const tg = target.get();
  let tab = ['status', 'settings', 'lab'].includes(ctx.query.get('tab')) ? ctx.query.get('tab') : 'status';
  el.append(pageHead(t('page.vpn'), t('vpn.desc'), [], { live: true }));
  const bar = h('div'), notice = h('div'), tabsEl = h('div.subtabs', { role: 'tablist' }), body = h('div');
  el.append(h('div.stack', { style: { gap: '14px' } }, bar, notice, h('div', tabsEl, body)));
  const shared = { status: null, listeners: new Set() };

  async function loadStatus() {
    let s;
    try { s = await api.get('/vpn/status?target=' + tg); } catch (e) { bar.replaceChildren(errorState(e)); return; }
    if (!ctx.isCurrent()) return;
    shared.status = s;
    const con = s.peers.filter((p) => peerState(p) === 'ok').length;
    bar.replaceChildren(engineBar([
      { k: 'wg', label: t('vpn.wg'), state: !s.mode && !s.up ? 'bad' : s.up ? 'ok' : s.enabled ? 'warn' : 'off',
        text: s.up ? (s.mode === 'kernel' ? t('vpn.modeKernel') : t('vpn.modeUser')) : !s.mode ? t('vpn.modeNone') : s.enabled ? t('common.stopped') : t('common.disabled') },
      { k: 'if', label: t('vpn.ifL'), state: s.up ? 'ok' : 'off', text: `${s.interface} ${(s.addresses || []).join(' ')}`.trim() },
      { k: 'port', label: t('vpn.portL'), state: s.up ? 'ok' : 'off', text: 'udp/' + s.listen_port },
      { k: 'zone', label: t('vpn.zoneL'), state: s.in_zone ? 'ok' : s.enabled ? 'warn' : 'off', text: s.in_zone || '–' },
      { k: 'peers', label: t('vpn.peersL'), state: con ? 'ok' : 'off', text: `${con} / ${s.peers.length}` },
      { k: 'pub', label: t('vpn.pubL'), state: s.public_key ? 'ok' : 'off', text: short(s.public_key), title: s.public_key || '' }]));
    const notes = [];
    if (!s.mode && !s.up) notes.push(callout('warn', 'alert', h('p', h('strong', t('vpn.notInstalled'))), h('p', t('vpn.notInstalledText'))));
    else if (!s.enabled) notes.push(callout('info', 'vpn', h('p', h('strong', t('vpn.off'))), h('p', t('vpn.offText', { if: s.interface }))));
    else if (!s.up) notes.push(callout('warn', 'alert', h('p', h('strong', t('vpn.notApplied'))), h('p', t('vpn.notAppliedText', { if: s.interface }))));
    if (s.enabled && !s.in_zone) notes.push(callout('warn', 'zones', h('p', h('strong', t('vpn.noZone', { if: s.interface }))), h('p', t('vpn.noZoneText')),
      h('div.row', btn(t('vpn.makeZone'), { sm: true, kind: 'primary', icon: 'zones', onclick: async () => {
        const r = await api.post('/vpn/zone', {}); invalidateConfig(); refreshApply(); toast(t('vpn.zoneDone', { zone: r.zone }), 'ok'); loadStatus(); } }))));
    notice.replaceChildren(...notes);
    shared.listeners.forEach((f) => f(s));
  }
  const reload = poller(ctx, loadStatus, 3000);

  function paintTabs() {
    tabsEl.replaceChildren(...[['status', 'vpn.tStatus'], ['settings', 'vpn.tSettings'], ['lab', 'vpn.tLab']].map(([k, l]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(k === tab), dataset: { tab: k },
      onclick: () => { tab = k; window.history.replaceState(null, '', '#/vpn?tab=' + k); paintTabs(); show(); } }, t(l))));
  }
  let off = null;
  function show() {
    if (off) { off(); off = null; }
    shared.listeners.clear();
    const cur = tab;
    const sub = { ...ctx, isCurrent: () => ctx.isCurrent() && tab === cur, onCleanup: (f) => { const p = off; off = () => { p && p(); f(); }; },
      onStatus: (f) => { shared.listeners.add(f); if (shared.status) f(shared.status); }, reloadStatus: reload };
    body.replaceChildren(loading());
    ({ status: statusTab, settings: settingsTab, lab: labTab })[tab](body, sub, tg);
  }
  ctx.onCleanup(() => off && off());
  paintTabs(); show();
}

/* ------------------------------------------------------------------ tunnels & peers */
function statusTab(box, ctx, tg) {
  const focus = ctx.query.get('peer');
  const kpis = kpiStrip([{ id: 'c', label: t('vpn.kConnected'), color: 'var(--ok)' }, { id: 'rx', label: t('vpn.kRx') }, { id: 'tx', label: t('vpn.kTx') }, { id: 'hs', label: t('vpn.kLast') }]);
  const map = tunnelMap();
  const unknown = h('div');
  const table = dataTable({
    columns: [
      { key: 'name', label: t('vpn.colName'), render: (p) => h('div', h('b', { class: p.name === focus ? 'hl' : null }, p.name), p.description ? h('div.faint', { style: { fontSize: '11.5px' } }, p.description) : null) },
      { key: 'allowed_ips', label: t('vpn.colAddr'), text: (p) => p.allowed_ips.join(' '), render: (p) => h('span.mono', p.allowed_ips.join(', ')) },
      { key: 'state', label: t('vpn.colState'), sort: (p) => ['ok', 'stale', 'never', 'disabled'].indexOf(peerState(p)), render: (p) => { const s = peerState(p); return chip(t(ST_TXT[s]), ST_CHIP[s]); } },
      { key: 'endpoint', label: t('vpn.colEndpoint'), sort: (p) => p.live?.endpoint || '', render: (p) => h('span.mono', p.live?.endpoint || p.configured_endpoint || '–') },
      { key: 'hs', label: t('vpn.colHs'), num: true, sort: (p) => p.live?.handshake_age ?? 1e12, render: (p) => (p.live?.latest_handshake ? relTime(p.live.handshake_age) : '–') },
      { key: 'rx', label: t('vpn.colRx'), num: true, sort: (p) => p.live?.rx_bytes ?? 0, render: (p) => fmtBytes(p.live?.rx_bytes ?? null) },
      { key: 'tx', label: t('vpn.colTx'), num: true, sort: (p) => p.live?.tx_bytes ?? 0, render: (p) => fmtBytes(p.live?.tx_bytes ?? null) },
      { key: 'act', label: '', action: true, render: (p) => h('div.row', { style: { gap: '2px', justifyContent: 'flex-end' } },
        iconBtn('download', t('vpn.cfgDl'), () => showSavedConfig(p.name, tg)),
        iconBtn(p.enabled === false ? 'play' : 'pause', p.enabled === false ? t('vpn.enable') : t('vpn.disable'), async () => {
          try { await api.put('/vpn/peers/' + encodeURIComponent(p.name), { enabled: p.enabled === false }); invalidateConfig(); refreshApply(); toast(t('common.saved'), 'ok'); ctx.reloadStatus(); } catch (e) { toast(errMsg(e), 'error'); } }),
        iconBtn('trash', t('common.delete'), async () => {
          if (!await confirmDialog({ title: t('vpn.delPeer', { name: p.name }), text: t('vpn.delPeerText'), confirmLabel: t('common.delete'), danger: true })) return;
          try { await api.del('/vpn/peers/' + encodeURIComponent(p.name)); invalidateConfig(); refreshApply(); toast(t('common.deleted'), 'ok'); ctx.reloadStatus(); } catch (e) { toast(errMsg(e), 'error'); } })) },
    ],
    rows: [], emptyTitle: t('vpn.noPeers'), emptyText: t('vpn.noPeersText'),
    rowAttrs: (p) => ({ dataset: { peer: p.name }, class: p.name === focus ? 'sel' : null }),
  });
  const addBtn = btn(t('vpn.addPeer'), { icon: 'plus', sm: true, kind: 'primary', onclick: () => addPeerDrawer(tg, () => ctx.reloadStatus()) });
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    kpis.el,
    scope(t('vpn.map'), map.el, { sub: t('vpn.mapSub') }),
    panel(t('vpn.peers'), h('div.stack', { style: { gap: '8px' } }, unknown, table.el), { tools: [addBtn], flush: false }),
    cliBox([nsCmd('wg show wg0', tg), nsCmd('wg show wg0 latest-handshakes', tg), nsCmd('wg show wg0 transfer', tg), nsCmd('ip -br addr show wg0', tg)])));
  ctx.onStatus((s) => {
    if (!ctx.isCurrent()) return;
    const live = s.peers.map((p) => p.live).filter(Boolean);
    const rx = live.reduce((a, l) => a + (l.rx_bytes || 0), 0), tx = live.reduce((a, l) => a + (l.tx_bytes || 0), 0);
    const last = live.filter((l) => l.latest_handshake).map((l) => l.handshake_age).sort((a, b) => a - b)[0];
    const con = s.peers.filter((p) => peerState(p) === 'ok').length;
    kpis.set('c', { value: con, unit: '/ ' + s.peers.length });
    kpis.set('rx', { value: fmtBytes(rx) }); kpis.set('tx', { value: fmtBytes(tx) });
    kpis.set('hs', { value: last != null ? t('eng.ago', { t: relTime(last) }) : t('eng.never') });
    map.update(s);
    table.update(s.peers);
    unknown.replaceChildren(s.unknown_peers?.length ? callout('warn', 'alert', h('p', t('vpn.unknownPeers', { n: s.unknown_peers.length }))) : '');
  });
}

/* Tunnel map: the firewall's wg interface on the left, the Internet band in the middle, one tunnel per peer on the
   right. Tunnel state is encoded twice: line style (animated dash = live, grey = stale/never) and a text label. */
function tunnelMap() {
  const el = h('div.vpn-tun');
  function update(s) {
    const peers = s.peers || [];
    const ROW = 64, H = Math.max(150, peers.length * ROW + 40), W = 960, cy = H / 2;
    const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', class: 'vpnmap', role: 'img', 'aria-label': t('vpn.map') },
      h('rect', { x: 330, y: 6, width: 200, height: H - 12, rx: 12, fill: 'none', stroke: 'var(--scope-line)', 'stroke-dasharray': '3 5' }),
      h('text', { x: 430, y: 24, 'text-anchor': 'middle', class: 'vm-t2' }, t('vpn.internet')),
      h('rect', { x: 16, y: cy - 44, width: 250, height: 88, rx: 14, class: 'vm-fw' }),
      h('text', { x: 34, y: cy - 16, class: 'vm-t1' }, '>_ ' + t('vpn.fw')),
      h('text', { x: 34, y: cy + 4, class: 'vm-t2' }, `${s.interface} ${(s.addresses || [])[0] || ''}`),
      h('text', { x: 34, y: cy + 22, class: 'vm-t2' }, `udp/${s.listen_port} · ${s.up ? (s.mode || '') : t('common.stopped')}`));
    if (!peers.length) svg.append(h('text', { x: 580, y: cy + 4, class: 'vm-t2' }, t('vpn.noPeersMap')));
    peers.forEach((p, i) => {
      const y = (H - peers.length * ROW) / 2 + i * ROW + ROW / 2;
      const st = peerState(p);
      const cls = st === 'ok' ? 'live' : st === 'stale' ? 'stale' : 'off';
      const l = p.live || {};
      const label = st === 'ok' || st === 'stale' ? `${t(ST_TXT[st])} · ${relTime(l.handshake_age)}` : t(ST_TXT[st]);
      svg.append(
        h('path', { d: `M266,${cy} C400,${cy} 460,${y} 600,${y}`, class: 'vm-tun ' + cls }),
        h('circle', { cx: 430, cy: (cy + y) / 2, r: 4.5, class: st === 'ok' ? 'vm-ok' : st === 'stale' ? 'vm-old' : 'vm-no' }),
        h('text', { x: 440, y: (cy + y) / 2 + 4, class: 'vm-hs ' + (st === 'ok' ? 'vm-ok' : st === 'stale' ? 'vm-old' : 'vm-no') }, label),
        h('rect', { x: 600, y: y - 25, width: 344, height: 50, rx: 10, class: 'vm-peer' }),
        h('text', { x: 616, y: y - 5, class: 'vm-t1' }, h('tspan', p.name), h('tspan', { class: 'vm-t2', dx: 8 }, p.allowed_ips.join(', '))),
        h('text', { x: 616, y: y + 13, class: 'vm-t2' }, l.endpoint ? `${l.endpoint} · ↓${fmtBytes(l.rx_bytes)} ↑${fmtBytes(l.tx_bytes)}` : (p.configured_endpoint || '—')));
    });
    el.replaceChildren(svg);
  }
  return { el, update };
}

function configModal(name, conf, withSecret) {
  const fname = `${name}.conf`;
  const dl = () => { const a = h('a', { href: URL.createObjectURL(new Blob([conf], { type: 'text/plain' })), download: fname }); document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); };
  openModal({
    title: t('vpn.cfgTitle', { name }), wide: true, dismissable: !withSecret,
    body: h('div.stack', { style: { gap: '10px' } },
      withSecret ? callout('warn secret-warn', 'key', h('p', h('strong', t('vpn.secretWarn'))), h('p', t('vpn.secretWarnText'))) : callout('', 'info', h('p', t(withSecret === false ? 'vpn.noSecret' : 'vpn.cfgReDl'))),
      codeBlock(conf, { lang: 'ini' }),
      h('p.faint', { style: { fontSize: '12px', margin: 0 } }, t('vpn.cfgNext'))),
    footer: [btn(t('common.copy'), { icon: 'copy', onclick: () => copy(conf) }), btn(t('vpn.download') + ' ' + fname, { icon: 'download', onclick: dl }),
      btn(t('common.close'), { kind: 'primary', onclick: (e) => e.target.closest('.modal').parentNode && document.querySelector('.scrim:last-of-type') && closeTop() })],
  });
}
function closeTop() { const m = [...document.querySelectorAll('.modal')].pop(); const s = [...document.querySelectorAll('.scrim')].pop(); m && m.remove(); s && s.remove(); }

async function showSavedConfig(name, tg) {
  try { configModal(name, await api.get(`/vpn/peers/${encodeURIComponent(name)}/config?target=${tg}`), null); } catch (e) { toast(errMsg(e), 'error'); }
}

function addPeerDrawer(tg, done) {
  const c = { name: input('', { placeholder: 'alice-laptop', class: 'input mono' }), public_key: input('', { class: 'input mono', placeholder: 'base64 (44)' }),
    address: input('', { class: 'input mono', placeholder: '10.99.0.x/32' }), extra: listInput([], { placeholder: '192.168.50.0/24' }),
    keepalive: input('', { type: 'number', min: 0, max: 65535, placeholder: '25' }), endpoint: input('', { class: 'input mono', placeholder: 'host:51820' }), description: input('') };
  const err = h('div');
  const dr = openDrawer({ title: t('vpn.newPeer'), width: '520px',
    body: h('div.stack', { style: { gap: '12px' } },
      field(t('vpn.pName'), c.name, { hint: t('vpn.pNameHint') }),
      field(t('vpn.pKey'), c.public_key, { hint: t('vpn.pKeyHint') }),
      h('div.grid', { style: { gridTemplateColumns: '1fr 120px', gap: '10px' } }, field(t('vpn.pAddr'), c.address, { hint: t('vpn.pAddrHint') }), field(t('vpn.pKeep'), c.keepalive)),
      field(t('vpn.pExtra'), c.extra, { hint: t('vpn.pExtraHint') }),
      field(t('vpn.pEndpoint'), c.endpoint, { hint: t('vpn.pEndpointHint') }),
      field(t('vpn.pDesc'), c.description), err),
    footer: [btn(t('common.cancel'), { onclick: () => dr.close() }), btn(t('vpn.create'), { kind: 'primary', icon: 'plus', onclick: async () => {
      const body = { name: c.name.getValue().trim(), target: tg, description: c.description.getValue() };
      const pk = c.public_key.getValue().trim(); if (pk) body.public_key = pk;
      const ad = c.address.getValue().trim(); if (ad) body.address = ad;
      const ex = c.extra.getValue(); if (ex.length) body.extra_allowed_ips = ex;
      const ka = c.keepalive.getValue(); if (ka !== '' && ka != null) body.keepalive = Number(ka);
      const ep = c.endpoint.getValue().trim(); if (ep) body.endpoint = ep;
      try {
        const r = await api.post('/vpn/peers', body);
        dr.close(); invalidateConfig(); refreshApply(); done();
        configModal(body.name, r.client_config, r.private_key_included ? true : false);
      } catch (e) { err.replaceChildren(callout('error', 'alert', h('p', errMsg(e)))); }
    } })] });
}

/* ------------------------------------------------------------------ server settings */
async function settingsTab(box, ctx, tg) {
  let cfg;
  try { cfg = await getConfig(true); } catch (e) { box.replaceChildren(errorState(e)); return; }
  if (!ctx.isCurrent()) return;
  const w = cfg.wireguard;
  const c = { enabled: toggle(t('vpn.enabledL'), w.enabled), interface: input(w.interface, { class: 'input mono' }), listen_port: input(w.listen_port, { type: 'number', min: 1, max: 65535 }),
    address: input(w.address, { class: 'input mono' }), mtu: input(w.mtu ?? 1420, { type: 'number', min: 1280, max: 9000 }),
    endpoint_host: input(w.endpoint_host || '', { class: 'input mono', placeholder: 'vpn.example.com' }), client_dns: input(w.client_dns || '', { class: 'input mono', placeholder: '192.168.10.1' }),
    client_allowed_ips: listInput(w.client_allowed_ips || [], { placeholder: '0.0.0.0/0' }) };
  const save = btn(t('common.save'), { kind: 'primary', onclick: async () => {
    const fresh = (await getConfig(true)).wireguard;
    const num = (x, d) => (x === '' || x == null ? d : Number(x));
    await saveSection('wireguard', { ...fresh, enabled: c.enabled.getValue(), interface: c.interface.getValue().trim(), listen_port: num(c.listen_port.getValue(), 51820),
      address: c.address.getValue().trim(), mtu: num(c.mtu.getValue(), 1420), endpoint_host: c.endpoint_host.getValue().trim() || null,
      client_dns: c.client_dns.getValue().trim() || null, client_allowed_ips: c.client_allowed_ips.getValue() });
    toast(t('vpn.saved'), 'ok'); hint.replaceChildren(applyHint()); loadPreview(); ctx.reloadStatus();
  } });
  const hint = h('div');
  const keyBox = h('div');
  const preview = h('div', loading(3));
  async function loadPreview() {
    try { const r = await api.get('/compile/services?target=' + tg); if (ctx.isCurrent()) preview.replaceChildren(codeBlock(r.wireguard || '', { lang: 'ini' })); } catch (e) { preview.replaceChildren(errorState(e)); }
  }
  ctx.onStatus((s) => {
    keyBox.replaceChildren(h('div.stack', { style: { gap: '10px' } },
      h('div.row', { style: { gap: '8px', alignItems: 'center' } }, icon('key'), h('code.mono', { style: { wordBreak: 'break-all', fontSize: '12.5px' } }, s.public_key || t('vpn.noKeyYet')),
        s.public_key ? iconBtn('copy', t('common.copy'), () => copy(s.public_key)) : null),
      s.next_public_key ? callout('warn', 'key', h('p', t('vpn.nextKey')), h('code.mono', { style: { wordBreak: 'break-all', fontSize: '12.5px' } }, s.next_public_key)) : null,
      h('p.faint', { style: { margin: 0, fontSize: '12px' } }, t('vpn.keyText', { path: `<data>/vpn/${tg}/${s.interface}.key` })),
      h('div.row', btn(t('vpn.rotate'), { sm: true, icon: 'refresh', onclick: async () => {
        if (!await confirmDialog({ title: t('vpn.rotateQ'), text: t('vpn.rotateText'), confirmLabel: t('vpn.rotate'), danger: true })) return;
        await api.post('/vpn/keys/rotate', { target: tg }); refreshApply(); toast(t('vpn.rotated'), 'ok'); ctx.reloadStatus(); loadPreview();
      } }))));
  });
  box.replaceChildren(h('div.split', { style: { gridTemplateColumns: 'minmax(0,1.25fr) minmax(0,1fr)' } },
    h('div.stack', { style: { gap: '14px' } },
      panel(t('vpn.server'), h('div.stack', { style: { gap: '12px' } }, c.enabled,
        h('div.grid', { style: { gridTemplateColumns: 'repeat(4, minmax(0,1fr))', gap: '12px' } }, field(t('vpn.iface'), c.interface), field(t('vpn.port'), c.listen_port), field(t('vpn.address'), c.address), field(t('vpn.mtu'), c.mtu)),
        h('div.grid', { style: { gridTemplateColumns: '1.4fr 1fr', gap: '12px' } }, field(t('vpn.endpointHost'), c.endpoint_host, { hint: t('vpn.endpointHostHint') }), field(t('vpn.clientDns'), c.client_dns)),
        field(t('vpn.clientRoutes'), c.client_allowed_ips, { hint: t('vpn.clientRoutesHint') }),
        h('div.row', h('span.faint', { style: { fontSize: '12px' } }, t('common.unsaved')), h('span.grow'), save), hint)),
      panel(t('vpn.key'), keyBox)),
    h('div.stack', { style: { gap: '14px' } },
      panel(t('vpn.preview'), preview, { sub: `/etc/wireguard/${w.interface}.conf` }),
      cliBox([nsCmd(`wg showconf ${w.interface}`, tg), 'wg genkey | tee privatekey | wg pubkey > publickey', nsCmd(`ip link add ${w.interface} type wireguard   # or: wireguard-go ${w.interface}`, tg), nsCmd(`wg setconf ${w.interface} /etc/wireguard/${w.interface}.conf`, tg)]))));
  loadPreview();
}

/* ------------------------------------------------------------------ Practice Lab road warrior */
function labTab(box, ctx, tg) {
  if (tg !== 'lab') { box.replaceChildren(empty(t('eng.labNeeded'), t('vpn.labOnly'), null)); return; }
  const steps = h('ol.road-steps');
  const warn = h('div');
  const client = h('div');
  const probeOut = h('div');
  let st = { setup: false, applied: false, connected: false, probed: false }, cfg = null, road = null, srv = null, labUp = true;

  const pProto = select([['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)']], 'tcp');
  const pDst = input('192.168.10.10', { class: 'input mono' });
  const pPort = input(22, { type: 'number', min: 1, max: 65535 });
  async function probe() {
    const proto = pProto.getValue();
    const body = { proto, dst: pDst.getValue().trim() };
    if (proto !== 'icmp') body.port = Number(pPort.getValue() || 22);
    const r = await api.post('/vpn/lab/road/probe', body);
    const res = r.result || {};
    const seen = res.reply?.seen_src;
    const via = seen && seen.startsWith('10.99.');
    st.probed = !!res.ok; paint();
    probeOut.replaceChildren(h('div.dtest', { style: { marginTop: '10px' } },
      h('div.dtest-res',
        h('div.dtest-card', h('h4', `${res.proto || proto} → ${res.dst}${res.dport ? ':' + res.dport : ''}`),
          h('div.v', res.ok ? chip(`${t('common.ok') || 'OK'} · ${res.ms} ms`, 'accept') : chip(t('vpn.probeFail'), 'drop')),
          res.error ? h('div.faint', { style: { marginTop: '4px' } }, res.error) : null),
        h('div.dtest-card', h('h4', t('vpn.seenSrc')), h('div.v.mono', seen || '–'),
          seen ? chip(via ? t('vpn.viaTunnel') : t('vpn.notTunnel'), via ? 'accept' : 'warn') : null)),
      r.rule_hits?.length ? h('div', miniH('rule hits'), h('ul.cmd-list', r.rule_hits.map((x) => h('li', `${x.chain}  ${x.rule}  ${x.packets} pkt`)))) : null,
      r.command ? cliBox([r.command], { open: false }) : null));
  }

  function paint() {
    const port = cfg?.wireguard?.listen_port || 51820;
    const mk = (done, title, text, actions) => h('li', { class: done ? 'done' : null }, h('div', h('b', title), h('small', text)), h('div.row', { style: { gap: '6px' } }, actions));
    steps.replaceChildren(
      mk(st.setup, t('vpn.s1'), t('vpn.s1t'), [btn(t('vpn.setup'), { sm: true, kind: st.setup ? null : 'primary', onclick: async () => {
        const r = await api.post('/vpn/lab/road/setup', {}); invalidateConfig(); refreshApply();
        warn.replaceChildren(...(r.warnings || []).map(() => policyWarn(r.zone)));
        await refresh(); } })]),
      mk(st.applied, t('vpn.s2'), t('vpn.s2t', { port }), [btn(t('vpn.applyLab'), { sm: true, kind: st.setup && !st.applied ? 'primary' : null, onclick: async () => {
        const { applyDialog } = await import('../components/applyflow.js'); applyDialog(); } })]),
      mk(st.connected, t('vpn.s3'), t('vpn.s3t'), [
        btn(t('vpn.connect'), { sm: true, kind: st.applied && !st.connected ? 'primary' : null, onclick: async () => {
          const r = await api.post('/vpn/lab/road/connect', {});
          if (r.ok === false) throw new Error(r.error || 'connect failed');
          toast(t('vpn.connected'), 'ok'); await refresh(); setTimeout(refresh, 1500); } }),
        st.connected || road?.up ? btn(t('vpn.disconnect'), { sm: true, onclick: async () => { await api.post('/vpn/lab/road/disconnect', {}); await refresh(); } }) : null]),
      mk(st.probed, t('vpn.s4'), t('vpn.s4t'), [btn(t('vpn.probe'), { sm: true, kind: st.connected && !st.probed ? 'primary' : null, onclick: probe })]));
  }

  function policyWarn(zone) {
    return callout('warn', 'alert', h('p', t('vpn.policyWarn', { zone })), h('div.row', btn(t('vpn.addPolicy'), { sm: true, icon: 'plus', onclick: async () => {
      const c = await api.get('/config');
      const id = Math.max(0, ...c.policies.map((p) => p.id || 0)) + 1;
      c.policies.push({ id, name: 'VPN-to-LAN', enabled: true, src_zone: zone, dst_zone: c.zones.find((z) => z.role === 'lan')?.name || 'LAN', src: ['any'], dst: ['any'],
        service: ['SSH', 'PING'], action: 'accept', log: true, comment: 'road-warrior exercise' });
      await api.put('/config', c); invalidateConfig(); refreshApply(); toast(t('vpn.policyAdded'), 'ok'); warn.replaceChildren(); } })));
  }

  function paintClient() {
    const p = road?.peers?.[0];
    const sp = srv?.peers?.find((x) => x.name === LAB_PEER);
    client.replaceChildren(!road?.up ? empty(t('vpn.clientDown'), '', null, { small: true }) : h('div.stack', { style: { gap: '8px' } },
      kvGrid([
        ['interface', h('span.mono', road.interface)],
        [t('vpn.colEndpoint'), h('span.mono', p?.endpoint || '–')],
        [t('vpn.colHs'), p?.latest_handshake ? chip(`${t('vpn.hsOk')} · ${t('eng.ago', { t: relTime(p.handshake_age) })}`, p.handshake_age < STALE ? 'accept' : 'warn') : h('span.faint', t('vpn.hsWait'))],
        ['AllowedIPs', h('span.mono', (p?.allowed_ips || []).join(', '))],
        [t('vpn.colTx'), fmtBytes(p?.tx_bytes ?? null)], [t('vpn.colRx'), fmtBytes(p?.rx_bytes ?? null)],
        sp ? [t('vpn.fw') + ' ↔', h('span.mono', `${sp.live?.endpoint || '–'} → 203.0.113.1:${srv.listen_port}`)] : null]),
      cliBox(['ip netns exec fac-road wg show wgroad', 'ip netns exec fac-road ip route'], { open: false })));
  }

  async function refresh() {
    try {
      const [c, r, s, l] = await Promise.all([getConfig(true), api.get('/vpn/lab/road/status'), api.get('/vpn/status?target=lab'), api.get('/lab').catch(() => null)]);
      if (!ctx.isCurrent()) return;
      cfg = c; road = r; srv = s; labUp = !l || l.up !== false;
      const peer = c.wireguard.peers.find((p) => p.name === LAB_PEER);
      const sp = s.peers.find((p) => p.name === LAB_PEER);
      st.setup = !!(peer && c.wireguard.enabled);
      st.applied = !!(s.up && sp);
      st.connected = !!(r.up && r.peers?.[0]?.latest_handshake);
      paint(); paintClient();
      if (st.setup) {
        const zone = c.zones.find((z) => z.interfaces.includes(c.wireguard.interface))?.name;
        const hasPol = zone && c.policies.some((p) => p.enabled !== false && p.src_zone === zone);
        if (zone && !hasPol && !warn.childElementCount) warn.replaceChildren(policyWarn(zone));
        if (hasPol) warn.replaceChildren();
      }
      labNote.replaceChildren(labUp ? '' : callout('warn', 'lab', h('p', t('vpn.labDown'))));
    } catch (e) { client.replaceChildren(errorState(e)); }
  }
  const labNote = h('div');
  box.replaceChildren(h('div.split', { style: { gridTemplateColumns: 'minmax(0,1.2fr) minmax(0,1fr)' } },
    h('div.stack', { style: { gap: '14px' } },
      panel(t('vpn.labTitle'), h('div.stack', { style: { gap: '12px' } }, h('p', { style: { margin: 0, color: 'var(--text-2)' } }, t('vpn.labText')), labNote, warn, steps)),
      panel(t('vpn.probe'), h('div.stack', { style: { gap: '10px' } },
        h('div.grid', { style: { gridTemplateColumns: '150px 1fr 110px auto', gap: '10px', alignItems: 'end' } },
          field('proto', pProto), field('dst', pDst), field('port', pPort), btn(t('vpn.probe'), { kind: 'primary', icon: 'play', onclick: probe })), probeOut))),
    h('div.stack', { style: { gap: '14px' } }, panel(t('vpn.client'), client))));
  paint();
  poller(ctx, refresh, 4000);
}
