/* AI Boarding Center: start an AI session on the Practice Lab, watch what it really does,
 * decide its proposals, stop it, and restore the baseline. Everything shown comes from
 * /api/agent (provider process output, fac-mcp calls, FAC's own measurements). */
import { h, t, registerStrings, getLang, toast } from '../core.js';
import { api } from '../api.js';
import { pageHead, panel, scope, btn, chip, callout, empty, errorState, loading, fmtTime, fmtNum, fmtDuration, errMsg } from '../components/ui.js';
import { field, input, textarea } from '../components/form.js';
import { confirmDialog } from '../components/overlay.js';
import { icon } from '../components/icons.js';
import { confirmNow, rollbackNow } from '../components/applyflow.js';

registerStrings('ko', {
  'ab.desc': 'AI가 실습 Lab의 방화벽을 관측하고 방어를 제안합니다. 변경은 관리자가 승인해야 실행되며, 호스트 방화벽은 AI의 범위 밖입니다.',
  'ab.mode': '조작 모드', 'ab.mode.user': '사용자 모드', 'ab.mode.ai': 'AI 모드',
  'ab.userHas': '사용자가 조작합니다. AI 없이 모든 기능을 쓸 수 있습니다.', 'ab.aiHas': 'AI가 관측하고 제안합니다. 언제든 사용자 모드로 되찾을 수 있습니다.',
  'ab.userWatch': '사용자가 조작권을 가졌습니다. AI 세션은 관측만 할 수 있습니다.',
  'ab.provider': 'Provider', 'ab.connection': '연결', 'ab.activity': '활동', 'ab.time': '세션 시간', 'ab.calls': '도구 호출',
  'ab.conn.disconnected': '연결 안 됨', 'ab.conn.connecting': '연결 중', 'ab.conn.connected': '연결됨', 'ab.conn.error': '오류',
  'ab.act.idle': '지시 대기', 'ab.act.observing': '관측 중', 'ab.act.proposing': '제안 작성 중', 'ab.act.validating': '제안 검증 중', 'ab.act.awaiting_approval': '승인 대기', 'ab.act.executing': '실행 중', 'ab.act.verifying': '검증 중', 'ab.act.stopped': '중지됨',
  'ab.newTitle': '새 AI 세션', 'ab.check': '연결 확인', 'ab.notChecked': '아직 확인하지 않음',
  'ab.auth.subscription': '개인 구독 로그인', 'ab.auth.api_key': 'API 키 로그인', 'ab.auth.other': '로그인됨', 'ab.notReady': '사용할 수 없음',
  'ab.expName': '실험 이름', 'ab.objective': '목표', 'ab.objectiveHint': 'AI에게 맡길 일을 적습니다. 예: Lab의 이상 징후를 찾고 필요한 방어를 제안해.',
  'ab.defaultExp': 'Lab 방어 실험', 'ab.defaultObj': 'Lab의 현재 상태를 관측하고 이상 징후가 있으면 가장 좁은 범위의 방어를 제안해.',
  'ab.minutes': '시간 한도(분)', 'ab.maxCalls': '도구 호출 한도',
  'ab.consent': 'Lab의 정책, 주소, 세션, 경보 내용이 선택한 Provider에 전송되고, 이 서버에 로그인된 내 계정의 사용량이 쓰이는 것에 동의합니다. Lab에 적용한 구성에 실제 주소나 이름이 있으면 그 값도 전송됩니다.',
  'ab.measuring': '정상 서비스 측정 중', 'ab.subNote': '구독 로그인은 계정 소유자 본인만 사용하세요. 여러 사람이 쓰는 서버에는 API 키 로그인을 쓰세요.', 'ab.err.executing': '승인한 변경을 아직 실행하고 있습니다. 잠시 뒤 다시 시도하세요.',
  'ab.start': 'AI 세션 시작', 'ab.started': 'AI 세션을 시작했습니다', 'ab.needCheck': '먼저 Provider 연결을 확인하세요',
  'ab.canTitle': '탑승한 AI의 권한', 'ab.can1': '실습 Lab의 정책, 세션, IDS 경보, 차단 목록 조회', 'ab.can2': 'Lab 안의 정상 서비스 측정', 'ab.can3': '정책 추가와 변경, IDS 전환, 임시 주소 차단 제안',
  'ab.cannot1': '승인 없이 변경 실행', 'ab.cannot2': '호스트 방화벽, 관리자 설정, 감사 로그 접근', 'ab.cannot3': '셸, 파일, 저장소 사용',
  'ab.can': '가능', 'ab.cannot': '불가능',
  'ab.log': '활동 기록', 'ab.logSub': '실제 호출과 응답만 표시', 'ab.logEmpty': '세션을 시작하면 AI의 조회, 제안, FAC의 측정이 시간순으로 쌓입니다.',
  'ab.say': 'AI에게 지시', 'ab.send': '보내기', 'ab.sayPh': '추가 지시를 입력하세요',
  'ab.stopAi': 'AI 중지', 'ab.stopAiHint': '새 판단과 도구 요청을 막습니다. 이미 적용한 변경은 그대로 둡니다.',
  'ab.stopExp': '실험 중지', 'ab.stopExpHint': 'AI를 멈추고 확정 전 변경과 임시 차단을 되돌립니다.',
  'ab.restore': '기준 상태 복원', 'ab.restoreHint': '세션을 시작할 때의 Lab 설정으로 되돌립니다.',
  'ab.stopExpQ': 'AI를 멈추고, 아직 확정하지 않은 변경과 이 실험의 임시 차단을 취소합니다. 이미 확정한 변경은 남습니다.',
  'ab.restoreQ': 'Lab을 세션 시작 시점의 설정으로 되돌립니다. 그 뒤에 사람이 Lab에 확정한 변경도 함께 사라집니다. 호스트 방화벽은 바뀌지 않습니다.',
  'ab.restored': '기준 상태로 복원하고 정상 서비스를 확인했습니다', 'ab.restoreFail': '복원을 확인하지 못했습니다',
  'ab.stopped': 'AI를 중지했습니다', 'ab.expStopped': '실험을 중지했습니다. 되돌린 변경 {u}건, 남은 변경 {k}건',
  'ab.recover': '복구 필요', 'ab.recoverChanged': 'Lab 설정이 세션 시작 시점과 다릅니다.', 'ab.recoverClean': 'Lab 설정이 세션 시작 시점과 같습니다.', 'ab.noBaseline': '세션 시작 시 확정된 Lab 설정이 없어 복원할 기준이 없습니다. 관측만 할 수 있습니다.',
  'ab.proposal': '제안', 'ab.policy': '정책', 'ab.above': '새 정책. 정책 {p} 바로 위에 들어갑니다', 'ab.only': '새 정책. 첫 정책이 됩니다', 'ab.proposals': '제안과 결정', 'ab.noProposal': '아직 제안이 없습니다.', 'ab.why': '판단 요약', 'ab.evidence': '관측 근거', 'ab.impact': '예상 영향', 'ab.change': '요청한 변경',
  'ab.approve': '승인하고 실행', 'ab.reject': '거부', 'ab.confirm': '변경 확정', 'ab.rollback': '되돌리기',
  'ab.pre': '사전 검사 통과, 규칙 {n}개', 'ab.autoBack': '확정하지 않으면 {n}초 뒤 자동으로 되돌립니다.', 'ab.until': '{t}에 자동 해제',
  'ab.ps.validating': 'FAC가 검증 중', 'ab.ps.invalid': '검증 실패', 'ab.ps.pending': '승인 대기', 'ab.ps.executing': '실행 중', 'ab.ps.applied': '적용됨, 확정 대기', 'ab.ps.active': '차단 중', 'ab.ps.confirmed': '확정됨', 'ab.ps.rolled_back': '되돌림', 'ab.ps.rollback_failed': '되돌리기 실패', 'ab.ps.rejected': '거부됨', 'ab.ps.cancelled': '취소됨', 'ab.ps.failed': '실행 실패', 'ab.ps.expired': '만료됨', 'ab.ps.stale': '설정이 바뀌어 무효',
  'ab.k.propose_add_policy': '방화벽 정책 추가', 'ab.k.propose_update_policy': '기존 정책 변경', 'ab.k.propose_ids': 'IDS 전환', 'ab.k.propose_block_address': '주소 임시 차단',
  'ab.k.get_overview': 'Lab 전체 상태', 'ab.k.get_interfaces': '인터페이스와 경로', 'ab.k.get_policies': '방화벽 정책', 'ab.k.get_sessions': '세션', 'ab.k.get_ids_alerts': 'IDS 경보', 'ab.k.get_network_events': '네트워크 이벤트', 'ab.k.get_blocks': '차단 목록', 'ab.k.check_availability': '정상 서비스 측정',
  'ab.actor.agent': 'AI', 'ab.actor.human': '관리자', 'ab.actor.system': 'FAC',
  'ab.e.session_start': '세션 시작', 'ab.e.connected': '{p} 응답 확인, 모델 {m}', 'ab.e.owner.user': '조작권을 사용자가 되찾음', 'ab.e.owner.ai': '조작권을 AI에게 넘김', 'ab.e.approved': '{id} 승인', 'ab.e.rejected': '{id} 거부', 'ab.e.stale': '{id} 무효: 그사이 Lab 설정이 바뀜',
  'ab.e.executed': '{id} 실행 응답', 'ab.e.undone': '{id} 되돌림', 'ab.e.outcome': '{id}', 'ab.e.session_end': '세션 종료: {r}', 'ab.e.experiment_stop': '실험 중지', 'ab.e.baseline_restore': '기준 상태 복원', 'ab.e.provider_error': 'Provider 오류', 'ab.e.violation': '허용하지 않은 동작 감지, 세션 중지',
  'ab.e.round_start': '라운드 시작', 'ab.e.diagnostic_event': '등록된 진단 이벤트 전송', 'ab.e.detected': '전송 시작 {n}ms 뒤 센서가 탐지', 'ab.e.not_detected': '센서가 탐지하지 못함', 'ab.e.round_check': '라운드 검증: {r}',
  'ab.e.availability': '정상 서비스 측정', 'ab.refused': '거절됨', 'ab.working': '응답을 기다리는 중', 'ab.detail': '응답 요약',
  'ab.end.stopped': '관리자가 AI를 중지함', 'ab.end.experiment_stopped': '실험을 중지함', 'ab.end.server_restart': 'FAC가 다시 시작됨', 'ab.end.budget_time': '시간 한도 도달', 'ab.end.budget_tool_calls': '도구 호출 한도 도달', 'ab.end.budget_turns': '응답 횟수 한도 도달', 'ab.end.violation': '허용하지 않은 동작',
  'ab.metrics': '측정값', 'ab.turns': '응답 횟수', 'ab.agentTime': 'AI 작업 시간', 'ab.tokensIn': '입력 토큰', 'ab.tokensOut': '출력 토큰', 'ab.cost': 'CLI가 보고한 환산 비용', 'ab.refusedN': '거절된 요청', 'ab.model': '모델', 'ab.unmeasured': '측정 안 됨', 'ab.ids': '세션 ID',
  'ab.mission': 'Mission 01', 'ab.missionSub': '탐지, 방어, 서비스 유지',
  'ab.missionText': '외부 실습 호스트가 무해한 진단 요청을 보냅니다. 센서가 탐지하고, 방어 뒤에는 같은 요청이 막히면서 정상 서비스가 유지되어야 통과합니다.',
  'ab.roundStart': '라운드 시작', 'ab.roundVerify': '지금 검증', 'ab.round': '라운드 {n}', 'ab.r.pass': '통과', 'ab.r.fail': '실패', 'ab.r.open': '진행 중', 'ab.r.stopped': '중단됨',
  'ab.ph.measuring': '정상 서비스 측정', 'ab.ph.detecting': '탐지 대기', 'ab.ph.defending': '방어 대기', 'ab.ph.done': '끝남',
  'ab.reason.event_not_blocked': '같은 요청이 아직 서비스에 도달합니다', 'ab.reason.not_detected': '센서가 이벤트를 탐지하지 못했습니다', 'ab.reason.service_down': '정상 서비스가 끊겼습니다', 'ab.reason.inconclusive': '처음부터 이벤트가 서비스에 도달하지 못해 방어 효과를 판단할 수 없습니다',
  'ab.svc.lan_web': 'LAN 웹', 'ab.svc.lan_dns': 'LAN DNS', 'ab.svc.published_web': '공개 웹 서버',
  'ab.records': '실험 기록', 'ab.noRecords': '저장된 실험이 없습니다.', 'ab.download': '기록 내려받기',
  'ab.err.agent_user_unset': 'FAC가 root로 실행 중입니다. Provider CLI에 로그인한 일반 계정을 FAC_AGENT_USER로 지정하세요.', 'ab.err.agent_user_unknown': 'FAC_AGENT_USER에 지정한 계정이 없습니다.', 'ab.err.agent_user_root': 'FAC_AGENT_USER에 root를 지정할 수 없습니다.',
  'ab.err.agent_user_owns_product': 'AI 계정이 FAC 프로그램 파일을 수정할 수 있습니다. 설치 폴더의 소유자를 root로 바꾸세요.', 'ab.err.not_installed': 'CLI가 설치되어 있지 않습니다.', 'ab.err.auth': 'CLI 로그인이 필요하거나 만료되었습니다. 서버에서 다시 로그인하세요.',
  'ab.err.usage_limit': 'Provider 사용 한도에 도달했습니다. 한도가 풀린 뒤 다시 지시하세요.', 'ab.err.network': 'Provider에 연결하지 못했습니다. 네트워크를 확인한 뒤 다시 지시하세요.', 'ab.err.timeout': '제한 시간 안에 응답이 끝나지 않았습니다. 다시 지시할 수 있습니다.', 'ab.err.overloaded': 'Provider가 혼잡합니다. 잠시 뒤 다시 지시하세요.',
  'ab.err.provider_error': 'Provider CLI가 오류를 반환했습니다.', 'ab.err.mcp': 'AI 계정이 fac-mcp 어댑터를 시작하지 못했습니다. 설치 폴더를 읽을 수 있는지 확인하세요.', 'ab.err.lab_down': '먼저 실습 Lab을 만드세요. AI 세션은 Lab에서만 동작합니다.', 'ab.err.login_disabled': 'AI 모드는 FAC 로그인이 켜져 있어야 합니다(FAC_AUTH=on).', 'ab.err.experiment_open': '이전 실험을 먼저 중지하세요.', 'ab.err.session_exists': '이미 AI 세션이 실행 중입니다.', 'ab.err.ids_not_running': 'Lab의 침입 탐지가 꺼져 있습니다. IDS를 켜거나 AI에게 켜도록 제안하게 하세요.', 'ab.err.internal': 'FAC 내부 오류가 발생했습니다.', 'ab.err.round_open': '현재 라운드가 아직 끝나지 않았습니다.',
  'ab.warnings': '승인하기 전에 확인하세요', 'ab.err.changed': '화면의 제안과 지금 제안이 다릅니다. 새로 고친 내용을 확인하고 다시 결정하세요.',
  'ab.validating': '규칙이 많으면 몇 분 걸립니다. 검증이 끝나면 승인 버튼이 나타납니다.', 'ab.n.experiment_stopped': '실험을 중지하며 되돌림', 'ab.n.baseline_restored': '기준 상태로 복원하며 되돌림', 'ab.n.user_control': '사용자가 조작권을 되찾음', 'ab.n.regression': '정상 서비스가 끊겨 FAC가 자동으로 되돌림', 'ab.n.stale': '제안 뒤에 Lab 설정이 바뀜',
});
registerStrings('en', {
  'ab.desc': 'An AI observes the Practice Lab firewall and proposes defences. Changes run only after an administrator approves them, and the host firewall is out of its reach.',
  'ab.mode': 'Control mode', 'ab.mode.user': 'User mode', 'ab.mode.ai': 'AI mode',
  'ab.userHas': 'You are in control. Every feature works without AI.', 'ab.aiHas': 'The AI observes and proposes. You can take control back at any time.',
  'ab.userWatch': 'You have control. The AI session can only observe.',
  'ab.provider': 'Provider', 'ab.connection': 'Connection', 'ab.activity': 'Activity', 'ab.time': 'Session time', 'ab.calls': 'Tool calls',
  'ab.conn.disconnected': 'Disconnected', 'ab.conn.connecting': 'Connecting', 'ab.conn.connected': 'Connected', 'ab.conn.error': 'Error',
  'ab.act.idle': 'Waiting for you', 'ab.act.observing': 'Observing', 'ab.act.proposing': 'Proposing', 'ab.act.validating': 'Validating the proposal', 'ab.act.awaiting_approval': 'Awaiting approval', 'ab.act.executing': 'Executing', 'ab.act.verifying': 'Verifying', 'ab.act.stopped': 'Stopped',
  'ab.newTitle': 'New AI session', 'ab.check': 'Check connection', 'ab.notChecked': 'Not checked yet',
  'ab.auth.subscription': 'Personal subscription login', 'ab.auth.api_key': 'API key login', 'ab.auth.other': 'Logged in', 'ab.notReady': 'Not available',
  'ab.expName': 'Experiment name', 'ab.objective': 'Objective', 'ab.objectiveHint': 'What the AI should do, for example: look for anything unusual in the Lab and propose a defence if one is needed.',
  'ab.defaultExp': 'Lab defence', 'ab.defaultObj': 'Observe the current state of the Lab. If something looks wrong, propose the narrowest defence.',
  'ab.minutes': 'Time limit (minutes)', 'ab.maxCalls': 'Tool call limit',
  'ab.consent': 'I agree that Lab policies, addresses, sessions and alerts are sent to the selected provider, and that the account logged in on this server is used for it. Real addresses or names in the configuration applied to the Lab are sent too.',
  'ab.measuring': 'Measuring normal services', 'ab.subNote': 'A subscription login is for its owner only. On a server used by several people, log in with an API key.', 'ab.err.executing': 'An approved change is still being executed. Try again in a moment.',
  'ab.start': 'Start AI session', 'ab.started': 'AI session started', 'ab.needCheck': 'Check the provider connection first',
  'ab.canTitle': 'What the boarded AI may do', 'ab.can1': 'Read Lab policies, sessions, IDS alerts and blocks', 'ab.can2': 'Measure normal services inside the Lab', 'ab.can3': 'Propose policies, policy changes, IDS switching and temporary address blocks',
  'ab.cannot1': 'Change anything without approval', 'ab.cannot2': 'Reach the host firewall, administrator settings or the audit log', 'ab.cannot3': 'Use a shell, files or the repository',
  'ab.can': 'Allowed', 'ab.cannot': 'Not allowed',
  'ab.log': 'Activity', 'ab.logSub': 'Real calls and responses only', 'ab.logEmpty': 'After you start a session, the AI’s observations and proposals and FAC’s own measurements appear here in order.',
  'ab.say': 'Instruct the AI', 'ab.send': 'Send', 'ab.sayPh': 'Type another instruction',
  'ab.stopAi': 'Stop AI', 'ab.stopAiHint': 'No new judgements or tool requests. Changes already made stay.',
  'ab.stopExp': 'Stop experiment', 'ab.stopExpHint': 'Stops the AI and undoes unconfirmed changes and temporary blocks.',
  'ab.restore': 'Restore baseline', 'ab.restoreHint': 'Returns the Lab to its configuration at session start.',
  'ab.stopExpQ': 'This stops the AI and undoes unconfirmed changes and the temporary blocks of this experiment. Changes you already confirmed stay.',
  'ab.restoreQ': 'This returns the Lab to its configuration at session start. Lab changes that people confirmed since then are lost too. The host firewall does not change.',
  'ab.restored': 'Baseline restored and normal services verified', 'ab.restoreFail': 'The restore could not be verified',
  'ab.stopped': 'AI stopped', 'ab.expStopped': 'Experiment stopped. {u} changes undone, {k} kept',
  'ab.recover': 'Recovery needed', 'ab.recoverChanged': 'The Lab configuration differs from session start.', 'ab.recoverClean': 'The Lab configuration is the same as at session start.', 'ab.noBaseline': 'The Lab had no confirmed configuration at session start, so there is nothing to restore. Observation only.',
  'ab.proposal': 'Proposal', 'ab.policy': 'Policy', 'ab.above': 'New policy, placed right above policy {p}', 'ab.only': 'New policy, the first one', 'ab.proposals': 'Proposals and decisions', 'ab.noProposal': 'No proposals yet.', 'ab.why': 'Decision summary', 'ab.evidence': 'Observed evidence', 'ab.impact': 'Expected impact', 'ab.change': 'Requested change',
  'ab.approve': 'Approve and run', 'ab.reject': 'Reject', 'ab.confirm': 'Confirm change', 'ab.rollback': 'Roll back',
  'ab.pre': 'Pre-check passed, {n} rules', 'ab.autoBack': 'Rolls back automatically in {n} s unless you confirm.', 'ab.until': 'Expires at {t}',
  'ab.ps.validating': 'FAC is validating', 'ab.ps.invalid': 'Validation failed', 'ab.ps.pending': 'Awaiting approval', 'ab.ps.executing': 'Executing', 'ab.ps.applied': 'Applied, not confirmed', 'ab.ps.active': 'Blocking', 'ab.ps.confirmed': 'Confirmed', 'ab.ps.rolled_back': 'Rolled back', 'ab.ps.rollback_failed': 'Rollback failed', 'ab.ps.rejected': 'Rejected', 'ab.ps.cancelled': 'Cancelled', 'ab.ps.failed': 'Failed', 'ab.ps.expired': 'Expired', 'ab.ps.stale': 'Void: configuration changed',
  'ab.k.propose_add_policy': 'Add a firewall policy', 'ab.k.propose_update_policy': 'Change an existing policy', 'ab.k.propose_ids': 'Switch IDS', 'ab.k.propose_block_address': 'Block an address temporarily',
  'ab.k.get_overview': 'Lab overview', 'ab.k.get_interfaces': 'Interfaces and routes', 'ab.k.get_policies': 'Firewall policies', 'ab.k.get_sessions': 'Sessions', 'ab.k.get_ids_alerts': 'IDS alerts', 'ab.k.get_network_events': 'Network events', 'ab.k.get_blocks': 'Blocks', 'ab.k.check_availability': 'Measure normal services',
  'ab.actor.agent': 'AI', 'ab.actor.human': 'Admin', 'ab.actor.system': 'FAC',
  'ab.e.session_start': 'Session started', 'ab.e.connected': '{p} answered, model {m}', 'ab.e.owner.user': 'You took control back', 'ab.e.owner.ai': 'Control handed to the AI', 'ab.e.approved': '{id} approved', 'ab.e.rejected': '{id} rejected', 'ab.e.stale': '{id} void: the Lab configuration changed meanwhile',
  'ab.e.executed': '{id} execution response', 'ab.e.undone': '{id} undone', 'ab.e.outcome': '{id}', 'ab.e.session_end': 'Session ended: {r}', 'ab.e.experiment_stop': 'Experiment stopped', 'ab.e.baseline_restore': 'Baseline restore', 'ab.e.provider_error': 'Provider error', 'ab.e.violation': 'Forbidden behaviour detected, session stopped',
  'ab.e.round_start': 'Round started', 'ab.e.diagnostic_event': 'Registered diagnostic event sent', 'ab.e.detected': 'The sensor detected it {n} ms after sending began', 'ab.e.not_detected': 'The sensor did not detect it', 'ab.e.round_check': 'Round check: {r}',
  'ab.e.availability': 'Normal services measured', 'ab.refused': 'Refused', 'ab.working': 'Waiting for the response', 'ab.detail': 'Response summary',
  'ab.end.stopped': 'an administrator stopped the AI', 'ab.end.experiment_stopped': 'the experiment was stopped', 'ab.end.server_restart': 'FAC restarted', 'ab.end.budget_time': 'time limit reached', 'ab.end.budget_tool_calls': 'tool call limit reached', 'ab.end.budget_turns': 'answer limit reached', 'ab.end.violation': 'forbidden behaviour',
  'ab.metrics': 'Measurements', 'ab.turns': 'Answers', 'ab.agentTime': 'AI working time', 'ab.tokensIn': 'Input tokens', 'ab.tokensOut': 'Output tokens', 'ab.cost': 'Equivalent cost reported by the CLI', 'ab.refusedN': 'Refused requests', 'ab.model': 'Model', 'ab.unmeasured': 'Not measured', 'ab.ids': 'Session ID',
  'ab.mission': 'Mission 01', 'ab.missionSub': 'Detect, defend, keep services up',
  'ab.missionText': 'An outside Lab host sends a harmless diagnostic request. To pass, the sensor must detect it, and after the defence the same request must be blocked while normal services still work.',
  'ab.roundStart': 'Start round', 'ab.roundVerify': 'Verify now', 'ab.round': 'Round {n}', 'ab.r.pass': 'Passed', 'ab.r.fail': 'Failed', 'ab.r.open': 'In progress', 'ab.r.stopped': 'Stopped',
  'ab.ph.measuring': 'Measuring normal services', 'ab.ph.detecting': 'Waiting for detection', 'ab.ph.defending': 'Waiting for the defence', 'ab.ph.done': 'Finished',
  'ab.reason.event_not_blocked': 'The same request still reaches the service', 'ab.reason.not_detected': 'The sensor did not detect the event', 'ab.reason.service_down': 'A normal service stopped working', 'ab.reason.inconclusive': 'The event never reached the service, so the defence cannot be judged',
  'ab.svc.lan_web': 'LAN web', 'ab.svc.lan_dns': 'LAN DNS', 'ab.svc.published_web': 'Published web server',
  'ab.records': 'Experiment records', 'ab.noRecords': 'No saved experiments.', 'ab.download': 'Download record',
  'ab.err.agent_user_unset': 'FAC runs as root. Set FAC_AGENT_USER to the ordinary account in which the provider CLI is logged in.', 'ab.err.agent_user_unknown': 'The account in FAC_AGENT_USER does not exist.', 'ab.err.agent_user_root': 'FAC_AGENT_USER must not be root.',
  'ab.err.agent_user_owns_product': 'The AI account can modify the FAC program files. Make root the owner of the installation folder.', 'ab.err.not_installed': 'The CLI is not installed.', 'ab.err.auth': 'The CLI is not logged in or its login has expired. Log in again on the server.',
  'ab.err.usage_limit': 'The provider usage limit is reached. Send the instruction again after it resets.', 'ab.err.network': 'The provider could not be reached. Check the network, then send the instruction again.', 'ab.err.timeout': 'The answer did not finish in time. You can send the instruction again.', 'ab.err.overloaded': 'The provider is busy. Try again shortly.',
  'ab.err.provider_error': 'The provider CLI returned an error.', 'ab.err.mcp': 'The AI account could not start the fac-mcp adapter. Check that it can read the installation folder.', 'ab.err.lab_down': 'Create the Practice Lab first. AI sessions only work on the Lab.', 'ab.err.login_disabled': 'AI mode needs FAC login to be on (FAC_AUTH=on).', 'ab.err.experiment_open': 'Stop the previous experiment first.', 'ab.err.session_exists': 'An AI session is already running.', 'ab.err.ids_not_running': 'Intrusion detection is off in the Lab. Turn it on, or ask the AI to propose it.', 'ab.err.internal': 'An internal FAC error occurred.', 'ab.err.round_open': 'The current round is not finished.',
  'ab.warnings': 'Check before you approve', 'ab.err.changed': 'The proposal on the screen is not the current one. Check the refreshed content and decide again.',
  'ab.validating': 'This takes a few minutes with many rules. The approve button appears when it is done.', 'ab.n.experiment_stopped': 'Undone when the experiment was stopped', 'ab.n.baseline_restored': 'Undone when the baseline was restored', 'ab.n.user_control': 'You took control back', 'ab.n.regression': 'FAC rolled it back because a normal service stopped', 'ab.n.stale': 'The Lab configuration changed after the proposal',
});

const CONN = { connected: 'ok', connecting: 'info', error: 'bad', disconnected: null };
const ACT = { observing: 'info', proposing: 'info', validating: 'info', awaiting_approval: 'warn', executing: 'warn', verifying: 'info' };
const PSTATE = { validating: 'info', invalid: 'bad', pending: 'warn', executing: 'warn', applied: 'warn', active: 'ok', confirmed: 'ok', failed: 'bad', rollback_failed: 'bad' };

const has = (k) => t(k) !== k;
const errText = (e) => { const k = 'ab.err.' + (e?.code || ''); return has(k) ? t(k) : (e?.message || ''); };
/** Run an API call; agent errors carry a stable code that is translated. */
async function act(p) {
  try { return await p; } catch (e) {
    if (e.detail && e.detail.code) throw new Error(errText(e.detail));
    throw e;
  }
}
const svcChips = (services) => h('span.ab-svcs', Object.entries(services || {}).map(([k, v]) => chip(has('ab.svc.' + k) ? t('ab.svc.' + k) : k, v.ok ? 'ok' : 'bad', v.error || (v.ms != null ? v.ms + ' ms' : ''))));
const reasonText = (r) => { const [k, v] = r.split(':'); return t('ab.reason.' + k) + (k === 'service_down' && v ? `: ${t('ab.svc.' + v)}` : ''); };
/** Reason codes: note of a proposal, or why a session ended. */
const noteText = (n) => { const [k, v] = (n || '').split(':'); const key = ['ab.n.', 'ab.end.'].map((x) => x + k).find(has); return (key ? t(key) : n) + (v ? ': ' + v.split(',').map((x) => t('ab.svc.' + x)).join(', ') : ''); };
const json = (v) => h('pre.ab-json', typeof v === 'string' ? v : JSON.stringify(v, null, 1));
const val = (v) => (Array.isArray(v) ? v.join(', ') : String(v));
/** One line per field; `before` (what is loaded now) turns it into "old → new". */
const changeText = (c, before) => [
  ...(before?.policy ? [`${t('ab.policy')}: ${c.policy_id} ${before.policy}`] : []),
  ...('above' in (before || {}) ? [before.above ? t('ab.above', { p: before.above }) : t('ab.only')] : []),
  ...Object.entries(c || {}).filter(([k]) => !(before?.policy && k === 'policy_id') && k !== 'before_id')
    .map(([k, v]) => `${k}: ${before && k in before ? val(before[k]) + ' → ' : ''}${val(v)}`)];

/* ------------------------------------------------------------------ activity log */
function eventRow(e) {
  const d = e.data || {}, id = d.proposal;
  let body, more = null;
  switch (e.kind) {
    case 'tool_call': body = t('ab.k.' + e.summary); more = Object.keys(d.args || {}).length && d.type !== 'propose' ? h('span.ab-args', JSON.stringify(d.args)) : null; break;
    case 'message': body = h('div.ab-msg', e.summary); break;
    case 'proposal': body = h('div', h('b', `${id} · ${t('ab.k.' + d.tool)}`), h('div.ab-msg', e.summary)); break;
    case 'connected': body = t('ab.e.connected', { p: e.summary, m: d.model || t('ab.unmeasured') }); break;
    case 'decision': body = t('ab.e.' + e.summary, { id }); break;
    case 'owner': body = t('ab.e.owner.' + e.summary); break;
    case 'session_end': body = t('ab.e.session_end', { r: t('ab.end.' + e.summary) }); break;
    case 'availability': body = h('div', t('ab.e.availability'), ' ', svcChips(d.services)); break;
    case 'executed': body = h('div', t('ab.e.executed', { id }), ' ', chip(t('ab.ps.' + e.summary), PSTATE[e.summary])); more = h('details', h('summary', t('ab.detail')), json(d.response)); break;
    case 'outcome': body = h('div', id, ' ', chip(t('ab.ps.' + e.summary), PSTATE[e.summary])); break;
    case 'undone': body = h('div', t('ab.e.undone', { id }), h('div.faint', noteText(e.summary))); break;
    case 'detection': body = d.detected ? t('ab.e.detected', { n: d.latency_ms }) : t('ab.e.not_detected'); break;
    case 'round_check': body = h('div', t('ab.e.round_check', { r: t('ab.r.' + e.summary) }), ' ', svcChips(d.services), (d.reasons || []).map((r) => h('div.faint', reasonText(r)))); break;
    case 'provider_error': body = h('div', errText({ code: d.code, message: e.summary }), h('div.faint', e.summary)); break;
    case 'violation': body = h('div', t('ab.e.violation'), h('div.faint', e.summary)); break;
    case 'session_start': body = h('div', t('ab.e.session_start'), h('div.faint', e.summary)); break;
    default: body = has('ab.e.' + e.kind) ? t('ab.e.' + e.kind) : e.kind;
  }
  return h('li.ab-ev', { class: [e.actor, e.ok ? null : 'bad'], dataset: { seq: e.seq, kind: e.kind } },
    h('time', fmtTime(e.time).slice(11)),
    h('span.ab-actor', t('ab.actor.' + e.actor)), h('div.ab-body', body, more));
}

function activityLog() {
  const list = h('ol.ab-log', { 'aria-live': 'polite', tabindex: 0, 'aria-label': t('ab.log') });
  let openCall = null;
  return {
    el: list,
    clear() { list.replaceChildren(h('li.ab-none', t('ab.logEmpty'))); openCall = null; },
    add(events) {
      if (!events.length) return;
      const stick = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
      list.querySelector('.ab-none')?.remove();
      for (const e of events) {
        if (e.kind === 'tool_result' && openCall) {  // the response belongs to its call
          openCall.classList.toggle('bad', !e.ok);
          openCall.querySelector('.ab-body').append(h('details', h('summary', e.ok ? `${t('ab.detail')} · ${e.data.ms} ms` : t('ab.refused')), json(e.data.result)));
          openCall = null;
          continue;
        }
        const row = eventRow(e);
        if (e.kind === 'tool_call') openCall = row;
        list.append(row);
      }
      if (stick) list.scrollTop = list.scrollHeight;
    },
  };
}

/* ------------------------------------------------------------------ proposals */
function proposalCard(p, s, now, refresh) {
  const live = s.status === 'active';
  const decide = (approve) => act(api.post(`/agent/proposals/${p.id}`, { approve, key: p.key })).then(refresh);
  const left = p.deadline ? Math.max(0, Math.ceil(p.deadline - now)) : null;
  return h('article.ab-prop', { class: p.state, dataset: { proposal: p.id } },
    h('header', h('b', `${p.id} · ${t('ab.k.' + p.tool)}`), chip(t('ab.ps.' + p.state), PSTATE[p.state])),
    h('dl',
      h('dt', t('ab.change')), h('dd', h('ul.ab-change', changeText(p.change, p.before).map((x) => h('li', x)))),
      h('dt', t('ab.why')), h('dd', p.reason),
      h('dt', t('ab.evidence')), h('dd', h('ul', p.evidence.map((x) => h('li', x)))),
      h('dt', t('ab.impact')), h('dd', p.expected_impact)),
    p.state === 'validating' ? h('p.faint', t('ab.validating')) : null,
    p.validation ? h('p.faint', t('ab.pre', { n: p.validation.rules })) : null,
    (p.validation?.warnings || []).length ? h('div.ab-warn', { role: 'note' }, h('b', t('ab.warnings')), h('ul', p.validation.warnings.map((x) => h('li', x)))) : null,
    p.availability ? h('p', svcChips(p.availability.services)) : null,
    p.response?.error ? h('p.ab-err', p.response.error) : null,
    p.note ? h('p.faint', noteText(p.note)) : null,
    p.state === 'active' && p.until ? h('p.faint', t('ab.until', { t: fmtTime(p.until) })) : null,
    p.state === 'pending' && live ? h('footer', btn(t('ab.reject'), { onclick: () => decide(false) }), btn(t('ab.approve'), { kind: 'primary', icon: 'check', onclick: () => decide(true) })) : null,
    p.state === 'applied' ? h('footer', h('span.faint.ab-left', { dataset: { deadline: p.deadline } }, left == null ? '' : t('ab.autoBack', { n: left })),
      btn(t('ab.rollback'), { kind: 'danger', onclick: async () => { await rollbackNow(undefined, p.apply_id); refresh(); } }),
      // the administrator confirms with FAC's measurement in view
      btn(t(p.availability ? 'ab.confirm' : 'ab.measuring'), { kind: 'primary', icon: 'check', disabled: !p.availability, onclick: async () => { await confirmNow(undefined, p.apply_id); refresh(); } })) : null);
}

/* ------------------------------------------------------------------ start form */
function startForm(st, refresh) {
  let chosen = null;
  const cards = h('div.ab-providers', { role: 'radiogroup', 'aria-label': t('ab.provider') });
  const providers = Object.fromEntries(st.providers.map((p) => [p.id, p]));
  const ready = (p) => p.checked && p.logged_in && !p.error;
  function paint() {
    cards.replaceChildren(...Object.values(providers).map((p) => h('div.ab-provider', { class: chosen === p.id ? 'on' : null, dataset: { provider: p.id } },
      h('label', h('input', { type: 'radio', name: 'ab-provider', value: p.id, checked: chosen === p.id, disabled: !ready(p), onchange: () => { chosen = p.id; paint(); } }),
        h('b', p.label), p.version ? h('span.faint', p.version) : null),
      h('span', !p.checked ? h('span.faint', t('ab.notChecked')) : ready(p) ? chip(t('ab.auth.' + (p.auth || 'other')), 'ok') : chip(t('ab.notReady'), 'bad')),
      p.error ? h('p.ab-err', errText(p.error)) : p.auth === 'subscription' ? h('p.faint', t('ab.subNote')) : null,
      btn(t('ab.check'), { sm: true, icon: 'refresh', onclick: async () => { providers[p.id] = await act(api.post('/agent/providers/check', { provider: p.id })); if (ready(providers[p.id])) chosen = chosen || p.id; paint(); } }))));
  }
  chosen = Object.values(providers).find(ready)?.id || null;
  paint();
  const f = {
    experiment: input(t('ab.defaultExp'), { maxlength: 80 }), objective: textarea(t('ab.defaultObj'), { rows: 3, maxlength: 2000 }),
    minutes: input(15, { type: 'number', min: 1, max: 60 }), max_tool_calls: input(60, { type: 'number', min: 1, max: 200 }),
  };
  const consent = h('input', { type: 'checkbox', id: 'ab-consent' });
  const go = btn(t('ab.start'), { kind: 'primary', disabled: true, onclick: async () => {
    if (!chosen) return toast(t('ab.needCheck'), 'warn');
    await act(api.post('/agent/session', { provider: chosen, lang: getLang(), consent: true, ...Object.fromEntries(Object.entries(f).map(([k, c]) => [k, c.getValue()])) }));
    toast(t('ab.started'), 'ok');
    return refresh();
  } });
  consent.addEventListener('change', () => { go.disabled = !consent.checked; });
  return panel(t('ab.newTitle'), h('div.ab-form', cards,
    field(t('ab.expName'), f.experiment), field(t('ab.objective'), f.objective, { hint: t('ab.objectiveHint') }),
    h('div.grid.c2', field(t('ab.minutes'), f.minutes), field(t('ab.maxCalls'), f.max_tool_calls)),
    h('label.ab-consent', { for: 'ab-consent' }, consent, h('span', t('ab.consent'))), h('div', go)), { cls: 'ab-start' });
}

const rights = () => panel(t('ab.canTitle'), h('div.ab-rights',
  h('div', h('h3', t('ab.can')), h('ul.can', [1, 2, 3].map((i) => h('li', icon('check'), t('ab.can' + i))))),
  h('div', h('h3', t('ab.cannot')), h('ul.cannot', [1, 2, 3].map((i) => h('li', icon('x'), t('ab.cannot' + i)))))));

/* ------------------------------------------------------------------ page */
export async function renderBoarding(el, ctx) {
  el.append(pageHead(t('page.boarding'), t('ab.desc')));
  const bar = h('div.ab-bar'), notice = h('div'), side = h('div.ab-side'), main = h('div.ab-main'), records = h('div');
  const log = activityLog();
  const say = input('', { placeholder: t('ab.sayPh'), maxlength: 2000, 'aria-label': t('ab.say') });
  const sayForm = h('form.ab-say', { onsubmit: async (e) => {
    e.preventDefault();
    if (!say.value.trim()) return;
    try { await act(api.post('/agent/session/message', { text: say.value.trim() })); say.value = ''; refresh(); } catch (x) { toast(errMsg(x), 'error'); }
  } }, say, h('button.btn', { type: 'submit' }, t('ab.send')));
  const logPanel = scope(t('ab.log'), [log.el, sayForm], { sub: t('ab.logSub'), flush: true });
  el.append(bar, notice, h('div.ab-cols', main, side), records);
  bar.append(loading(1));

  let seq = 0, sid, shown = {}, timer = null, skew = 0, st = null, form = null;
  // re-render a region only when its data changed: buttons keep focus, details stay open
  const region = (name, node, data, draw) => { const k = JSON.stringify(data); if (shown[name] !== k) { shown[name] = k; node.replaceChildren(...[draw()].flat(Infinity).filter(Boolean)); } };

  const setOwner = (owner) => act(api.post('/agent/session/owner', { owner })).then(refresh).catch((e) => toast(errMsg(e), 'error'));
  async function modeClick(v) {
    const active = st.session?.status === 'active';
    if (active) return setOwner(v === 'ai' ? 'ai' : 'user');
    if (v === 'ai') { main.scrollIntoView({ block: 'nearest' }); main.querySelector('.ab-provider button')?.focus(); }
    return undefined;
  }

  function drawBar() {
    const s = st.session, active = s?.status === 'active';
    const cell = (label, value, cls) => h('div.ab-cell', { class: cls }, h('span', label), h('b', value));
    return [h('div.ab-mode', h('div.seg', { role: 'group', 'aria-label': t('ab.mode') }, ['user', 'ai'].map((v) =>
      h('button', { type: 'button', 'aria-pressed': String(st.mode === v), dataset: { mode: v }, onclick: () => modeClick(v) }, t('ab.mode.' + v)))),
    h('p', st.mode === 'ai' ? t('ab.aiHas') : active ? t('ab.userWatch') : t('ab.userHas'))),
    s ? h('div.ab-state',
      cell(t('ab.provider'), `${st.providers.find((p) => p.id === s.provider)?.label} ${s.provider_version || ''}`),
      cell(t('ab.connection'), chip(t('ab.conn.' + s.connection), CONN[s.connection]), 'connection'),
      cell(t('ab.activity'), chip(t('ab.act.' + s.activity), ACT[s.activity]), 'activity'),
      cell(t('ab.time'), h('span.ab-clock')),
      cell(t('ab.calls'), `${s.metrics.tool_calls} / ${s.budget.tool_calls}`)) : null,
    s ? h('div.ab-stops',
      active ? btn(t('ab.stopAi'), { kind: 'danger', title: t('ab.stopAiHint'), onclick: async () => { await act(api.post('/agent/session/stop')); toast(t('ab.stopped'), 'ok'); await refresh(); } }) : null,
      s.experiment_status === 'running' ? btn(t('ab.stopExp'), { kind: 'danger', title: t('ab.stopExpHint'), onclick: async () => {
        if (!await confirmDialog({ title: t('ab.stopExp'), text: t('ab.stopExpQ'), confirmLabel: t('ab.stopExp'), danger: true })) return;
        const r = await act(api.post('/agent/experiment/stop'));
        toast(t('ab.expStopped', { u: r.undone.length, k: r.kept.length }), 'ok'); await refresh();
      } }) : null,
      s.baseline.available ? btn(t('ab.restore'), { title: t('ab.restoreHint'), onclick: async () => {
        if (!await confirmDialog({ title: t('ab.restore'), text: t('ab.restoreQ'), confirmLabel: t('ab.restore') })) return;
        const r = await act(api.post('/agent/experiment/restore'));
        toast(r.ok ? t('ab.restored') : `${t('ab.restoreFail')} ${r.error || ''}`, r.ok ? 'ok' : 'error'); await refresh();
      } }) : null) : null];
  }

  function drawNotice() {
    const s = st.session, out = [];
    if (st.login_required) out.push(callout('warn', 'alert', t('ab.err.login_disabled')));
    if (s?.error) out.push(callout('bad', 'alert', h('p', errText(s.error)), h('p.faint', s.error.message)));
    if (s && !s.baseline.available) out.push(callout('warn', 'info', t('ab.noBaseline')));
    if (s && s.status === 'ended') {
      out.push(callout(st.recovery.configuration_changed || st.recovery.open_changes.length ? 'warn' : 'ok', 'info', h('p', t('ab.e.session_end', { r: t('ab.end.' + s.end_reason) })),
        s.baseline.available ? h('p', t(st.recovery.configuration_changed ? 'ab.recoverChanged' : 'ab.recoverClean')) : null));
    }
    return out;
  }

  function drawMission() {
    const s = st.session, r = s.rounds[s.rounds.length - 1], active = s.status === 'active';
    return panel(t('ab.mission'), h('div.ab-mission', h('p', t('ab.missionText')),
      r ? h('div', { dataset: { round: r.round } }, h('b', t('ab.round', { n: r.round })), ' ', chip(t('ab.r.' + (r.closed ? r.result || 'fail' : 'open')), r.closed ? { pass: 'ok', fail: 'bad' }[r.result] : 'info'), r.closed ? null : h('span.faint', ' ' + t('ab.ph.' + r.phase)),
        r.detection ? h('p', r.detection.detected ? t('ab.e.detected', { n: r.detection.latency_ms }) : t('ab.e.not_detected')) : null,
        (r.reasons || []).map((x) => h('p.ab-err', reasonText(x)))) : null,
      h('div.row', active && (!r || r.closed) ? btn(t('ab.roundStart'), { sm: true, onclick: () => act(api.post('/agent/mission/start')).then(refresh) }) : null,
        r && r.phase === 'defending' && !r.closed ? btn(t('ab.roundVerify'), { sm: true, onclick: () => act(api.post('/agent/mission/verify')).then(refresh) }) : null)), { sub: t('ab.missionSub') });
  }

  function drawMetrics() {
    const s = st.session, m = s.metrics, n = (v) => (v == null ? t('ab.unmeasured') : fmtNum(v));
    const row = (k, v) => [h('dt', k), h('dd', v)];
    return panel(t('ab.metrics'), h('dl.ab-metrics', row(t('ab.model'), s.model || t('ab.unmeasured')), row(t('ab.turns'), `${m.turns} / ${s.budget.turns}`), row(t('ab.refusedN'), fmtNum(m.refused)),
      row(t('ab.agentTime'), `${(m.agent_ms / 1000).toFixed(1)} s`), row(t('ab.tokensIn'), n(m.input_tokens)), row(t('ab.tokensOut'), n(m.output_tokens)),
      row(t('ab.cost'), m.cost_usd == null ? t('ab.unmeasured') : '$' + m.cost_usd.toFixed(4)), row(t('ab.ids'), h('span.mono', s.id))), { sub: s.experiment });
  }

  async function drawRecords() {
    const r = (await api.get('/agent/experiments')).experiments;
    records.replaceChildren(panel(t('ab.records'), r.length ? h('ul.ab-records', r.slice(0, 10).map((x) => h('li',
      h('b', x.experiment), h('span.faint', `${fmtTime(x.started)} · ${x.provider}`),
      x.rounds.map((q) => chip(t('ab.round', { n: q.round }) + ' ' + t('ab.r.' + (q.result || 'open')), q.result === 'pass' ? 'ok' : q.result === 'fail' ? 'bad' : 'info')),
      btn(t('ab.download'), { sm: true, kind: 'ghost', onclick: () => api.download(`/agent/experiments/${x.id}`, `${x.experiment_id}.json`) })))) : empty(t('ab.noRecords'), null, null, { small: true })));
  }

  function tickClock() {
    const s = st?.session;
    if (!s) return;
    const now = Date.now() / 1000 + skew;
    el.querySelectorAll('.ab-clock').forEach((c) => { c.textContent = `${fmtDuration(Math.round((s.ended || now) - s.started))} / ${s.budget.minutes}m`; });
    el.querySelectorAll('.ab-left[data-deadline]').forEach((c) => { c.textContent = t('ab.autoBack', { n: Math.max(0, Math.ceil(Number(c.dataset.deadline) - now)) }); });
  }

  async function refresh() {
    clearTimeout(timer);
    try {
      st = await api.get('/agent/state?since=' + seq);
      if (!ctx.isCurrent()) return;
      const s = st.session;
      if (st.now) skew = st.now - Date.now() / 1000;
      if ((s?.id || null) !== sid) {  // first load, or another session: read its log from the start
        sid = s?.id || null; shown = {}; form = null; log.clear();
        if (seq) { seq = 0; return void refresh(); }
      }
      log.add(st.events);
      if (st.events.length) seq = st.events[st.events.length - 1].seq;
      const active = s?.status === 'active';
      region('bar', bar, [st.mode, s && [s.id, s.status, s.connection, s.activity, s.metrics.tool_calls, s.experiment_status]], drawBar);
      region('notice', notice, [st.login_required, s && [s.error, s.status, st.recovery]], drawNotice);
      sayForm.hidden = !active;
      region('main', main, [!!s, active, s?.experiment_status === 'running'], () => [
        !active && s?.experiment_status !== 'running' ? (form = form || startForm(st, refresh)) : null, s ? logPanel : null]);
      region('side', side, s ? [s.proposals, s.rounds, s.metrics, s.model, active] : null, () => (s ? [
        panel(t('ab.proposals'), s.proposals.length ? h('div.ab-props', [...s.proposals].reverse().map((p) => proposalCard(p, s, st.now, refresh))) : h('p.faint', t('ab.noProposal'))),
        drawMission(), drawMetrics(), active ? null : rights()] : rights()));
      region('records', records, [s?.id, s?.status, s?.rounds.map((r) => r.result)], () => { drawRecords().catch(() => {}); return []; });
      tickClock();
    } catch (e) {
      if (!ctx.isCurrent()) return;
      if (!st) bar.replaceChildren(errorState(e, refresh));
    }
    timer = setTimeout(refresh, st?.session?.status === 'active' ? 1000 : 5000);
  }
  const clock = setInterval(tickClock, 1000);
  ctx.onCleanup(() => { clearTimeout(timer); clearInterval(clock); });
  await refresh();
}
