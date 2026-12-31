/* Lab of the Firewall Academy, unit 05: two tables at the same hook. The second table stands for "another program" (UFW, Docker,
 * an old script). The server knows three fixed tables (backend engine/other_table.py) and puts them only into the lab firewall. */
import { h } from '../dom.js';
import { prepStep, cleanupStep, toolStep, simStep, ok, no, has } from '../steps.js';

const WEB = { src: 'fac-lan', dst: '203.0.113.50', port: 80 };
const SSH = { ...WEB, port: 22 };
const TABLE = 'inet fac_practice';

const run = no({ ko: '먼저 버튼을 눌러 실행하세요.', en: 'Run the action first.' });

/** put one fixed table in, send one connection, read the counters of both tables */
async function meet(k, preset, args) {
  const put = await k.endpoint('POST', '/lab/other-table', { preset, target: 'lab' });
  const p = await k.run('tcp', args);
  const other = await k.endpoint('GET', '/lab/other-table');
  const d = { preset, p, prio: put.priority, other: other.rules.reduce((n, r) => n + r.packets, 0), fac: p.hits['fac:pol:10'] || 0, def: p.hits['fac:sys:fwd-default'] || 0 };
  k.vars[preset] = d;
  const first = put.priority < 0;
  const rows = [
    ['table inet fac', '0 (filter)', args.port === 80 ? k.t({ ko: '정책 10: 허용', en: 'policy 10: accept' }) : k.t({ ko: '기본 차단', en: 'default drop' }), args.port === 80 ? d.fac : d.def],
    ['table ' + TABLE, String(put.priority), preset.startsWith('drop') ? k.t({ ko: '80번 버림', en: 'drop port 80' }) : k.t({ ko: '22번 허용', en: 'accept port 22' }), d.other],
  ];
  if (first) rows.reverse();
  const view = h('div.edu-stack',
    h('table.edu-table', h('thead', h('tr', [{ ko: '먼저 만나는 차례', en: 'Order' }, { ko: '표', en: 'Table' }, 'priority', { ko: '규칙', en: 'Rule' }, { ko: '센 패킷', en: 'Packets counted' }].map((x) => h('th', k.t(x))))),
      h('tbody', rows.map((r, i) => h('tr', { class: r[3] ? 'is-ok' : '' }, h('td', String(i + 1)), r.map((c) => h('td', h('code', String(c)))))))),
    k.view.result(p), h('pre.edu-code', put.text));
  return { view, data: d };
}

export const ACADEMY_LABS = [
  {
    id: 'two-tables', difficulty: 2, minutes: 10, tone: 'deny',
    title: { ko: '한쪽이 허용해도 다른 쪽이 막으면 막힌다', en: 'One table accepts, another drops: it is dropped' },
    skills: { ko: ['priority', 'accept와 drop', '다른 프로그램의 규칙'], en: ['priority', 'accept and drop', 'rules of other programs'] },
    story: {
      ko: 'FAC의 정책은 허용인데 접속이 안 됩니다. 같은 서버에서 UFW나 Docker 같은 다른 프로그램도 규칙을 넣을 수 있습니다. 실습 방화벽에 다른 프로그램의 표를 하나 넣고, 어느 표가 패킷을 막았는지 카운터로 찾습니다.',
      en: 'FAC’s policy accepts, and still the connection fails. Other programs such as UFW or Docker can have rules on the same machine. We add the table of "another program" to the lab firewall and find out from the counters which table dropped the packet.',
    },
    goal: { ko: '두 표의 카운터를 읽고, 패킷을 막은 표를 말할 수 있다', en: 'Read the counters of both tables and name the one that dropped the packet' },
    lessons: ['netfilter', 'policy'], track: 'trouble', sinceBadges: true,      /* came after the badge of this track: who has it keeps it */
    path: { nodes: ['fac-lan', 'fac-wan'] },
    objectives: {
      ko: ['FAC가 허용한 패킷이 다른 표에서 막히는 것 확인', 'priority가 작은 체인이 먼저임을 카운터로 확인', 'accept는 그 체인만 통과, drop은 끝이라고 설명'],
      en: ['See a packet that FAC accepted dropped by another table', 'See from the counters that the lower priority runs first', 'Explain: accept passes one chain, drop ends everything'],
    },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '표가 하나일 때', en: 'With one table' },
        body: { ko: '지금 실습 방화벽에는 FAC의 표(`table inet fac`)만 있습니다. LAN PC에서 웹 서버 203.0.113.50:80으로 접속합니다.', en: 'The lab firewall has only FAC’s table (`table inet fac`). Connect from the LAN PC to the web server 203.0.113.50:80.' },
        tool: 'tcp', args: WEB,
        verify: (p) => p.ok && has(p.hits, 'fac:pol:10') ? ok({ ko: '통과. 정책 10이 셌습니다.', en: 'Passed. Policy 10 counted it.' }) : no({ ko: '통과해야 하는데 실패했습니다.', en: 'It should pass, but failed.' }),
      }),
      {
        title: { ko: 'FAC 다음에 막는 표를 넣으면', en: 'Add a table that drops after FAC' },
        body: { ko: '다른 프로그램의 표를 넣습니다. 같은 forward 훅에 있고 priority는 5입니다. FAC(priority 0)가 먼저 검사하고, 이 표가 다음에 검사해 80번을 버립니다. 실습 방화벽에만 들어가며, 실습이 끝나거나 10분이 지나면 지워집니다.', en: 'We add another program’s table. It is at the same forward hook with priority 5: FAC (priority 0) checks first, then this table drops port 80. It exists only in the lab firewall and is removed when the lab ends, or after 10 minutes.' },
        guess: { q: { ko: 'FAC의 정책 10은 허용합니다. 접속은 어떻게 될까요?', en: 'FAC’s policy 10 accepts. What happens to the connection?' }, options: [{ ko: '지나간다', en: 'It passes' }, { ko: '막힌다', en: 'It is blocked' }], answer: 1 },
        action: { label: { ko: '표를 넣고 접속하기', en: 'Add the table and connect' }, run: (k) => meet(k, 'drop-after', WEB) },
        async verify(k, ev) {
          const d = ev?.data; if (!d) return run;
          return !d.p.ok && d.fac > 0 && d.other > 0 ? ok({ ko: `막혔습니다. FAC의 허용도 ${d.fac}번, 다른 표의 차단도 ${d.other}번 셌습니다.`, en: `Blocked. FAC’s accept counted ${d.fac}, the other table’s drop counted ${d.other}.` }) : no({ ko: '예상과 다릅니다.', en: 'Not as expected.' });
        },
        explain: { ko: 'FAC의 accept는 "FAC의 체인은 통과"라는 뜻입니다. 같은 훅에 다음 체인이 있으면 그 체인이 또 검사합니다. drop은 그 자리에서 끝입니다.', en: 'FAC’s accept means "passes FAC’s chain". If another chain follows at the same hook, that one checks too. A drop ends it on the spot.' },
      },
      simStep({
        title: { ko: '시뮬레이터는 뭐라고 할까', en: 'What does the simulator say?' },
        body: { ko: '같은 패킷을 시뮬레이터에 넣습니다. 지금도 다른 표가 80번을 버리고 있습니다.', en: 'Give the simulator the same packet. The other table is still dropping port 80.' },
        guess: { q: { ko: '시뮬레이터의 답은?', en: 'The simulator’s answer?' }, options: [{ ko: '통과', en: 'Accept' }, { ko: '차단', en: 'Drop' }], answer: 0 },
        packet: { src: '192.168.10.10', dst: '203.0.113.50', proto: 'tcp', dport: 80, in_if: 'ens34' },
        verify: (r) => r.verdict === 'accept' ? ok({ ko: '시뮬레이터는 통과, 실제는 막힘. 다릅니다.', en: 'The simulator says pass, the real packet was blocked. They differ.' }) : no({ ko: `시뮬레이터: ${r.verdict}`, en: `Simulator: ${r.verdict}` }),
        explain: { ko: 'FAC의 시뮬레이터는 FAC의 규칙만 계산합니다. 다른 프로그램의 표는 모릅니다. 그래서 예측만 믿지 않고 실제 패킷과 카운터로 확인합니다.', en: 'FAC’s simulator evaluates only FAC’s rules. It does not know tables of other programs. That is why a prediction is checked with a real packet and the counters.' },
      }),
      {
        title: { ko: 'FAC보다 먼저 막으면', en: 'Drop before FAC' },
        body: { ko: '이번에는 표의 priority를 -10으로 바꿉니다. 숫자가 작은 체인이 먼저입니다.', en: 'Now the table gets priority -10. The chain with the lower number runs first.' },
        guess: { q: { ko: 'FAC의 정책 10은 이 패킷을 셀까요?', en: 'Will FAC’s policy 10 count this packet?' }, options: [{ ko: '센다', en: 'Yes' }, { ko: '세지 않는다', en: 'No' }], answer: 1 },
        action: { label: { ko: '표를 바꾸고 접속하기', en: 'Change the table and connect' }, run: (k) => meet(k, 'drop-before', WEB) },
        async verify(k, ev) {
          const d = ev?.data; if (!d) return run;
          return !d.p.ok && !d.fac && !d.def && d.other > 0 ? ok({ ko: 'FAC의 규칙은 하나도 세지 않았습니다. 패킷이 FAC까지 오지 않았습니다.', en: 'No FAC rule counted. The packet never reached FAC’s chain.' }) : no({ ko: '예상과 다릅니다.', en: 'Not as expected.' });
        },
      },
      {
        title: { ko: '왜 막혔는지 고르기', en: 'Choose the reason' },
        body: { ko: '앞의 두 실행을 나란히 놓고 봅니다.', en: 'Both runs side by side.' },
        guess: {
          q: { ko: '두 번 모두 막힌 까닭으로 맞는 것은?', en: 'Why was the packet blocked both times?' },
          options: [
            { ko: 'FAC의 정책 10이 잘못되어서', en: 'FAC’s policy 10 was wrong' },
            { ko: '한 체인이라도 drop하면 패킷은 거기서 끝나서', en: 'One chain that drops is enough: the packet ends there' },
            { ko: 'priority가 큰 체인이 항상 이겨서', en: 'The chain with the higher priority number always decides' },
          ],
          answer: 1,
        },
        action: {
          label: { ko: '두 결과 비교하기', en: 'Compare both runs' },
          async run(k) {
            const rows = ['drop-after', 'drop-before'].map((x) => k.vars[x]).filter(Boolean);
            const th = [{ ko: '막는 표의 priority', en: 'priority of the dropping table' }, { ko: 'FAC 정책 10', en: 'FAC policy 10' }, { ko: '막는 표', en: 'dropping table' }, { ko: '결과', en: 'result' }];
            return { data: rows, view: h('table.edu-table', h('thead', h('tr', th.map((x) => h('th', k.t(x))))),
              h('tbody', rows.map((d) => h('tr', h('td', h('code', String(d.prio))), h('td', k.t({ ko: `${d.fac}번 셈`, en: `counted ${d.fac}` })), h('td', k.t({ ko: `${d.other}번 셈`, en: `counted ${d.other}` })), h('td', k.t(d.p.ok ? { ko: '통과', en: 'passed' } : { ko: '막힘', en: 'blocked' })))))) };
          },
        },
        async verify(k, ev) { return ev?.data?.length === 2 ? ok({ ko: '막는 차례가 앞이든 뒤든 결과는 막힘입니다. 달라지는 것은 FAC의 카운터입니다.', en: 'Before or after, the result is blocked. What differs is FAC’s counter.' }) : no({ ko: '앞의 두 단계를 먼저 실행하세요.', en: 'Run the two steps above first.' }); },
      },
      {
        title: { ko: '다른 표가 허용하면 FAC도 열릴까', en: 'Does an accept elsewhere open FAC?' },
        body: { ko: '이번에는 다른 표가 FAC보다 먼저(priority -10) 22번을 허용합니다. FAC에는 22번을 허용하는 정책이 없습니다.', en: 'Now the other table accepts port 22 before FAC (priority -10). FAC has no policy for port 22.' },
        guess: { q: { ko: 'SSH(22) 접속은?', en: 'The SSH (22) connection?' }, options: [{ ko: '지나간다', en: 'It passes' }, { ko: '막힌다', en: 'It is blocked' }], answer: 1 },
        action: { label: { ko: '허용하는 표를 넣고 접속하기', en: 'Add the accepting table and connect' }, run: (k) => meet(k, 'accept-before', SSH) },
        async verify(k, ev) {
          const d = ev?.data; if (!d) return run;
          return !d.p.ok && d.other > 0 && d.def > 0 ? ok({ ko: '다른 표는 허용했지만 FAC의 기본 차단이 버렸습니다.', en: 'The other table accepted, FAC’s default drop dropped it.' }) : no({ ko: '예상과 다릅니다.', en: 'Not as expected.' });
        },
      },
      {
        title: { ko: '다른 표를 지우고 확인', en: 'Remove the table and check' },
        body: { ko: '넣었던 표를 지우고 웹 접속이 다시 되는지 봅니다. FAC의 표는 처음부터 바꾸지 않았습니다.', en: 'Remove the table and see that the web connection works again. FAC’s own table was never changed.' },
        action: {
          label: { ko: '표 지우고 접속하기', en: 'Remove and connect' },
          async run(k) { const gone = await k.endpoint('DELETE', '/lab/other-table'); const left = await k.endpoint('GET', '/lab/other-table'); const p = await k.run('tcp', WEB); return { view: k.view.result(p), data: { gone, left, p } }; },
        },
        async verify(k, ev) { const d = ev?.data; if (!d) return run; return d.gone.ok && !d.left.rules.length && d.p.ok ? ok({ ko: '표가 없어졌고 접속이 됩니다.', en: 'The table is gone and the connection works.' }) : no({ ko: '표가 남아 있거나 접속이 안 됩니다.', en: 'The table is still there, or the connection fails.' }); },
      },
      cleanupStep,
    ],
  },
];
