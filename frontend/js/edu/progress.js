/* Learner progress for the education area, stored in localStorage (fac.edu.*):
 *   labs    { [labId]: { done: [stepIdx], pred: { [stepIdx]: true|false } } }
 *   lessons { [lessonId]: true }        quiz.<lessonId> { [qIdx]: optionIdx }
 *   sandbox.runs  number
 * XP, level and badges are derived (never stored) so they can't drift. */
import { store } from './dom.js';
import { LABS, LAB_TRACKS } from './content/labs.js';
import { cleanupStep } from './steps.js';

export const labProgress = {
  all: () => store.get('labs', {}),
  of: (id) => ({ done: [], pred: {}, ...(store.get('labs', {})[id] || {}) }),
  set(id, v) { const a = store.get('labs', {}); a[id] = v; store.set('labs', a); },
};
export const isComplete = (lab) => labProgress.of(lab.id).done.length >= lab.steps.length;

export const LEVELS = [
  { xp: 0, name: { ko: '아기 냥이', en: 'Kitten' } },
  { xp: 120, name: { ko: '패킷 탐정', en: 'Packet detective' } },
  { xp: 350, name: { ko: '규칙 조련사', en: 'Rule wrangler' } },
  { xp: 700, name: { ko: '방화벽 보안관', en: 'Firewall sheriff' } },
  { xp: 1100, name: { ko: '네트워크 수호냥', en: 'Network guardian' } },
  { xp: 1600, name: { ko: '전설의 냥이', en: 'Legendary cat' } },
];

export const BADGES = [
  { id: 'first-packet', icon: 'pkt', title: { ko: '첫 패킷', en: 'First packet' }, desc: { ko: '실습 1 완료', en: 'Finish lab 1' }, test: (s) => s.complete.has('first-ping') },
  ...LAB_TRACKS.map((tr) => ({ id: 'track-' + tr.id, icon: 'track', title: tr.title, desc: { ko: `"${tr.title.ko}" 트랙 전부 완료`, en: `Finish every "${tr.title.en}" lab` }, test: (s) => LABS.filter((l) => l.track === tr.id && !l.sinceBadges).every((l) => s.complete.has(l.id)) })),
  { id: 'oracle', icon: 'eye', title: { ko: '예언자', en: 'Oracle' }, desc: { ko: '예측 10번 적중', en: '10 correct predictions' }, test: (s) => s.predRight >= 10 },
  { id: 'tidy', icon: 'broom', title: { ko: '깔끔쟁이', en: 'Tidy admin' }, desc: { ko: '복구 단계 3번 완료', en: 'Complete 3 restore steps' }, test: (s) => s.cleanups >= 3 },
  { id: 'detective', icon: 'mag', title: { ko: '명탐정', en: 'Detective' }, desc: { ko: '도전 과제 "고장 난 사무실" 해결', en: 'Solve the "broken office" challenge' }, test: (s) => s.complete.has('broken-office') },
  { id: 'explorer', icon: 'map', title: { ko: '탐험가', en: 'Explorer' }, desc: { ko: '자유 실험실에서 15번 실행', en: '15 runs in the sandbox' }, test: (s) => s.sandbox >= 15 },
];

export function stats() {
  const all = labProgress.all();
  let steps = 0, predRight = 0, predTotal = 0, cleanups = 0;
  const complete = new Set();
  for (const lab of LABS) {
    const p = { done: [], pred: {}, ...(all[lab.id] || {}) };
    steps += p.done.length;
    Object.values(p.pred || {}).forEach((v) => { predTotal += 1; if (v) predRight += 1; });
    if (p.done.length >= lab.steps.length) complete.add(lab.id);
    const ci = lab.steps.indexOf(cleanupStep);
    if (ci >= 0 && p.done.includes(ci)) cleanups += 1;
  }
  const lessons = Object.values(store.get('lessons', {})).filter(Boolean).length;
  const sandbox = store.get('sandbox.runs', 0);
  const xp = steps * 10 + predRight * 5 + complete.size * 30 + (complete.has('broken-office') ? 50 : 0) + lessons * 15 + Math.min(sandbox, 30) * 2;
  const s = { steps, predRight, predTotal, cleanups, complete, lessons, sandbox, xp };
  const li = LEVELS.reduce((acc, l, i) => (xp >= l.xp ? i : acc), 0);
  s.level = LEVELS[li];
  s.next = LEVELS[li + 1] || null;
  s.levelIndex = li;
  s.badges = BADGES.map((b) => ({ ...b, earned: b.test(s) }));
  return s;
}

export function bumpSandbox() { store.set('sandbox.runs', store.get('sandbox.runs', 0) + 1); }

/** labs that left a config snapshot behind (changes not restored yet) */
export function pendingSnapshots() {
  const out = [];
  try {
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      if (key && key.startsWith('fac.edu.snap.')) out.push(key.slice('fac.edu.snap.'.length));
    }
  } catch { /* ignore */ }
  return out;
}
