/* KPI strip: the dense row of headline numbers at the top of console pages.
 *
 * Usage
 *   const strip = kpiStrip([
 *     { id:'sess', label:'Active sessions', value: 37, unit:'', note:'31 NAT', spark:[..numbers..], status:'ok'|'warn'|'bad'|null,
 *       href:'#/sessions', color:'var(--cat-1)' },
 *     ...
 *   ]);
 *   el.append(strip.el);
 *   strip.set('sess', { value: 40, spark:[...] });     // patch one cell in place (no re-layout)
 *
 * A status shows as an LED + text (never colour alone). Cells with href are links (drill-down).
 */
import { h } from '../core.js';
import { sparkline } from './charts.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));

const LED_TEXT = { ok: '●', warn: '▲', bad: '■' };

function cell(it) {
  const tag = it.href ? 'a.kpi' : 'div.kpi';
  const val = h('div.kpi-val');
  const note = h('div.kpi-note');
  const spark = h('div.kpi-spark');
  const lbl = h('div.kpi-lbl');
  const el = h(tag, { href: it.href || null, role: 'listitem', dataset: { kpi: it.id } }, lbl, val, note, spark);
  function paint(p) {
    Object.assign(it, p);
    put(lbl, it.status ? h('span.led', { class: it.status, 'aria-hidden': 'true' }, LED_TEXT[it.status] || '') : null, h('span', it.label));
    const v = it.value == null ? '–' : String(it.value);
    // a word state ("Unapplied changes") wraps at a smaller size instead of being cut with an ellipsis
    val.classList.toggle('is-text', !/^[-–\d.,\s%]/.test(v));
    val.classList.toggle('is-long', v.length > 10);   // an address: one line on a phone, in smaller figures
    val.title = v;
    put(val, h('span', v), it.unit ? h('small', it.unit) : null);
    note.textContent = it.note || '';
    note.title = it.note || '';
    put(spark, it.spark && it.spark.length > 1 ? sparkline(it.spark, { width: 72, height: 24, color: it.color || 'var(--cat-1)', label: it.label }) : '');
  }
  paint({});
  return { el, paint };
}

export function kpiStrip(items) {
  const cells = {};
  const el = h('div.kpi-strip', { role: 'list', style: { '--n': items.length } }, items.map((it) => { const c = cell({ ...it }); cells[it.id] = c; return c.el; }));
  return { el, set(id, patch) { cells[id]?.paint(patch); } };
}
