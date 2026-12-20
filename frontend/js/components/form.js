// Form controls. Each control is a DOM element with a .getValue() method attached,
// so forms can be read with readForm({ key: control, ... }).
import { h, t } from '../core.js';

let uid = 0;
const nextId = (p) => `${p}-${++uid}`;

export function field(label, control, { hint, full = false, id } = {}) {
  const cid = id || control.id || (control.querySelector && control.querySelector('input,select,textarea')?.id) || nextId('f');
  const target = control.matches && control.matches('input,select,textarea') ? control : control.querySelector?.('input,select,textarea,[tabindex]');
  if (target && !target.id) target.id = cid;
  return h('div.field', { class: full ? 'full' : null },
    h('label', { for: target ? target.id : cid }, label),
    control,
    hint ? h('div.hint', hint) : null);
}

export function input(value = '', attrs = {}) {
  const el = h('input.input', { type: 'text', value: value ?? '', ...attrs });
  el.getValue = () => (attrs.type === 'number' ? (el.value === '' ? null : Number(el.value)) : el.value.trim());
  return el;
}

export function textarea(value = '', attrs = {}) {
  const el = h('textarea.textarea', attrs);
  el.value = value ?? '';
  el.getValue = () => el.value;
  return el;
}

// options: [[value,label]] or [value]
export function select(options, value, attrs = {}) {
  const el = h('select.select', attrs, options.map((o) => {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    return h('option', { value: v, selected: String(v) === String(value) }, l);
  }));
  el.getValue = () => el.value;
  return el;
}

export function toggle(label, checked, attrs = {}) {
  const inp = h('input', { type: 'checkbox', role: 'switch', checked, ...attrs });
  const el = h('label.switch', inp, h('span', label));
  el.getValue = () => inp.checked;
  el.input = inp;
  return el;
}

// One value per line (or comma separated) -> string[]
export function listInput(values = [], attrs = {}) {
  const el = textarea((values || []).join('\n'), { rows: Math.max(3, (values || []).length + 1), ...attrs });
  el.getValue = () => el.value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  return el;
}

/**
 * Multi-select with search. options: [{ value, label?, desc? }]. If `any` is true, an empty
 * selection means ['any'] and the chip shows "any".
 */
export function multiSelect(options, value = [], { any = true, placeholder, label } = {}) {
  let sel = (value || []).filter((v) => v !== 'any');
  const wrap = h('div.ms');
  const box = h('div.ms-box', { tabindex: 0, role: 'combobox', 'aria-expanded': 'false', 'aria-haspopup': 'dialog', 'aria-label': label || placeholder || '' });
  let pop = null;
  let q = '';
  function renderBox() {
    box.replaceChildren(...(sel.length ? sel.map((v) => h('span.ms-chip', v,
      h('button', { type: 'button', 'aria-label': t('common.remove') + ' ' + v, onclick: (e) => { e.stopPropagation(); sel = sel.filter((x) => x !== v); renderBox(); renderPop(); } }, '×')))
      : [h('span.ms-chip.any', any ? t('common.any') : (placeholder || t('common.none')))]));
  }
  function renderPop() {
    if (!pop) return;
    const list = options.filter((o) => !q || (o.value + ' ' + (o.label || '') + ' ' + (o.desc || '')).toLowerCase().includes(q.toLowerCase()));
    const items = pop.querySelector('.ms-items');
    items.replaceChildren(...(list.length ? list.map((o) => {
      const cb = h('input', { type: 'checkbox', checked: sel.includes(o.value) });
      const row = h('label.ms-opt', cb, h('span', o.label || o.value), o.desc ? h('span.d', o.desc) : null);
      cb.addEventListener('change', () => { sel = cb.checked ? [...sel, o.value] : sel.filter((x) => x !== o.value); renderBox(); });
      return row;
    }) : [h('div.faint', { style: { padding: '6px' } }, t('common.noOptions'))]));
  }
  function open() {
    if (pop) return;
    q = '';
    const search = h('input.input.sm', { type: 'search', placeholder: t('common.search'), 'aria-label': t('common.search'), oninput: (e) => { q = e.target.value; renderPop(); } });
    pop = h('div.ms-pop', { role: 'dialog', 'aria-label': label || placeholder || t('common.search') }, search, h('div.ms-items'));
    pop.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); close(); box.focus(); }
      const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (step) { const f = [...pop.querySelectorAll('input')]; e.preventDefault(); f[Math.min(f.length - 1, Math.max(0, f.indexOf(document.activeElement) + step))].focus(); }
      if (e.key === 'Enter' && e.target.type === 'checkbox') { e.preventDefault(); e.target.click(); } });
    wrap.appendChild(pop); wrap.classList.add('open'); box.setAttribute('aria-expanded', 'true');
    renderPop();
    setTimeout(() => search.focus(), 0);
    setTimeout(() => document.addEventListener('mousedown', outside), 0);
  }
  function close() {
    if (!pop) return;
    pop.remove(); pop = null; wrap.classList.remove('open'); box.setAttribute('aria-expanded', 'false');
    document.removeEventListener('mousedown', outside);
  }
  function outside(e) { if (!wrap.contains(e.target)) close(); }
  box.addEventListener('click', () => (pop ? close() : open()));
  box.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown') { e.preventDefault(); open(); } });
  wrap.addEventListener('focusout', (e) => { if (pop && !wrap.contains(e.relatedTarget) && e.relatedTarget) close(); });
  wrap.append(box);
  renderBox();
  wrap.getValue = () => (sel.length ? sel.slice() : (any ? ['any'] : []));
  return wrap;
}

export function readForm(controls) {
  const out = {};
  for (const [k, c] of Object.entries(controls)) out[k] = c.getValue();
  return out;
}

export function radioCards(name, options, value) {
  const el = h('div.radio-cards', { role: 'radiogroup' }, options.map(([v, l]) =>
    h('label', h('input', { type: 'radio', name, value: v, checked: v === value }), l)));
  el.getValue = () => el.querySelector('input:checked')?.value;
  return el;
}
