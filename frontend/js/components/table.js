// Data table: sortable columns, text search, optional toolbar slots, empty state, live update().
import { h, t } from '../core.js';
import { icon } from './icons.js';
import { empty, keepFocus } from './ui.js';

const PAGE_SIZES = [25, 50, 100, 250];

/**
 * dataTable({ columns, rows, search, toolbar, emptyTitle, emptyText, emptyAction, rowAttrs, caption, footer, pageSize })
 *   columns: [{ key, label, render?(row,i), sort?: (row)=>value | false, num?, cls?, width?, text?(row) }]
 *   search: true | (row)=>string  - adds a filter box that matches on column text.
 *   pageSize: rows per page (default 50) - only tables with a footer page; live update() keeps the page.
 * Returns { el, update(rows), setFilter(fn) }.
 */
export function dataTable(opts) {
  const { columns, search, toolbar = [], emptyTitle, emptyText, emptyAction, rowAttrs, caption, footer = true } = opts;
  let rows = opts.rows || [];
  let q = '';
  let extraFilter = null;
  let sortKey = opts.sortKey || null, sortDir = opts.sortDir || 1;
  let page = 0, pageSize = opts.pageSize || 50;
  const tbody = h('tbody');
  const thead = h('thead');
  const foot = h('div.tbl-foot');
  const textOf = typeof search === 'function' ? search
    : (r) => columns.map((c) => (c.text ? c.text(r) : r[c.key])).filter((v) => v != null).join(' ');

  function renderHead() {
    thead.replaceChildren(h('tr', columns.map((c) => {
      const sortable = c.sort !== false && !c.action;
      const th = h('th', { class: [c.num ? 'num' : null, sortable ? 'sortable' : null], style: c.width ? { width: c.width } : null, scope: 'col',
        'aria-sort': sortKey === c.key ? (sortDir > 0 ? 'ascending' : 'descending') : null,
        tabindex: sortable ? 0 : null },
      c.label ?? '', sortKey === c.key ? h('span.arrow', sortDir > 0 ? '▲' : '▼') : null);
      if (sortable) {
        const go = () => { if (sortKey === c.key) sortDir = -sortDir; else { sortKey = c.key; sortDir = 1; } page = 0; renderHead(); renderBody(); };
        th.addEventListener('click', go);
        th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
      }
      return th;
    })));
  }

  function renderBody() {
    let list = rows.slice();
    if (q) { const qq = q.toLowerCase(); list = list.filter((r) => String(textOf(r)).toLowerCase().includes(qq)); }
    if (extraFilter) list = list.filter(extraFilter);
    if (sortKey) {
      const c = columns.find((x) => x.key === sortKey);
      const get = typeof c?.sort === 'function' ? c.sort : (r) => r[sortKey];
      list.sort((a, b) => {
        const x = get(a), y = get(b);
        if (typeof x === 'number' && typeof y === 'number') return (x - y) * sortDir;
        return String(x ?? '').localeCompare(String(y ?? ''), undefined, { numeric: true }) * sortDir;
      });
    }
    const pages = footer ? Math.max(1, Math.ceil(list.length / pageSize)) : 1;
    page = Math.min(page, pages - 1);
    const shown = footer ? list.slice(page * pageSize, (page + 1) * pageSize) : list;
    if (!list.length) {
      tbody.replaceChildren(h('tr', h('td', { colspan: columns.length, style: { height: 'auto' } },
        rows.length ? empty(t('table.noMatch'), t('table.noMatchText'), null, { small: true })
          : empty(emptyTitle || t('table.empty'), emptyText || '', emptyAction, { small: true }))));
    } else {
      tbody.replaceChildren(...shown.map((r, i) => h('tr', rowAttrs ? rowAttrs(r, page * pageSize + i) : {},
        columns.map((c) => h('td', { class: [c.num ? 'num' : null, c.cls, c.action ? 'act' : null] },
          c.render ? c.render(r, page * pageSize + i) : (r[c.key] ?? '–'))))));
    }
    renderFoot(list.length, pages);
  }

  function renderFoot(n, pages) {
    const count = h('span.tf-count', n === rows.length ? t('table.count', { n: rows.length }) : t('table.countFiltered', { n, total: rows.length }));
    if (n <= PAGE_SIZES[0]) { foot.replaceChildren(count); return; }
    const go = (p) => { page = p; renderBody(); };
    const size = h('select.input.sm', { 'aria-label': t('table.pageSize'),
      onchange: (e) => { pageSize = Number(e.target.value); page = 0; renderBody(); } },
    PAGE_SIZES.map((v) => h('option', { value: v, selected: v === pageSize }, t('table.perPage', { n: v }))));
    foot.replaceChildren(count, h('span.grow'), size,
      h('span.tf-range', t('table.range', { a: page * pageSize + 1, b: Math.min(n, (page + 1) * pageSize), n })),
      h('div.tf-pager', { role: 'group', 'aria-label': t('table.pages') },
        h('button.icon-btn.sm', { type: 'button', 'aria-label': t('table.prev'), title: t('table.prev'), disabled: page === 0, onclick: () => go(page - 1) }, icon('chevron', 'flip')),
        h('span.tf-page', `${page + 1} / ${pages}`),
        h('button.icon-btn.sm', { type: 'button', 'aria-label': t('table.next'), title: t('table.next'), disabled: page >= pages - 1, onclick: () => go(page + 1) }, icon('chevron'))));
  }

  const tools = [];
  if (search) {
    const inp = h('input.input.sm', { type: 'search', placeholder: t('common.search'), 'aria-label': t('common.search'),
      oninput: (e) => { q = e.target.value; page = 0; renderBody(); } });
    tools.push(h('div.search', icon('search'), inp));
  }
  tools.push(...toolbar);
  const table = h('table.tbl', caption ? h('caption.sr-only', caption) : null, thead, tbody);
  const el = h('div.dt',
    tools.length ? h('div.tbl-toolbar', tools) : null,
    h('div.table-wrap', table),
    footer ? foot : null);
  renderHead(); renderBody();
  return {
    el, table, tbody,
    update(newRows) { rows = newRows || []; keepFocus(tbody, renderBody); },
    setFilter(fn) { extraFilter = fn; page = 0; renderBody(); },
    rows: () => rows,
  };
}
