// Drawer (side panel for create/edit forms), modal, and confirm dialog.
// Focus is trapped inside, Esc closes, focus returns to the opener.
// closeAll() ends every open one at once: what a dialog shows (a VPN private key) or edits belongs to the login and to
// the configuration it was opened with.
import { h, t } from '../core.js';
import { icon } from './icons.js';

const open = new Set();
/** ``keep``: leave the ones that are about the running firewall (countdown of a change), not about a form. */
export function closeAll({ keep = false } = {}) {
  const gone = [...open].filter((o) => !(keep && o.keep));
  gone.forEach((o) => o.close());
  return gone.length;
}

function trap(container, onClose) {
  const prev = document.activeElement;
  const keyHandler = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); onClose(); }
    if (e.key === 'Tab') {
      const f = [...container.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select,textarea,[tabindex]:not([tabindex="-1"])')]
        .filter((x) => x.offsetParent !== null);
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  };
  container.addEventListener('keydown', keyHandler);
  return () => { if (prev && prev.focus) prev.focus(); };
}

export function openDrawer({ title, body, footer = [], onClose, width }) {
  const scrim = h('div.scrim');
  const titleId = 'dr-' + Math.random().toString(36).slice(2, 8);
  const drawer = h('aside.drawer', { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId, style: width ? { width } : null },
    h('div.drawer-head', h('h2', { id: titleId }, title),
      h('button.icon-btn.right', { type: 'button', 'aria-label': t('common.close'), onclick: () => close() }, icon('x'))),
    h('div.drawer-body', body),
    footer.length ? h('div.drawer-foot', footer) : null);
  let restore, dirty = false, asking = false;
  const me = { close };
  open.add(me);
  function close() { open.delete(me); scrim.remove(); drawer.remove(); restore && restore(); onClose && onClose(); window.removeEventListener('hashchange', close); }
  // Esc or a click outside is easily an accident: typed values are only thrown away on request
  async function leave() {
    if (asking) return;
    asking = true;
    if (!dirty || await confirmDialog({ title: t('dlg.discardTitle'), text: t('dlg.discardText'), confirmLabel: t('dlg.discard'), danger: true })) close();
    asking = false;
  }
  const changed = (e) => { if (e.target.type !== 'search') dirty = true; };
  drawer.addEventListener('input', changed); drawer.addEventListener('change', changed);
  scrim.addEventListener('click', leave);
  document.body.append(scrim, drawer);
  restore = trap(drawer, leave);
  window.addEventListener('hashchange', close);
  setTimeout(() => { const f = drawer.querySelector('.drawer-body input, .drawer-body select, .drawer-body textarea, .drawer-body button'); (f || drawer).focus(); }, 30);
  return { close, el: drawer };
}

export function openModal({ title, body, footer = [], wide = false, onClose, dismissable = true, focusSelf = false, keep = false }) {
  const scrim = h('div.scrim');
  const titleId = 'md-' + Math.random().toString(36).slice(2, 8);
  const modal = h('div.modal', { tabindex: -1, class: wide ? 'wide' : null, role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId },
    h('div.modal-body', h('h2', { id: titleId }, title), body),
    footer.length ? h('div.modal-foot', footer) : null);
  let restore;
  const me = { close, keep };
  open.add(me);
  function close() { open.delete(me); scrim.remove(); modal.remove(); restore && restore(); onClose && onClose(); }
  if (dismissable) scrim.addEventListener('click', close);
  document.body.append(scrim, modal);
  restore = trap(modal, dismissable ? close : () => {});
  // focusSelf: a stray Enter must not decide anything (confirm/roll back)
  setTimeout(() => { const f = !focusSelf && modal.querySelector('.modal-foot .primary, .modal-foot button, input'); (f || modal).focus(); }, 30);
  return { close, el: modal };
}

export function confirmDialog({ title, text, confirmLabel, danger = false }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; m.close(); resolve(v); };
    const m = openModal({
      title, body: h('p.muted', { style: { margin: '0 0 8px' } }, text),
      footer: [
        h('button.btn', { type: 'button', onclick: () => finish(false) }, t('common.cancel')),
        h('button.btn', { type: 'button', class: danger ? 'danger solid' : 'primary', onclick: () => finish(true) }, confirmLabel || t('common.confirm')),
      ],
      onClose: () => { if (!done) { done = true; resolve(false); } },
    });
  });
}
