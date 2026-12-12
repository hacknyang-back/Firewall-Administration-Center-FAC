// trust.html: the Security & Trust record before sign-in (static data only, no /api access needed).
import { h, t, getLang, setLang, onLangChange, getTheme, setTheme } from './core.js';
import './strings.js';
import { pageHead, CAT } from './components/ui.js';
import { renderTrust } from './pages/trust.js';

const root = document.getElementById('trust');
function paint() {
  document.documentElement.lang = getLang();
  document.title = `HackNyang FAC Aegis · ${t('page.trust')}`;
  const page = h('div');
  root.replaceChildren(
    h('div.trust-public-bar',
      h('img', { src: CAT, alt: '' }), h('strong', 'HackNyang FAC Aegis'), h('span.faint', t('tr.public')), h('span.grow'),
      h('div.seg', [['ko', '한국어'], ['en', 'EN']].map(([v, l]) => h('button', { type: 'button', 'aria-pressed': String(getLang() === v), onclick: () => setLang(v) }, l))),
      h('button.btn.ghost.sm', { type: 'button', onclick: () => setTheme(getTheme() === 'dark' ? 'light' : 'dark') }, t('theme.toggle')),
      h('a.btn.sm', { href: './' }, t('tr.toLogin'))),
    page);
  renderTrust(page);
}
setTheme(getTheme(), false);
onLangChange(paint);
paint();
