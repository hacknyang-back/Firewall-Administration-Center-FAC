// Edu dev harness (edu-dev.html): a minimal stand-in for the admin shell.
import { eduApi as api, target } from '/js/api.js';
import { renderEasyCenter } from '/js/edu/easy.js';
import { renderAcademy } from '/js/edu/academy.js';
import { renderLearningCenter } from '/js/edu/learning.js';
import { h } from '/js/edu/dom.js';

const qs = new URLSearchParams(location.search);
let lang = qs.get('lang') || localStorage.getItem('fac.lang') || 'ko';
const theme = qs.get('theme') || localStorage.getItem('fac.theme') || 'light';
document.documentElement.dataset.theme = theme;
const toast = (msg) => { const t = h('div.dev-toast', msg); document.body.appendChild(t); setTimeout(() => t.remove(), 2500); };
const navigate = (hash) => { location.hash = hash.startsWith('#') ? hash : '#' + hash; };

async function route() {
  const parts = (location.hash || '#/easy').replace(/^#\/?/, '').split('/').filter(Boolean);
  const page = parts[0] || 'easy';
  document.querySelectorAll('.dev-bar a[data-r]').forEach((a) => a.classList.toggle('on', a.dataset.r === page));
  document.documentElement.lang = lang;
  const ctx = { api, target, t: (k) => k, lang, h, navigate, toast, params: parts.slice(1) };
  const el = document.getElementById('view');
  if (page === 'academy') await renderAcademy(el, ctx); else if (page === 'learn') await renderLearningCenter(el, ctx); else await renderEasyCenter(el, ctx);
  window.scrollTo(0, 0);
}
document.getElementById('lang').onclick = (e) => { lang = lang === 'ko' ? 'en' : 'ko'; localStorage.setItem('fac.lang', lang); e.target.textContent = lang === 'ko' ? 'EN' : 'KO'; route(); };
document.getElementById('lang').textContent = lang === 'ko' ? 'EN' : 'KO';
document.getElementById('theme').onclick = (e) => { const d = document.documentElement; d.dataset.theme = d.dataset.theme === 'dark' ? 'light' : 'dark'; localStorage.setItem('fac.theme', d.dataset.theme); e.target.textContent = d.dataset.theme === 'dark' ? 'Light' : 'Dark'; };
window.addEventListener('hashchange', route);
route();
