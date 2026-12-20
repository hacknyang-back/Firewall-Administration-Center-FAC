// Thin REST client for the FAC backend. Every mutating call sends X-FAC-Request
// (CSRF guard). All functions return parsed JSON or throw ApiError.
export class ApiError extends Error {
  constructor(status, detail) { super(typeof detail === 'string' ? detail : JSON.stringify(detail)); this.status = status; this.detail = detail; }
}

// The login lives in this tab only and travels in a header. A cookie would also be sent to every other
// web server on the same host, whatever its port.
export const session = {
  get: () => sessionStorage.getItem('fac.session') || '',
  set: (tok) => (tok ? sessionStorage.setItem('fac.session', tok) : sessionStorage.removeItem('fac.session')),
};

// Practice draft: while a lab is open the server keeps its configuration apart from the administrator's.
// The education pages always use the draft; the other pages use it while the Lab is the target.
let draftOpen = false;
export const isDraftOpen = () => draftOpen;
function noteDraft(r) {
  const on = r.headers.get('x-fac-draft');
  if (!on || (on === 'open') === draftOpen) return;
  draftOpen = on === 'open';
  window.dispatchEvent(new CustomEvent('fac:draft'));
}

async function send(method, path, body, { signal, edu } = {}) {
  const opt = { method, headers: { 'X-FAC-Request': '1' }, credentials: 'same-origin', signal };
  if (session.get()) opt.headers['X-FAC-Session'] = session.get();
  if (edu || (draftOpen && target.get() === 'lab')) opt.headers['X-FAC-Draft'] = 'edu';
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api' + path, opt);
  noteDraft(r);
  if (!r.ok) {
    const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : await r.text();
    if (r.status === 401) window.dispatchEvent(new CustomEvent('fac:unauthorized'));
    throw new ApiError(r.status, data && data.detail !== undefined ? data.detail : data);
  }
  return r;
}
async function req(method, path, body, o) {
  const r = await send(method, path, body, o);
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
}
const client = (o) => ({
  get: (p, more) => req('GET', p, undefined, { ...o, ...more }),
  post: (p, b = {}) => req('POST', p, b, o),
  put: (p, b) => req('PUT', p, b, o),
  del: (p) => req('DELETE', p, undefined, o),
  blob: async (p) => (await send('GET', p, undefined, o)).blob(),
  /** a link cannot carry the session header: fetch the file, then save it or show it in a new tab */
  async download(p, name) {
    const url = URL.createObjectURL(await (await send('GET', p, undefined, o)).blob());
    Object.assign(document.createElement('a'), name ? { href: url, download: name } : { href: url, target: '_blank', rel: 'noopener' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  },
});
export const api = client({});
export const eduApi = { ...client({ edu: true }), admin: api };

// Current apply/monitor target: 'host' (this machine) or 'lab' (practice namespaces)
export const target = {
  get: () => (localStorage.getItem('fac.target') === 'lab' ? 'lab' : 'host'),
  set: (t) => { localStorage.setItem('fac.target', t); window.dispatchEvent(new CustomEvent('fac:target', { detail: t })); },
};
