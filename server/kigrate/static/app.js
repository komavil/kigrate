// SPDX-License-Identifier: AGPL-3.0-or-later
/* kigrate — écrans de l'appli sur la coquille commune (ksocle, socle/coquille.js : barre du haut, menu, connexion,
   assistant de premier démarrage, Accès & sécurité, Sécurité, Alertes, menu d'aide, thème et langue). Ce fichier garde ce
   qui est propre à kigrate : construction du DOM (K.h), icônes (sprite Lucide embarqué), traduction FR → EN par
   dictionnaire, client API, liste d'objets + panneau de détail, assistants pas à pas, confirmations, suivi des opérations
   de l'appliance, états du cycle de migration. Pages : pages/*.js, contrat K.pages.<route>.render(el, params). */
'use strict';
/* global LANGUE, api, coquille, ecranPortsSocle, textes, esc, demarrerAide */
(function () {
const K = window.K = { pages: {}, cur: '', ctx: null };
/* compte connecté { utilisateur, role, totp… }, relu avant chaque confirmation d'identité : la double authentification a pu
   être activée ou désactivée entre-temps dans « Mon compte » */
K.moi = () => K.get('/api/v1/me');

/* ================================================================== langue (français / anglais)
   Langue choisie dans le menu utilisateur (commun) ; un changement recharge la page. Méthode : les textes restent écrits
   en français dans le code ; K.t() les traduit à l'affichage avec le dictionnaire static/i18n/en.json indexé par le texte
   français (« exact ») et des motifs pour les phrases construites (« patterns », groupes repassés dans K.t). K.h
   l'applique à tous les textes et attributs lisibles : aucune page n'a à appeler K.t sauf pour textContent direct ou une
   phrase à variables (K.t('… {n} …', { n })). */
K.lang = LANGUE;
let DICO = null, MOTIFS = [], CACHE = new Map();
K.locale = () => (K.lang === 'en' ? 'en-GB' : 'fr-FR');
async function chargeDico() {
  if (DICO) return;
  const r = await fetch('/static/i18n/en.json', { credentials: 'same-origin' });
  if (!r.ok) return;
  const d = await r.json();
  DICO = d.exact || {};
  MOTIFS = (d.patterns || []).map(([src, out]) => { try { return [new RegExp('^(?:' + src + ')$'), out]; } catch (_) { return null; } }).filter(Boolean);
}
function traduit(c, prof) {
  if (Object.prototype.hasOwnProperty.call(DICO, c)) return DICO[c];
  if (prof > 3 || !/[A-Za-zÀ-ÿ]/.test(c)) return null;
  for (const [re, out] of MOTIFS) {
    const m = re.exec(c);
    if (m) return out.replace(/\{(\d+)\}/g, (_, i) => { const g = m[+i]; if (g === undefined) return ''; const t = traduit(g.trim(), prof + 1); return t === null ? g : g.replace(g.trim(), t); });
  }
  return null;
}
/* K.t(texte[, variables]) : traduction du texte français (inchangé en français ou si absent du dictionnaire). */
K.t = function (s, vars) {
  if (typeof s !== 'string') return s;
  let r = s;
  if (K.lang !== 'fr' && DICO && s) {
    if (CACHE.has(s)) r = CACHE.get(s);
    else {
      const c = s.trim();
      const t = c ? traduit(c, 0) : null;
      r = t === null ? s : s.replace(c, () => t);
      if (CACHE.size > 5000) CACHE.clear();
      CACHE.set(s, r);
    }
  }
  if (vars) r = r.replace(/\{(\w+)\}/g, (m, k) => (vars[k] === undefined ? m : String(vars[k])));
  return r;
};
/* ================================================================== DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
K.h = function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = K.t(v);
      else if (k === 'title' || k === 'aria-label' || k === 'placeholder' || k === 'alt') el.setAttribute(k, K.t(String(v)));
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'vars') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c)));
  }
  return el;
};
const h = K.h;
K.clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
/* Ajout d'enfants sans piège : tableaux aplatis, null/undefined/false ignorés (Element.append écrirait « null »). */
K.add = (el, ...kids) => { for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c))); return el; };

/* Icône du sprite local : K.icon('hard-drive', 'ico-lg'). */
K.icon = function (name, cls) {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '/static/icons.svg#i-' + name);
  s.append(u);
  return s;
};

/* ================================================================== sections : icône, couleur, groupe */
/* Couleurs des icônes de section : variables de kigrate.css, une valeur par thème. */
K.SEC_VAR = { dashboard: '--c-dashboard', protect: '--c-shares', restore: '--c-snapshots', infra: '--c-disks',
  activity: '--c-volumes', system: '--c-system', danger: '--c-block' };
K.secVar = (sec) => 'var(' + (K.SEC_VAR[sec] || K.SEC_VAR.dashboard) + ')';
K.SECTIONS = [
  { key: 'assistant', label: 'Assistant', icon: 'wand-sparkles', group: 'Migration', sec: 'protect' },
  { key: 'plans', label: 'Migrations', icon: 'list-checks', group: 'Migration', sec: 'protect' },
  { key: 'migration', label: 'Migration d\'une VM', icon: 'monitor', group: 'Migration', sec: 'protect', nav: 'plans' },
  { key: 'reports', label: 'Rapports', icon: 'clipboard-check', group: 'Migration', sec: 'restore' },
  { key: 'platforms', label: 'Plateformes', icon: 'server', group: 'Infrastructure', sec: 'infra' },
  { key: 'appbackup', label: 'Sauvegarde de l\'application', icon: 'archive', group: 'Administration', sec: 'system' },
];
K.HOME = 'plans';
K.section = (key) => K.SECTIONS.find((s) => s.key === key) || K.section(K.HOME);
/* Couleur d'un élément (tuile d'objet) = couleur d'une section, suivie au changement de thème. */
K.tone = function (el, sec, prefix = '--t') { el.style.setProperty(prefix, K.secVar(sec)); return el; };
K.tile = (icon, sec, cls) => { const t = h('span', { class: 'otile' + (cls ? ' ' + cls : '') }, K.icon(icon)); if (sec) K.tone(t, sec); return t; };

/* ================================================================== formats */
/* Nombre décimal selon la langue (virgule en français, point en anglais). */
K.num = (n, d = 0) => Number(n).toFixed(d).replace('.', K.lang === 'fr' ? ',' : '.');
K.UNITS = { fr: ['o', 'Kio', 'Mio', 'Gio', 'Tio', 'Pio'], en: ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] };
K.bytes = function (n) {
  if (n === null || n === undefined || isNaN(n)) return '—';
  const u = K.UNITS[K.lang] || K.UNITS.fr; let i = 0; n = Number(n);
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return K.num(n, i ? (n < 10 ? 2 : 1) : 0) + ' ' + u[i];
};
K.gib = (n) => (n === null || n === undefined) ? '—' : K.num(n / 2 ** 30, 1) + ' ' + K.UNITS[K.lang === 'en' ? 'en' : 'fr'][3];
K.date = function (ts) {
  if (!ts) return '—';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  if (isNaN(d)) return String(ts);
  return d.toLocaleString(K.locale(), { timeZone: 'Europe/Paris', dateStyle: 'short', timeStyle: 'medium' });
};
K.ago = function (ts) {
  if (!ts) return '—';
  const t = typeof ts === 'number' ? ts * 1000 : Date.parse(ts);
  const s = Math.round((Date.now() - t) / 1000);
  if (isNaN(s)) return '—';
  const rtf = new Intl.RelativeTimeFormat(K.lang, { numeric: 'auto', style: 'short' });
  if (s < 60) return K.lang === 'fr' ? 'à l\'instant' : 'just now';
  if (s < 3600) return rtf.format(-Math.floor(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.floor(s / 3600), 'hour');
  return rtf.format(-Math.floor(s / 86400), 'day');
};
/* « 3 changements » : règles de pluriel de la langue (Intl.PluralRules : 0 et 1 au singulier en français, 1 seul en
   anglais) ; en anglais le nom est traduit (pluriel irrégulier pris dans le dictionnaire, sinon + s). */
K.plural = function (n, one, many) {
  const un = new Intl.PluralRules(K.lang).select(n) === 'one';
  if (K.lang === 'fr') return n + ' ' + (un ? one : (many || one + 's'));
  const frPl = many || one + 's';
  const pl = DICO && Object.prototype.hasOwnProperty.call(DICO, frPl) ? DICO[frPl] : K.t(one) + 's';
  return n + ' ' + (un ? K.t(one) : pl);
};
/* ================================================================== API */
class ApiError extends Error { constructor(status, detail) { super(detail); this.status = status; this.detail = detail; } }
K.ApiError = ApiError;
function detailText(d) {
  if (d === null || d === undefined) return '';
  if (typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map((x) => (x.loc ? x.loc.join('.') + ' : ' : '') + (x.msg || JSON.stringify(x))).join(' ; ');
  if (typeof d === 'object') return d.message || JSON.stringify(d);
  return String(d);
}
K.api = async function (method, url, body, opts = {}) {
  const headers = { Accept: 'application/json', 'X-Langue': LANGUE };
  const init = { method, credentials: 'same-origin', headers };
  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-Requested-With'] = 'kigrate';
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  }
  let r;
  try { r = await fetch(url, init); } catch (e) { throw new ApiError(0, 'serveur injoignable : ' + e.message); }
  let data = null;
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('json')) { try { data = await r.json(); } catch (_) { data = null; } } else if (opts.text) { data = await r.text(); }
  if (!r.ok) {
    const d = (K.lang === 'en' && data && typeof data.detail_en === 'string' ? data.detail_en : '')
      || detailText(data && data.detail !== undefined ? data.detail : data) || ('HTTP ' + r.status);
    // session absente ou finie : écran de connexion ; les autres 401 (code faux, mot de passe faux) s'affichent
    if (r.status === 401 && (!data || !data.key || data.key === 'auth.requis')) window.sessionPerdue();
    throw Object.assign(new ApiError(r.status, d), { cle: (data && data.key) || null });
  }
  return data;
};
K.get = (u) => K.api('GET', u);
K.post = (u, b) => K.api('POST', u, b === undefined ? {} : b);
K.put = (u, b) => K.api('PUT', u, b);
K.del = (u) => K.api('DELETE', u);
/* Geste protégé : le serveur redemande l'identité, la fenêtre commune la saisit, l'appel est refait avec `confirmation`.
   Rend null si la fenêtre est fermée. */
K.preuve = async function (appel) {
  try { return await avecReauth((x) => appel(x.confirmation ? { confirmation: x.confirmation } : {})); }
  catch (e) { if (e && e.name === 'AbortError') return null; throw e; }
};
/* Fichier envoyé tel quel (corps brut) ; rend la réponse JSON, ou l'erreur du serveur. */
K.upload = async function (url, file) {
  if (!file) throw new ApiError(400, K.t('Choisir le fichier.'));
  try { return await api(url, { method: 'POST', corpsBrut: file, publique: url.startsWith('/api/v1/setup/') }); }
  catch (e) { throw new ApiError(e.status, (K.lang === 'en' && e.data && e.data.detail_en) || e.message); }
};

/* ================================================================== toasts */
K.toast = function (msg, kind = 'info', ms = 5000, action) {
  let box = document.getElementById('kg-toasts');
  if (!box) { box = h('div', { id: 'kg-toasts', class: 'kg kg-toasts', 'aria-live': 'polite' }); document.body.append(box); }
  const ico = { ok: 'circle-check', error: 'circle-x', warn: 'triangle-alert', info: 'info' }[kind] || 'info';
  const t = h('div', { class: 'kg-toast kg-toast-' + kind, role: 'status' }, K.icon(ico),
    h('div', { class: 't-body' }, msg, action ? h('div', { class: 't-act' }, h('button', { class: 'btn btn-sm', type: 'button',
      onclick: () => { t.remove(); action.run(); } }, action.label)) : null));
  box.append(t);
  setTimeout(() => t.classList.add('out'), ms);
  setTimeout(() => t.remove(), ms + 400);
};
K.err = (e) => K.toast(e && (e.detail || e.message) ? (e.detail || e.message) : String(e), 'error', 9000);

/* ================================================================== modale */
K.modal = function (title, body, buttons = [], opts = {}) {
  const back = h('div', { class: 'kg modal-back' + (opts.sticky ? ' sticky' : '') });
  const close = () => { back.remove(); document.removeEventListener('keydown', onKey); if (opts.onClose) opts.onClose(); };
  const onKey = (e) => { if (e.key === 'Escape' && !opts.sticky) close(); };
  const foot = h('div', { class: 'modal-foot' });
  for (const b of buttons) {
    foot.append(h('button', {
      class: 'btn ' + (b.kind || '') + (b.left ? ' left' : ''), type: 'button', onclick: async (ev) => {
        if (b.action) {
          const btn = ev.currentTarget; btn.disabled = true;
          try { const keep = await b.action(close, btn); if (keep !== true && b.close !== false) close(); } catch (e) { K.err(e); } finally { btn.disabled = false; }
        } else close();
      }
    }, b.icon ? K.icon(b.icon) : null, b.label));
  }
  const icon = opts.icon ? K.tile(opts.icon, opts.tone || K.section(K.cur).sec) : null;
  const box = h('div', { class: 'modal ' + (opts.wide ? 'modal-wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('div', { class: 'modal-head' }, icon, h('h2', { text: title }),
      opts.sticky ? null : h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer', onclick: close }, K.icon('x'))),
    opts.raw ? body : h('div', { class: 'modal-body' }, body), buttons.length ? foot : null);
  back.append(box);
  back.addEventListener('mousedown', (e) => { if (e.target === back && !opts.sticky) close(); });
  document.body.append(back);
  document.addEventListener('keydown', onKey);
  const first = box.querySelector('.modal-body input:not([type=checkbox]):not([type=radio]):not([disabled]), .modal-body select, .modal-body textarea, .kg-wiz-main input:not([type=checkbox]):not([type=radio]):not([disabled])');
  if (first && !opts.noFocus) setTimeout(() => first.focus(), 40);
  return { close, box, foot };
};

/* ================================================================== formulaires */
K.field = function (label, input, hint) {
  return h('label', { class: 'field' }, h('span', { class: 'field-label' }, label), input, hint ? h('span', { class: 'field-hint' }, hint) : null);
};
K.input = (attrs = {}) => h('input', Object.assign({ type: 'text', class: 'input' }, attrs));
K.select = function (options, value, attrs = {}) {
  const s = h('select', Object.assign({ class: 'input' }, attrs));
  for (const o of options) {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    s.append(h('option', { value: v, selected: String(v) === String(value) }, l));
  }
  return s;
};
K.check = (label, checked, attrs = {}, hint) => {
  const i = h('input', Object.assign({ type: 'checkbox', checked }, attrs));
  return { el: h('label', { class: 'check' }, i, h('span', {}, label, hint ? h('span', { class: 'hint' }, hint) : null)), input: i };
};
K.radios = function (name, options, value) {
  const wrap = h('div', { class: 'radios' });
  for (const [v, l] of options) {
    wrap.append(h('label', { class: 'check' }, h('input', { type: 'radio', name, value: v, checked: v === value }), h('span', {}, l)));
  }
  wrap.val = () => { const c = wrap.querySelector('input:checked'); return c ? c.value : null; };
  return wrap;
};
/* Options avancées repliées par défaut. */
K.advanced = (title, ...kids) => h('details', { class: 'adv' }, h('summary', {}, K.icon('chevron-right', 'chev'), K.icon('sliders-horizontal'), title || 'Options avancées'),
  h('div', { class: 'adv-body' }, kids));
K.lines = (txt) => String(txt || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
K.row = (...cells) => h('div', { class: 'form-row' }, cells);
K.note = (txt, kind = 'info') => h('div', { class: 'note note-' + kind },
  K.icon({ warn: 'triangle-alert', ok: 'circle-check', danger: 'circle-x' }[kind] || 'info'), h('div', { class: 'note-body' }, txt));

/* ================================================================== éléments d'affichage */
K.table = function (cols, rows, opts = {}) {
  const t = h('table', { class: 'tbl' + (opts.compact ? ' tbl-compact' : '') });
  t.append(h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.cls || '' }, c.label)))));
  const tb = h('tbody');
  if (!rows.length) tb.append(h('tr', {}, h('td', { colspan: cols.length, class: 'vide' }, opts.empty || 'Aucun élément.')));
  for (const r of rows) {
    const tr = h('tr');
    for (const c of cols) {
      const v = c.render ? c.render(r) : r[c.key];
      tr.append(h('td', { class: c.cls || '' }, v === undefined || v === null || v === '' ? '—' : v));
    }
    tb.append(tr);
  }
  t.append(tb);
  return h('div', { class: 'tbl-wrap' }, t);
};
K.card = (title, body, actions, icon) => h('section', { class: 'card' },
  h('div', { class: 'card-head' }, icon ? K.icon(icon) : null, h('h3', { class: 'card-title' }, title), actions ? h('div', { class: 'card-actions' }, actions) : null),
  h('div', { class: 'card-body' }, body));
/* Bouton : K.btn(libellé, action, classes, attributs, icône). L'action asynchrone désactive le bouton pendant son exécution. */
K.btn = (label, onclick, kind = '', attrs = {}, icon) => h('button', Object.assign({ class: 'btn ' + kind, type: 'button', onclick: async (e) => {
  const b = e.currentTarget; b.disabled = true; try { await onclick(e); } catch (er) { K.err(er); } finally { b.disabled = false; }
} }, attrs), icon ? K.icon(icon) : null, label);
K.badge = (txt, kind = '') => h('span', { class: 'badge ' + (kind ? 'badge-' + kind : '') }, txt);
/* Pastille d'état avec icône : kind = ok | warn | danger | info | off | acc | pending. */
K.pill = function (txt, kind = 'off', icon) {
  const ico = icon === false ? null : (icon || { ok: 'circle-check', warn: 'triangle-alert', danger: 'circle-x', info: 'info', off: 'circle-minus', pending: 'clock', acc: 'circle-dot' }[kind]);
  return h('span', { class: 'pill pill-' + kind }, ico ? K.icon(ico) : null, txt);
};
K.bar = function (p, kind) {
  p = Math.max(0, Math.min(100, Math.round(p || 0)));
  const k = kind || (p >= 90 ? 'danger' : p >= 80 ? 'warn' : 'ok');
  const fill = h('span', { class: 'bar-fill bar-' + k }); fill.style.width = p + '%';
  return h('span', { class: 'bar', role: 'meter', 'aria-valuenow': p, 'aria-valuemin': 0, 'aria-valuemax': 100 }, fill);
};
K.loading = (txt) => h('div', { class: 'loading' }, h('span', { class: 'spin' }), txt || 'Chargement…');
K.kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v)]));
/* État vide soigné : icône, titre, texte, actions. */
K.empty = (icon, title, text, actions, small) => h('div', { class: 'empty' + (small ? ' empty-sm' : '') },
  h('div', { class: 'empty-ico' }, K.icon(icon)), h('h3', {}, title), text ? h('p', {}, text) : null,
  actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'btn-row' }, actions) : null);
K.summary = (rows) => h('dl', { class: 'summary' }, rows.filter(Boolean).map(([k, v]) => h('div', { class: 'sum-row' }, h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v))));
K.rel = (icon, main, sub, href) => h(href ? 'a' : 'div', { class: 'rel', href }, K.icon(icon), h('div', { class: 'r-main' }, main, sub ? h('div', { class: 'r-sub' }, sub) : null),
  href ? K.icon('chevron-right', 'ico-sm') : null);
K.dsection = (title, icon, ...kids) => h('div', { class: 'detail-section' }, h('h4', {}, icon ? K.icon(icon) : null, title), kids);

/* ================================================================== en-tête de page (même gabarit que les pages communes) */
K.pageHead = function (title, sub, actions, opts = {}) {
  const s = K.section(K.cur);
  return h('header', { class: 'ph' },
    h('div', { class: 'ph-txt' }, h('h1', {}, title || s.label), sub ? h('div', { class: 'sub' }, sub) : null),
    actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'ph-actions' }, actions) : null,
    // bandeau de chiffres clés : libellé au-dessus, valeur en dessous
    opts.stats && opts.stats.length ? h('div', { class: 'ph-stats' }, opts.stats.filter(Boolean).map(([, val, lbl]) =>
      h('span', { class: 'stat-chip' }, h('span', { class: 's-lbl' }, lbl), h('b', {}, val)))) : null);
};

/* ================================================================== liste d'objets + panneau de détail
   K.master(el, { groups: [{ key, title, icon, items, cols, id(item), row(item) → { icon, tone, name, sub, cols: [[k, v]], end: [..],
   deleted }, empty: node, actions: [..] }], detail(item, group) → { icon, tone, title, sub, status, body, actions },
   search: true, filters: [{ key, label, icon, test(item, group) }], tools: [..] })
   La sélection est gardée dans l'URL (« sel=<groupe>:<id> »). */
K.master = function (el, o) {
  const q = K.params().q;
  let filtre = q.get('f') || 'all', texte = '';
  let sel = q.get('sel') || '';
  const split = h('div', { class: 'split' });
  const list = h('div', { class: 'olist' });
  const pane = h('aside', { class: 'detail-wrap' });
  split.append(list, pane);
  const setUrl = () => {
    const { path, q: qq } = K.params();
    if (sel) qq.set('sel', sel); else qq.delete('sel');
    if (filtre !== 'all') qq.set('f', filtre); else qq.delete('f');
    const s = qq.toString();
    history.replaceState(null, '', '#/' + path + (s ? '?' + s : ''));
  };
  const findSel = () => {
    if (!sel) return null;
    const i = sel.indexOf(':'); const gk = sel.slice(0, i), id = sel.slice(i + 1);
    const g = o.groups.find((x) => x.key === gk);
    const it = g && g.items.find((x) => String(g.id(x)) === id);
    return it ? { g, it } : null;
  };
  const drawDetail = () => {
    K.clear(pane);
    const f = findSel();
    split.classList.toggle('has-detail', !!f);
    list.querySelectorAll('.orow').forEach((r) => r.classList.toggle('sel', r.dataset.sel === sel));
    if (!f) return;
    const d = o.detail(f.it, f.g);
    const tile = K.tile(d.icon, d.tone, 'otile-lg');
    pane.append(h('section', { class: 'kg-detail', 'aria-label': 'Détail' },
      h('div', { class: 'kg-detail-head' }, tile, h('div', { class: 'dh-txt' }, h('h2', {}, d.title), d.sub ? h('div', { class: 'dh-sub' }, d.sub) : null,
        d.status ? h('div', { class: 'btn-row' }, d.status) : null),
      h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer le détail', onclick: () => { sel = ''; setUrl(); drawDetail(); } }, K.icon('x'))),
      h('div', { class: 'kg-detail-body' }, d.body),
      d.actions && [].concat(d.actions).filter(Boolean).length ? h('div', { class: 'kg-detail-foot' }, d.actions) : null));
  };
  const match = (it, g) => {
    if (filtre !== 'all') { const f = (o.filters || []).find((x) => x.key === filtre); if (f && !f.test(it, g)) return false; }
    if (texte) return JSON.stringify(it).toLowerCase().includes(texte);
    return true;
  };
  const drawList = () => {
    K.clear(list);
    for (const g of o.groups) {
      const items = g.items.filter((it) => match(it, g));
      if (g.hideIfEmpty && !g.items.length) continue;
      const box = h('section', { class: 'ogroup' });
      box.append(h('div', { class: 'ogroup-head' }, K.icon(g.icon), h('h3', {}, g.title, h('span', { class: 'count' }, '(' + items.length + (items.length !== g.items.length ? '/' + g.items.length : '') + ')')),
        g.actions ? h('div', { class: 'btn-row' }, g.actions) : null));
      if (!g.items.length) box.append(g.empty || K.empty(g.icon, 'Aucun élément', '', null, true));
      else if (!items.length) box.append(K.empty('search', 'Aucun résultat', 'Aucun élément ne correspond au filtre.', null, true));
      for (const it of items) {
        const r = g.row(it);
        const key = g.key + ':' + g.id(it);
        const row = h('div', { class: 'orow' + (r.deleted ? ' deleted' : ''), tabindex: 0, role: 'button', dataset: { sel: key },
          vars: { '--cols': String(g.cols || (r.cols || []).length) },
          onclick: () => { sel = sel === key ? '' : key; setUrl(); drawDetail(); },
          onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.click(); } } },
        K.tile(r.icon, r.tone),
        h('div', { class: 'o-main' }, h('div', { class: 'o-name', title: r.name }, r.name), r.sub ? h('div', { class: 'o-sub', title: typeof r.sub === 'string' ? r.sub : '' }, r.sub) : null),
        (r.cols || []).map(([k, v]) => h('div', { class: 'o-col' }, h('span', { class: 'k' }, k), h('span', { class: 'v' }, v === null || v === undefined || v === '' ? '—' : v))),
        h('div', { class: 'o-end' }, r.end || []), K.icon('chevron-right', 'chev'));
        box.append(row);
      }
      list.append(box);
    }
    drawDetail();
  };
  if (o.search !== false || (o.filters && o.filters.length) || o.tools) {
    const tb = h('div', { class: 'toolbar' });
    if (o.search !== false) {
      const inp = K.input({ type: 'search', 'aria-label': 'Filtrer la liste', title: 'Filtrer la liste' });
      inp.addEventListener('input', () => { texte = inp.value.trim().toLowerCase(); drawList(); });
      tb.append(h('div', { class: 'search' }, K.icon('search'), inp));
    }
    if (o.filters && o.filters.length) {
      const all = [{ key: 'all', label: 'Tout', icon: 'list' }].concat(o.filters);
      const chips = h('div', { class: 'chips' }, all.map((f) => {
        const n = f.key === 'all' ? o.groups.reduce((a, g) => a + g.items.length, 0) : o.groups.reduce((a, g) => a + g.items.filter((it) => f.test(it, g)).length, 0);
        return h('button', { type: 'button', class: 'chip' + (filtre === f.key ? ' on' : ''), dataset: { k: f.key },
          onclick: (e) => { filtre = f.key; chips.querySelectorAll('.chip').forEach((c) => c.classList.toggle('on', c === e.currentTarget)); setUrl(); drawList(); } },
        f.icon ? K.icon(f.icon) : null, f.label, h('span', { class: 'n' }, String(n)));
      }));
      tb.append(chips);
    }
    K.add(tb, h('div', { class: 'tb-spacer' }), o.tools || []);
    el.append(tb);
  }
  el.append(split);
  drawList();
  return { redraw: drawList };
};

/* ================================================================== assistant pas à pas
   K.wizard({ title, icon, tone, steps: [{ title, lead, render(ctx) → node, collect(ctx) → message d'erreur | undefined }],
   finish: [{ label, kind, icon, action(ctx) }] }) — le dernier pas est en général un récapitulatif. */
K.wizard = function (o) {
  const ctx = o.ctx || {};
  let i = 0;
  // pas sautés selon le contexte (skip(ctx) vrai) : ex. assistant HA, rôle « témoin » sans réseau ni disque
  const vis = () => o.steps.filter((s) => !s.skip || !s.skip(ctx));
  const steps = h('ol', { class: 'wiz-steps' });
  const main = h('div', { class: 'kg-wiz-main' });
  const body = h('div', { class: 'kg-wiz' }, steps, main);
  const btnPrev = h('button', { class: 'btn', type: 'button' }, K.icon('chevron-left'), 'Précédent');
  const btnNext = h('button', { class: 'btn btn-primary', type: 'button' }, 'Suivant', K.icon('chevron-right'));
  const finBtns = (o.finish || []).map((f) => h('button', { class: 'btn ' + (f.kind || 'btn-primary'), type: 'button' }, f.icon ? K.icon(f.icon) : null, f.label));
  const m = K.modal(o.title, body, [], { wide: true, raw: true, icon: o.icon, tone: o.tone, noFocus: true });
  const foot = h('div', { class: 'modal-foot' }, h('button', { class: 'btn btn-ghost left', type: 'button', onclick: () => m.close() }, 'Annuler'), btnPrev, btnNext, finBtns);
  m.box.append(foot);
  const draw = () => {
    K.add(K.clear(steps), vis().map((s, k) => h('li', { class: 'wiz-step' + (k === i ? ' cur' : k < i ? ' done' : '') },
      h('span', { class: 'n' }, k < i ? K.icon('check') : String(k + 1)), h('span', { class: 't' }, s.title))));
    const s = vis()[i];
    K.add(K.clear(main), h('h3', {}, s.title), s.lead ? h('p', { class: 'kg-wiz-lead' }, s.lead) : null, s.render(ctx));
    btnPrev.hidden = i === 0;
    const last = i === vis().length - 1;
    btnNext.hidden = last;
    finBtns.forEach((b) => { b.hidden = !last; });
    const first = main.querySelector('input:not([type=checkbox]):not([type=radio]):not([disabled]), select, textarea');
    if (first) setTimeout(() => first.focus(), 30);
  };
  const collect = async () => {
    const s = vis()[i];
    if (!s.collect) return true;
    try {
      const err = await s.collect(ctx);
      if (err) { K.toast(err, 'error'); return false; }
    } catch (e) { K.err(e); return false; }
    return true;
  };
  btnPrev.addEventListener('click', () => { if (vis()[i].collect) { try { vis()[i].collect(ctx, true); } catch (_) { /* retour sans contrôle */ } } i--; draw(); });
  btnNext.addEventListener('click', async () => { if (await collect()) { i++; draw(); } });
  finBtns.forEach((b, k) => b.addEventListener('click', async () => {
    if (!(await collect())) return;
    b.disabled = true;
    try { const keep = await o.finish[k].action(ctx); if (keep !== true) m.close(); } catch (e) { K.err(e); } finally { b.disabled = false; }
  }));
  draw();
  return m;
};

/* ================================================================== confirmations
   K.confirmDanger : suppression (saisir le nom de l'objet) ; K.confirm : opération qui touche la production. */
K.confirmDanger = function (title, message, name, onok) {
  const inp = K.input({ autocomplete: 'off', spellcheck: 'false' });
  const body = h('div', {}, K.note(message, 'danger'), K.field(h('span', {}, 'Saisir ', h('code', {}, name), ' pour confirmer'), inp));
  K.modal(title, body, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Confirmer', kind: 'btn-danger-fill', icon: 'triangle-alert', action: async () => {
    if (inp.value !== name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
    await onok();
  } }], { icon: 'triangle-alert', tone: 'danger' });
};
K.confirm = function (title, message) {
  return new Promise((resolve) => {
    let ok = false;
    K.modal(title, K.note(message, 'warn'), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Confirmer', kind: 'btn-primary', icon: 'check', action: () => { ok = true; } },
    ], { icon: 'triangle-alert', onClose: () => resolve(ok) });
  });
};


/* ================================================================== libellés et états propres à kigrate */
/* Durée lisible (RPO, âge d'un point) : « 3 h 12 », « 2 j 4 h », « 45 s ». */
K.span = function (s) {
  if (s === null || s === undefined) return '—';
  s = Math.max(0, Math.floor(s));
  const j = K.lang === 'fr' ? ' j' : ' d';
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.floor(s / 60) + ' min';
  if (s < 86400) return Math.floor(s / 3600) + ' h ' + String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  return Math.floor(s / 86400) + j + ' ' + Math.floor((s % 86400) / 3600) + ' h';
};
K.secs = (s) => (s === null || s === undefined) ? '—' : K.num(s, s < 10 ? 1 : 0) + ' s';
/* États d'une migration (cycle) et sessions. */
K.MIG_STATE = { inventoriee: ['Inventoriée', 'off', 'list'], synchro: ['Répliquée', 'ok', 'refresh-cw'], test: ['En test', 'info', 'badge-check'],
  basculee: ['Basculée', 'warn', 'arrow-right'], retour: ['Revenue sur la source', 'info', 'undo-2'], migree: ['Migrée', 'ok', 'circle-check'] };
K.migState = (st) => { const [l, k, i] = K.MIG_STATE[st] || [st, 'off']; return K.pill(l, k, i); };
const SESS_STATE = { 'en attente': ['pending', 'clock'], 'en cours': ['info', 'activity'], 'réussie': ['ok'], 'échec': ['danger'], 'annulée': ['off'] };
K.sessState = (st) => { const [k, i] = SESS_STATE[st] || ['off']; return K.pill(st, k, i); };
K.KIND_LABEL = { 'mig-sync': 'Réplication', 'mig-prepare': 'Préparation de l\'invité', 'mig-test': 'Test de migration', 'mig-test-cancel': 'Annulation du test',
  'mig-cutover': 'Bascule', 'mig-rollback': 'Annulation de la bascule', 'mig-recover': 'Reprise après interruption', 'mig-confirm-return': 'Confirmation du retour', 'mig-confirm': 'Confirmation de la migration', 'mig-vmotion': 'vMotion entre vCenter', plan: 'Opération de plan' };
K.OP_LABEL = { sync: 'Répliquer maintenant', prepare: 'Préparer l\'invité', test: 'Tester', 'test-cancel': 'Annuler le test', cutover: 'Basculer',
  rollback: 'Annuler la bascule', recover: 'Reprendre l\'opération', 'confirm-return': 'Confirmer le retour', confirm: 'Confirmer la migration', vmotion: 'Migrer par vMotion' };
K.OP_ICON = { sync: 'refresh-cw', prepare: 'sliders-horizontal', test: 'badge-check', 'test-cancel': 'circle-slash', cutover: 'arrow-right', rollback: 'undo-2', recover: 'refresh-cw',
  'confirm-return': 'check', confirm: 'circle-check', vmotion: 'git-compare-arrows' };
/* Opérations possibles selon l'état (même table que le moteur). */
K.OPS_FOR = { inventoriee: ['prepare', 'sync'], synchro: ['sync', 'prepare', 'test', 'cutover'], test: ['test-cancel'], basculee: ['sync', 'rollback', 'confirm'],
  retour: ['sync', 'confirm-return', 'test', 'cutover'], migree: [] };
K.OP_DANGER = { cutover: 1, rollback: 1, confirm: 1, vmotion: 1 };
/* Bascule ou annulation interrompue : la reprise d'abord, le moteur refuse tout le reste. */
/* Plan en vMotion entre vCenter : une seule opération, la migration à chaud. */
K.opsFor = (m) => ((m.repl || {}).pending ? ['recover'] : m.method === 'vmotion' ? ((m.state === 'inventoriee' || m.state === 'synchro') ? ['vmotion'] : []) : (K.OPS_FOR[m.state] || []));
K.checkPill = (c) => K.pill((c.kind || '').toUpperCase() + ' ' + (c.ok ? 'OK' : K.t('échec')), c.ok ? 'ok' : 'danger', c.ok ? 'check' : 'x');

/* ================================================================== suivi d'une session de l'appliance
   (GET /api/v1/sessions/{id} une fois par seconde : état, progression, journal) */
K.watchSession = function (sid, title, opts = {}) {
  return new Promise((resolve) => {
    const log = h('pre', { class: 'joblog' });
    const status = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' ', K.t('En attente…'));
    const prog = h('div', { class: 'sess-prog' });
    const extra = h('div');
    let fini = false, timer = null, vu = 0;
    const m = K.modal(title, h('div', {}, status, prog, log, extra), [
      { label: 'Annuler l\'opération', kind: 'btn-danger left', icon: 'circle-slash', close: false, action: async () => {
        await K.post('/api/v1/sessions/' + encodeURIComponent(sid) + '/cancel'); K.toast('Annulation demandée.', 'info'); return true;
      } },
      { label: 'Fermer', action: () => { if (!fini) K.toast('L\'opération continue en arrière-plan ; son état reste affiché sur la page de la migration.'); } },
    ], { wide: true, icon: opts.icon || 'activity', onClose: () => { clearTimeout(timer); if (!fini) resolve(null); } });
    async function tick() {
      let s;
      try { s = await K.get('/api/v1/sessions/' + encodeURIComponent(sid)); } catch (e) {
        K.clear(status).append(K.pill(K.t('Suivi impossible : ') + (e.detail || e.message), 'danger')); return;
      }
      const txt = s.log || '';
      if (txt.length > vu) { log.append(txt.slice(vu).split('\n').map((l) => K.t(l)).join('\n')); vu = txt.length; log.scrollTop = log.scrollHeight; }
      K.clear(prog).append(K.bar((s.progress || 0) * 100, 'ok'), h('span', { class: 'muted' }, Math.round((s.progress || 0) * 100) + ' %'));
      if (s.state === 'en attente' || s.state === 'en cours') {
        K.clear(status).append(h('span', { class: 'spin' }), ' ', K.sessState(s.state));
        timer = setTimeout(tick, 1000); return;
      }
      fini = true;
      const ann = m.foot.querySelector('.btn-danger'); if (ann) ann.remove();   // session terminée : plus rien à annuler
      K.add(K.clear(status), K.sessState(s.state), s.ended && s.started ? h('span', { class: 'muted' }, ' ', K.t('en {d}', { d: K.span(s.ended - s.started) })) : null);
      if (s.error) extra.append(K.note(s.error, 'danger'));
      if (opts.onDone) { try { opts.onDone(s, extra, m); } catch (_) { /* affichage seulement */ } }
      resolve(s);
    }
    tick();
  });
};

/* ================================================================== écrans dans la coquille commune */
K.go = (route) => { if (location.hash !== '#/' + route) location.hash = '#/' + route; else K.refresh(); };
K.params = function () {
  const hsh = location.hash.replace(/^#\/?/, '');
  const [path, qs] = hsh.split('?');
  return { path: path || '', q: new URLSearchParams(qs || '') };
};

/* Écran de kigrate dans la zone de page de la coquille (ou dans une étape de l'assistant de configuration : sans
   en-tête). Dessiné à part puis posé d'un coup : un rafraîchissement ne fait ni clignoter ni défiler la page. */
function ecran(s) {
  return { titre: 'kg.' + s.key, role: 'admin', nav: s.nav || s.key, fn: async (zone, ctx) => {
    zone.classList.add('kg');
    zone.dataset.section = s.sec;
    let seq = 0, minuteur = null;
    const fermerFenetres = () => document.querySelectorAll('.modal-back:not(.sticky)').forEach((m) => m.remove());
    async function dessiner() {
      const n = ++seq;
      K.cur = s.key;
      clearTimeout(minuteur);
      const neuf = h('div');
      try { await K.pages[s.key].render(neuf, ctx.integre ? ctx.params : K.params().q); } catch (e) {
        if (!ctx.actif() || n !== seq || e.status === 401) return;
        K.clear(neuf);
        K.add(neuf, K.pageHead(null, null), K.note(K.t('Erreur : ') + (e.detail || e.message), 'danger'));
      }
      if (!ctx.actif() || n !== seq) return;
      if (ctx.integre) neuf.querySelectorAll('.ph').forEach((x) => x.remove());
      zone.style.minHeight = zone.offsetHeight + 'px';
      zone.replaceChildren(...neuf.childNodes);
      requestAnimationFrame(() => { zone.style.minHeight = ''; });
    }
    K.refresh = dessiner;
    K.ctxEcran = ctx;
    /* rafraîchissement périodique (opération en cours) : attend la fermeture d'une fenêtre, s'arrête avec la page */
    K.autoRefresh = (ms) => {
      clearTimeout(minuteur);
      minuteur = setTimeout(() => {
        if (!ctx.actif()) return;
        if (!document.hidden && !document.querySelector('.modal-back')) dessiner(); else K.autoRefresh(ms);
      }, ms);
    };
    ctx.surNettoyage(() => { seq++; clearTimeout(minuteur); if (!ctx.integre) fermerFenetres(); });
    zone.replaceChildren(K.loading());
    await dessiner();
  } };
}

/* Proposition de la première ouverture de session (compte créé par les propriétés du déploiement) : restaurer une
   sauvegarde ou la planifier. */
let propose = false;
async function premiereSession() {
  if (propose) return;
  propose = true;
  let st;
  try { st = await K.get('/api/v1/appbackup/status'); } catch (_) { return; }
  if (st.premier && K.cur !== 'appbackup') K.abPremier();
}

const MARQUE = (grand) => `<span class="marque kg-marque${grand ? ' marque-lg kg-marque-lg' : ''}"><img class="kg-sombre" src="/static/logo.svg" alt=""><img class="kg-clair" src="/static/logo-clair.svg" alt=""><span class="product"><b>k</b>igrate</span></span>`;
/* icône du sprite dans le menu de la coquille (qui attend un <svg class="ico">) */
const ico = (nom) => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><use href="/static/icons.svg#i-${nom}"/></svg>`;

async function demarrer() {
  if (K.lang === 'en') { try { await chargeDico(); } catch (_) { /* textes en français */ } }
  const en = (fr) => (K.lang === 'en' ? K.t(fr) : fr);
  const cle = (c, fr) => [c, fr, en(fr)];
  textes([...K.SECTIONS.map((s) => cle('kg.' + s.key, s.label)), cle('kg.g.migration', 'Migration'),
    // profil léger : un seul compte, sans SSO ni annuaire
    cle('cnx.feat_acces', 'Double authentification (TOTP)'),
    cle('wiz.compte_lead', 'Seul compte de kigrate : il administre l\'appliance et ses migrations.'),
    cle('ong.comptes_lead', 'Un seul compte, l\'administrateur. Mot de passe et double authentification : Mon compte.'),
    cle('ac.locaux_sous', 'compte unique, double authentification facultative'),
    cle('ong.totp_lead', 'Code à 6 chiffres d\'une application d\'authentification, demandé après le mot de passe. Il s\'active et se retire dans Mon compte.'),
    cle('kg.e.sauvegarde', 'Sauvegarde planifiée'),
    cle('cnx.tagline', 'Migration des machines virtuelles de VMware vSphere vers Proxmox VE et entre vCenter : réplication continue, test en réseau isolé, bascule mesurée, retour possible avec les écritures conservées.'),
    cle('apropos.desc', 'Migration des machines virtuelles de VMware vSphere vers Proxmox VE et entre vCenter. Les noms et logos cités sont des marques de leurs propriétaires respectifs ; logos Simple Icons, CC0.')]);
  const entree = (k) => { const s = K.section(k); return { route: k, cle: 'kg.' + k, ico: ico(s.icon), role: 'admin' }; };
  const ecrans = Object.fromEntries(K.SECTIONS.map((s) => [s.key, ecran(s)]));
  // étape « Sauvegarde » de l'assistant de configuration : page de kigrate, pas celle du socle
  ecrans.sauvegarde = Object.assign({}, ecrans.appbackup, { nav: 'appbackup' });
  ecrans.ports = { titre: 'adm.ports', role: 'reader', fn: (page, ctx) => ecranPortsSocle(page, ctx) };
  window.SOCLE = {
    appli: 'kigrate', accueil: '#/' + K.HOME, marque: MARQUE,
    fonctions: [['refresh-cw', 'Réplication pendant que la VM tourne'], ['badge-check', 'Test en réseau isolé'], ['arrow-right', 'Bascule mesurée'],
      ['undo-2', 'Retour sur la source sans perte']].map(([i, l]) => ico(i) + esc(en(l))),
    ecrans,
    etapesInstallation: [{ id: 'sauvegarde', titre: 'kg.e.sauvegarde', rendre: K.etapeSauvegarde }],
    restaurer: K.restaurerAssistant,
  };
  coquille({
    nom: 'kigrate', logo: '/static/logo.svg',
    menu: [{ titre: 'kg.g.migration', couleur: 'ico-green', entrees: ['assistant', 'plans', 'reports'].map(entree) }],
    adminEnPlus: [Object.assign(entree('platforms'), { avant: 'ports' }), Object.assign(entree('appbackup'), { avant: 'alerts' })],
    ecrans, entree: premiereSession,
    sortie: () => document.querySelectorAll('.modal-back:not(.sticky)').forEach((m) => m.remove()),
  });
  demarrerAide();            // menu d'aide sur le logo : la barre du haut vient d'être créée
}
window.addEventListener('DOMContentLoaded', demarrer);
})();
