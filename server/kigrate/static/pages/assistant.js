/* kigrate — assistant de migration, une étape par page :
   1. Plateformes · 2. Réseaux · 3. Dossiers · 4. Pools de ressources · 5. Stockages · 6. Sélection des VM ·
   7. Options et contrôles · 8. Résumé.
   Pages 2 à 5 : objets de la source à gauche, de la destination à droite, liaisons tracées entre les deux (cliquer un
   objet source puis un objet cible, ou glisser-déposer) ; « Créer l'équivalent » ajoute à droite un objet à créer
   sur la cible. Chaque liaison est enregistrée tout de suite (correspondances de l'appliance). Le brouillon de
   l'assistant est gardé dans la session du navigateur. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const SVGNS = 'http://www.w3.org/2000/svg';
  const STEPS = [
    { key: 'platforms', title: 'Plateformes', icon: 'server' },
    { key: 'network', title: 'Réseaux', icon: 'network' },
    { key: 'folder', title: 'Dossiers', icon: 'folder-tree' },
    { key: 'rpool', title: 'Pools de ressources', icon: 'layers' },
    { key: 'datastore', title: 'Stockages', icon: 'database' },
    { key: 'vms', title: 'Sélection des VM', icon: 'monitor' },
    { key: 'options', title: 'Options et contrôles', icon: 'sliders-horizontal' },
    { key: 'summary', title: 'Résumé', icon: 'clipboard-check' },
  ];
  const KEY = 'kigrate.assistant';
  const load = () => { try { return JSON.parse(sessionStorage.getItem(KEY)) || {}; } catch (_) { return {}; } };
  const save = (d) => { try { sessionStorage.setItem(KEY, JSON.stringify(d)); } catch (_) { /* stockage indisponible */ } };
  const inv = {};
  async function inventory(eid, refresh) {
    if (!inv[eid] || refresh) inv[eid] = await K.get('/api/v1/endpoints/' + enc(eid) + '/inventory' + (refresh ? '?refresh=true' : ''));
    return inv[eid];
  }
  const ident = (s, n) => (s.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'kigrate').slice(0, n || 32);
  const vnetId = (tag, name) => (tag ? ('kgv' + tag) : ('kg' + name.toLowerCase().replace(/[^a-z0-9]/g, ''))).slice(0, 8);

  /* Périmètre : objets de la source utilisés par les VM du centre de données choisi (étape 1). Les autres restent
     visibles par « Afficher tous les objets », sans être exigés. */
  function scope(src, dc) {
    const fold = new Map(src.folders.map((f) => [f.ref, f]));
    const inDc = (ref) => { let f = fold.get(ref); while (f) { if (f.kind === 'datacenter') return f.name === dc; f = fold.get(f.parent); } return false; };
    const vms = src.vms.filter((v) => inDc(v.folder));
    const pools = new Map(src.pools.map((p) => [p.ref, p]));
    const rp = new Set();
    for (const v of vms) { let p = pools.get(v.pool); while (p) { rp.add(p.ref); p = pools.get(p.parent); } }
    return { vms, networks: new Set(vms.flatMap((v) => v.networks)), datastores: new Set(vms.flatMap((v) => v.datastores)),
      folders: new Set(src.folders.filter((f) => inDc(f.ref)).map((f) => f.ref)), pools: rp, inDc };
  }
  K.kigrateScope = scope;

  /* ---------------------------------------------------------------- objets source / cible par type */
  function sides(kind, src, dst, sc) {
    const L = [], R = [];
    if (kind === 'network') {
      const seen = new Set();
      const parents = new Map();
      for (const n of src.networks) if (n.kind === 'vswitch' || n.kind === 'vds') parents.set(n.ref, n);
      const groups = new Map();
      for (const n of src.networks) {
        if (n.kind !== 'portgroup' && n.kind !== 'dvportgroup' && n.kind !== 'nsx') continue;
        if (seen.has(n.name) || (sc && !sc.networks.has(n.name))) continue;
        seen.add(n.name);
        const p = parents.get(n.parent);
        const gk = p ? (p.kind === 'vds' ? 'vDS ' + p.name : 'vSwitch ' + p.name) : K.t('Segments NSX');
        if (!groups.has(gk)) groups.set(gk, []);
        const vlan = typeof n.vlan === 'number' ? n.vlan : null;
        groups.get(gk).push({ ref: n.name, label: n.name, sub: n.trunk ? K.t('trunk') : vlan ? 'VLAN ' + vlan : K.t('sans VLAN'), vlan, icon: 'ethernet-port',
          note: n.note, vms: n.vms });
      }
      for (const [g, items] of groups) { L.push({ group: g, icon: g.startsWith('vDS') ? 'share-2' : 'network' }); L.push(...items); }
      if (dst.kind === 'proxmox') {
        for (const b of dst.networks.bridges) {
          R.push({ ref: b.name, label: b.name, sub: (b.vlan_aware ? K.t('pont VLAN aware') : K.t('pont')) + (b.ports.length ? ' · ' + b.ports.join(' ') : ''), icon: 'network', bridge: true, vlanAware: b.vlan_aware });
          for (const v of dst.networks.vnets) {
            const z = dst.networks.zones.find((x) => x.zone === v.zone);
            if (z && z.bridge === b.name) R.push({ ref: v.vnet, label: v.vnet, sub: 'VNet SDN · VLAN ' + (v.tag || '—') + (v.alias ? ' · ' + v.alias : ''), icon: 'ethernet-port', depth: 1, vlan: v.tag });
          }
        }
      } else {
        const seen2 = new Set();
        for (const n of dst.networks) if ((n.kind === 'portgroup' || n.kind === 'dvportgroup') && !seen2.has(n.name)) {
          seen2.add(n.name); R.push({ ref: n.name, label: n.name, sub: typeof n.vlan === 'number' ? 'VLAN ' + n.vlan : '', icon: 'ethernet-port', vlan: n.vlan });
        }
      }
    } else if (kind === 'folder') {
      const depth = (f, all) => { let d = 0, p = f.parent; while (p) { const x = all.find((y) => y.ref === p); if (!x) break; d++; p = x.parent; } return d; };
      for (const f of src.folders) {
        if (sc && !sc.folders.has(f.ref)) continue;
        if (f.kind === 'datacenter') { L.push({ group: f.name, icon: 'building-2' }); continue; }
        L.push({ ref: f.ref, label: f.name, sub: f.path + ' · ' + K.plural(f.vms, 'VM', 'VM'), icon: 'folder', depth: depth(f, src.folders) - 1, path: f.path });
      }
      if (dst.kind === 'proxmox') for (const p of dst.pools) R.push({ ref: p.id, label: p.id, sub: K.t('pool Proxmox') + (p.comment ? ' · ' + p.comment : ''), icon: 'folder' });
      else for (const f of dst.folders) if (f.kind === 'folder') R.push({ ref: f.ref, label: f.name, sub: f.path, icon: 'folder', depth: depth(f, dst.folders) - 1 });
    } else if (kind === 'rpool') {
      const fmt = (a) => (a ? K.t('réserve {r}, limite {l}, parts {s}', { r: a.reservation, l: a.limit < 0 ? '∞' : a.limit, s: a.shares }) : '');
      for (const r of src.pools) {
        if (sc && !sc.pools.has(r.ref)) continue;
        if (r.root) { L.push({ group: r.owner, icon: 'boxes' }); continue; }
        L.push({ ref: r.ref, label: r.name, sub: 'CPU : ' + fmt(r.cpu) + ' · ' + K.t('mémoire') + ' : ' + fmt(r.memory), icon: 'layers', cpu: r.cpu, memory: r.memory });
      }
      if (dst.kind === 'proxmox') for (const p of dst.pools) R.push({ ref: p.id, label: p.id, sub: K.t('pool Proxmox'), icon: 'layers', asPool: true });
      else for (const r of dst.pools) if (!r.root) R.push({ ref: r.ref, label: r.name, sub: r.owner, icon: 'layers' });
    } else if (kind === 'datastore') {
      for (const d of src.datastores) if (!sc || sc.datastores.has(d.name)) L.push({ ref: d.name, label: d.name, sub: d.type + ' · ' + K.bytes(d.capacity) + ' · ' + K.plural(d.vms, 'VM', 'VM'), icon: 'database', ds: d });
      if (dst.kind === 'proxmox') for (const s of dst.storages) R.push({ ref: s.id, label: s.id, sub: s.type + ' · ' + K.bytes(s.avail) + ' ' + K.t('libres') + (s.replication ? '' : ' · ' + K.t('réplication impossible')), icon: 'database', disabled: !s.replication });
      else for (const d of dst.datastores) R.push({ ref: d.ref, label: d.name, sub: d.type + ' · ' + K.bytes(d.free) + ' ' + K.t('libres'), icon: 'database' });
    }
    return { L, R };
  }

  /* équivalent à créer sur la cible */
  async function proposeCreate(kind, it, src, dst) {
    if (dst.kind === 'proxmox') {
      if (kind === 'network') return { dst_ref: vnetId(it.vlan, it.label), spec: { tag: it.vlan || null, alias: it.label, bridge: 'vmbr0', zone: 'kigrate' }, sub: 'VNet SDN · VLAN ' + (it.vlan || '—') };
      if (kind === 'folder') return { dst_ref: ident((it.path || it.label).split('/').slice(1).join('-') || it.label), spec: {}, sub: K.t('pool Proxmox') };
      if (kind === 'rpool') return { dst_ref: 'rp-' + ident(it.label, 28).toLowerCase(), spec: { as: 'tag', cpu: it.cpu, memory: it.memory }, sub: K.t('étiquette + parts CPU') };
      if (kind === 'datastore') return pickStorage(it, dst);
    } else {
      const dc = dst.folders.find((f) => f.kind === 'datacenter');
      const root = dst.pools.find((p) => p.root);
      if (kind === 'network') return { dst_ref: it.label, spec: { tag: it.vlan || 0, name: it.label, vswitch: 'vSwitch0', hosts: dst.hosts.map((x) => x.ref) }, sub: 'VLAN ' + (it.vlan || 0) };
      if (kind === 'folder') return { dst_ref: null, spec: { parent: dc && dc.ref, name: it.label }, sub: K.t('dossier') };
      if (kind === 'rpool') return { dst_ref: null, spec: { parent: root && root.ref, name: it.label, cpu: it.cpu, memory: it.memory }, sub: K.t('pool de ressources') };
      K.toast('Choisir un datastore existant de la cible.', 'error');
      return null;
    }
    return null;
  }

  function pickStorage(it, dst) {
    return new Promise((resolve) => {
      if (!dst.free_disks.length) { K.toast('Aucun disque libre sur le nœud cible.', 'error'); resolve(null); return; }
      const name = K.input({ value: it.label.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 20) });
      const type = K.select([['zfspool', 'ZFS (zfspool)'], ['lvmthin', 'LVM-thin']], 'zfspool');
      const boxes = dst.free_disks.map((d) => K.check(d.dev + ' · ' + K.bytes(d.size) + (d.model ? ' · ' + d.model : ''), false, { value: d.dev }));
      let ok = false;
      K.modal(K.t('Créer un stockage pour {n}', { n: it.label }), h('div', { class: 'form' },
        K.note('Le stockage est créé sur les disques choisis au moment de l\'application du plan (page Résumé). Tout contenu de ces disques est effacé.', 'warn'),
        h('div', { class: 'form-grid' }, K.field('Nom du stockage', name), K.field('Type', type)),
        K.field('Disques libres du nœud', h('div', {}, boxes.map((b) => b.el)))), [
        { label: 'Annuler', kind: 'btn-ghost' },
        { label: 'Retenir', kind: 'btn-primary', icon: 'check', action: () => {
          const devs = boxes.map((b) => b.input).filter((i) => i.checked).map((i) => i.value);
          if (!devs.length) { K.toast('Choisir au moins un disque.', 'error'); return true; }
          ok = true;
          resolve({ dst_ref: name.value.trim(), spec: { type: type.value, devices: devs }, sub: type.value + ' · ' + devs.join(', ') });
        } }], { icon: 'database', tone: 'infra', onClose: () => { if (!ok) resolve(null); } });
    });
  }

  /* ---------------------------------------------------------------- page de liaison gauche / droite */
  async function linker(el, d, kind) {
    const [src, dst] = await Promise.all([inventory(d.src), inventory(d.dst)]);
    const sc = scope(src, d.dc);
    const { L, R } = sides(kind, src, dst, d.showAll ? null : sc);
    const all = h('input', { type: 'checkbox', checked: !!d.showAll, onchange: () => { d.showAll = all.checked; save(d); K.refresh(); } });
    el.append(h('label', { class: 'check lk-all' }, all, h('span', {}, K.t('Afficher tous les objets de la source (sinon : ceux qu\'utilisent les VM de {dc})', { dc: d.dc }))));
    const existing = await K.get('/api/v1/mappings?src=' + enc(d.src) + '&dst=' + enc(d.dst));
    const links = new Map();
    for (const m of existing) if (m.kind === kind) links.set(m.src_ref, m);
    if (!existing.some((m) => m.kind === kind)) {
      const props = await K.get('/api/v1/mappings/propose?src=' + enc(d.src) + '&dst=' + enc(d.dst));
      for (const p of props) if (p.kind === kind && L.some((x) => x.ref === p.src_ref)) {
        const it = L.find((x) => x.ref === p.src_ref);
        links.set(p.src_ref, { kind, src_ref: p.src_ref, src_label: it.label, dst_ref: p.dst_ref, dst_label: p.dst_ref, action: p.action, spec: p.spec || {}, proposed: true, why: p.why });
      }
    }
    // objets à créer : ajoutés à droite
    const extra = () => [...links.values()].filter((m) => m.action === 'create' && !R.some((r) => r.ref === m.dst_ref && !r.virtual))
      .map((m) => ({ ref: m.dst_ref || ('+' + m.src_ref), label: m.dst_ref || m.spec.name || m.src_label, sub: K.t('à créer'), icon: 'plus', virtual: true, create: true }));
    let selected = null;
    const wrap = h('div', { class: 'lk' });
    const left = h('div', { class: 'lk-col lk-left' });
    const right = h('div', { class: 'lk-col lk-right' });
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('class', 'lk-svg');
    svg.setAttribute('aria-hidden', 'true');
    const mid = h('div', { class: 'lk-mid' }, svg);
    wrap.append(h('div', { class: 'lk-head' }, h('div', {}, K.icon('arrow-up-right'), ' ', K.t('Source'), ' · ', h('b', {}, d.srcName)), h('div'), h('div', {}, K.icon('target'), ' ', K.t('Destination'), ' · ', h('b', {}, d.dstName))),
      h('div', { class: 'lk-body' }, left, mid, right));
    const stats = h('div', { class: 'lk-stats' });

    async function persist(m) {
      const r = await K.post('/api/v1/mappings', { kind, src: d.src, dst: d.dst, src_ref: m.src_ref, src_label: m.src_label, dst_ref: m.dst_ref || null,
        dst_label: m.dst_label || m.dst_ref || null, action: m.action, spec: m.spec || {} });
      r.spec = typeof r.spec === 'string' ? JSON.parse(r.spec) : r.spec;
      links.set(m.src_ref, r);
    }
    async function link(srcIt, dstIt) {
      if (dstIt.disabled) { K.toast('Ce stockage ne permet pas la réplication (ZFS ou LVM-thin requis).', 'error'); return; }
      const spec = {};
      if (kind === 'network' && dstIt.bridge && srcIt.vlan) spec.nic_tag = srcIt.vlan;
      if (kind === 'rpool' && dstIt.asPool) spec.as = 'pool';
      await persist({ src_ref: srcIt.ref, src_label: srcIt.label, dst_ref: dstIt.ref, dst_label: dstIt.label, action: 'map', spec });
      draw();
    }
    async function create(it) {
      const p = await proposeCreate(kind, it, src, dst);
      if (!p) return;
      await persist({ src_ref: it.ref, src_label: it.label, dst_ref: p.dst_ref, dst_label: p.dst_ref, action: 'create', spec: p.spec });
      draw();
    }
    async function unlink(it) {
      const m = links.get(it.ref);
      if (m && m.id) await K.del('/api/v1/mappings/' + enc(m.id));
      links.delete(it.ref);
      draw();
    }
    async function ignore(it) { await persist({ src_ref: it.ref, src_label: it.label, dst_ref: null, action: 'ignore', spec: {} }); draw(); }

    function rowL(it) {
      if (it.group) return h('div', { class: 'lk-group' }, K.icon(it.icon), it.group);
      const m = links.get(it.ref);
      const st = !m ? 'none' : m.action === 'ignore' ? 'ignored' : m.action === 'create' ? 'create' : 'linked';
      const row = h('div', { class: 'lk-item lk-' + st + (selected === it.ref ? ' sel' : ''), tabindex: 0, draggable: 'true', dataset: { ref: it.ref },
        vars: { '--depth': String(it.depth || 0) },
        onclick: () => { selected = selected === it.ref ? null : it.ref; draw(); },
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.click(); } },
        ondragstart: (e) => { e.dataTransfer.setData('text/plain', it.ref); selected = it.ref; row.classList.add('sel'); } },
      K.icon(it.icon), h('div', { class: 'lk-txt' }, h('div', { class: 'lk-name' }, it.label), h('div', { class: 'lk-sub' }, it.sub, it.note ? ' · ' + K.t(it.note) : '')),
      h('div', { class: 'lk-acts' },
        m && m.proposed ? h('span', { class: 'badge badge-info', title: m.why ? K.t(m.why) : '' }, K.t('proposé')) : null,
        st === 'ignored' ? h('span', { class: 'badge' }, K.t('ignoré')) : null,
        K.btn('', (e) => { e.stopPropagation(); return create(it); }, 'btn-sm btn-ghost', { title: K.t('Créer l\'équivalent sur la cible'), 'aria-label': K.t('Créer l\'équivalent sur la cible') }, 'plus'),
        m ? K.btn('', (e) => { e.stopPropagation(); return unlink(it); }, 'btn-sm btn-ghost', { title: K.t('Supprimer la liaison'), 'aria-label': K.t('Supprimer la liaison') }, 'unlink')
          : K.btn('', (e) => { e.stopPropagation(); return ignore(it); }, 'btn-sm btn-ghost', { title: K.t('Ignorer (pas de correspondance)'), 'aria-label': K.t('Ignorer') }, 'circle-minus')));
      return row;
    }
    function rowR(it) {
      const used = [...links.values()].some((m) => m.dst_ref === it.ref && m.action !== 'ignore');
      const row = h('div', { class: 'lk-item' + (used ? ' lk-linked' : '') + (it.create ? ' lk-create' : '') + (it.disabled ? ' lk-disabled' : ''), tabindex: 0, dataset: { ref: it.ref },
        vars: { '--depth': String(it.depth || 0) },
        onclick: () => { if (!selected) { K.toast('Choisir d\'abord un objet de la source (à gauche).', 'info'); return; } const s = L.find((x) => x.ref === selected); selected = null; link(s, it); },
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.click(); } },
        ondragover: (e) => { e.preventDefault(); row.classList.add('drop'); }, ondragleave: () => row.classList.remove('drop'),
        ondrop: (e) => { e.preventDefault(); row.classList.remove('drop'); const ref = e.dataTransfer.getData('text/plain'); const s = L.find((x) => x.ref === ref); selected = null; if (s) link(s, it); } },
      K.icon(it.icon), h('div', { class: 'lk-txt' }, h('div', { class: 'lk-name' }, it.label), h('div', { class: 'lk-sub' }, it.sub)),
      it.create ? h('span', { class: 'badge badge-warn' }, K.t('à créer')) : null);
      return row;
    }
    function lines() {
      K.clear(svg);
      const box = mid.getBoundingClientRect();
      svg.setAttribute('width', box.width); svg.setAttribute('height', wrap.querySelector('.lk-body').offsetHeight);
      const top = wrap.querySelector('.lk-body').getBoundingClientRect().top;
      for (const m of links.values()) {
        if (m.action === 'ignore') continue;
        const a = left.querySelector('[data-ref="' + CSS.escape(m.src_ref) + '"]');
        const b = right.querySelector('[data-ref="' + CSS.escape(m.dst_ref || ('+' + m.src_ref)) + '"]');
        if (!a || !b) continue;
        const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
        const y1 = ra.top + ra.height / 2 - top, y2 = rb.top + rb.height / 2 - top, w = box.width;
        const p = document.createElementNS(SVGNS, 'path');
        p.setAttribute('d', `M0 ${y1} C ${w / 2} ${y1}, ${w / 2} ${y2}, ${w} ${y2}`);
        p.setAttribute('class', 'lk-line' + (m.action === 'create' ? ' lk-line-create' : '') + (m.proposed ? ' lk-line-proposed' : ''));
        svg.append(p);
        for (const [x, y] of [[3, y1], [w - 3, y2]]) { const c = document.createElementNS(SVGNS, 'circle'); c.setAttribute('cx', x); c.setAttribute('cy', y); c.setAttribute('r', 3.5); c.setAttribute('class', 'lk-dot'); svg.append(c); }
      }
    }
    function draw() {
      K.clear(left).append(...L.map(rowL));
      K.clear(right).append(...R.concat(extra()).map(rowR));
      if (!L.some((x) => !x.group)) left.append(K.empty('circle-minus', 'Aucun objet', 'La source n\'a aucun objet de ce type.', null, true));
      const n = L.filter((x) => !x.group).length;
      const ok = L.filter((x) => !x.group && links.has(x.ref)).length;
      const cr = [...links.values()].filter((m) => m.action === 'create').length;
      K.add(K.clear(stats), K.pill(K.t('{a} / {n} traités', { a: ok, n }), ok === n ? 'ok' : 'warn', ok === n ? 'check' : 'clock'),
        cr ? K.pill(K.t('{n} à créer sur la cible', { n: cr }), 'info', 'plus') : null,
        h('span', { class: 'muted' }, K.t('Cliquer un objet source puis un objet cible, ou glisser-déposer.')));
      requestAnimationFrame(lines);
    }
    el.append(stats, wrap);
    draw();
    const ro = new ResizeObserver(() => lines());
    ro.observe(wrap);
    const need = (x) => (kind === 'network' ? sc.networks.has(x.ref) : kind === 'datastore' ? sc.datastores.has(x.ref) : true);
    d.unresolved = () => L.filter((x) => !x.group && need(x) && !links.has(x.ref)).map((x) => x.label);
  }

  /* ---------------------------------------------------------------- sélection des VM */
  async function vmPage(el, d) {
    const [src, dst] = await Promise.all([inventory(d.src, true), inventory(d.dst)]);
    const maps = await K.get('/api/v1/mappings?src=' + enc(d.src) + '&dst=' + enc(d.dst));
    const mp = (kind, ref) => maps.find((m) => m.kind === kind && m.src_ref === ref);
    d.vms = d.vms || {};
    const folders = src.folders;
    const children = (ref) => folders.filter((f) => f.parent === ref);
    const vmsIn = (ref) => src.vms.filter((v) => v.folder === ref);
    const allUnder = (ref) => vmsIn(ref).concat(...children(ref).map((c) => allUnder(c.ref)));
    const tree = h('div', { class: 'lk-col vm-tree' });
    const right = h('div', { class: 'lk-col vm-dest' });
    const mode = K.select([['folder', K.t('Par dossier')], ['pool', K.t('Par pool de ressources')]], d.vmView || 'folder');
    mode.addEventListener('change', () => { d.vmView = mode.value; save(d); draw(); });
    function vmRow(v) {
      const cb = h('input', { type: 'checkbox', checked: !!d.vms[v.ref], onchange: () => { if (cb.checked) d.vms[v.ref] = d.vms[v.ref] || 1; else delete d.vms[v.ref]; save(d); draw(); } });
      return h('label', { class: 'lk-item vm-item' + (d.vms[v.ref] ? ' lk-linked' : ''), vars: { '--depth': '2' } }, cb, K.icon('monitor'),
        h('div', { class: 'lk-txt' }, h('div', { class: 'lk-name' }, v.name), h('div', { class: 'lk-sub' }, [v.guest, v.cpu + ' vCPU', K.gib(v.memory_mb * 2 ** 20), K.num(v.disks_gb, 0) + ' Gio', v.ip].filter(Boolean).join(' · '))),
        K.pill(v.power === 'poweredOn' ? K.t('allumée') : K.t('éteinte'), v.power === 'poweredOn' ? 'ok' : 'off'));
    }
    function groupRow(label, icon, vms, depth) {
      const on = vms.length && vms.every((v) => d.vms[v.ref]);
      const cb = h('input', { type: 'checkbox', checked: on, disabled: !vms.length, onchange: () => { for (const v of vms) { if (cb.checked) d.vms[v.ref] = d.vms[v.ref] || 1; else delete d.vms[v.ref]; } save(d); draw(); } });
      return h('label', { class: 'lk-group lk-group-sel', vars: { '--depth': String(depth) } }, cb, K.icon(icon), label, h('span', { class: 'muted' }, ' (' + vms.length + ')'));
    }
    function draw() {
      K.clear(tree);
      if (mode.value === 'pool') {
        const sc = scope(src, d.dc);
        for (const p of src.pools) {
          const vms = sc.vms.filter((v) => v.pool === p.ref);
          if (!vms.length) continue;
          tree.append(groupRow(p.root ? p.owner : p.name, p.root ? 'boxes' : 'layers', vms, p.root ? 0 : 1), ...vms.map(vmRow));
        }
      } else {
        const walk = (f, depth) => {
          const vms = allUnder(f.ref);
          if (!vms.length) return;
          tree.append(groupRow(f.name, f.kind === 'datacenter' ? 'building-2' : 'folder', vms, depth), ...vmsIn(f.ref).map(vmRow));
          for (const c of children(f.ref)) walk(c, depth + 1);
        };
        for (const f of folders.filter((x) => x.kind === 'datacenter' && x.name === d.dc)) walk(f, 0);
      }
      const sel = src.vms.filter((v) => d.vms[v.ref]);
      K.clear(right);
      if (!sel.length) { right.append(K.empty('monitor', 'Aucune VM choisie', 'Cocher des VM, un dossier ou un pool de ressources à gauche.', null, true)); return; }
      const tot = sel.reduce((a, v) => a + v.disks_gb, 0);
      right.append(h('div', { class: 'lk-group' }, K.icon('target'), K.t('Destination · {n}', { n: d.dstName })),
        K.summary([['VM choisies', String(sel.length)], ['Disques à répliquer', K.num(tot, 0) + ' Gio'], ['Paliers', [...new Set(sel.map((v) => d.vms[v.ref]))].sort().join(', ')]]));
      for (const v of sel) {
        const ds = v.datastores[0] && mp('datastore', v.datastores[0]);
        const fo = v.folder && mp('folder', v.folder);
        const nets = v.networks.map((n) => { const m = mp('network', n); return n + ' → ' + (m ? (m.dst_ref || K.t('à créer')) : K.t('non lié')); });
        const tier = h('input', { type: 'number', min: 1, max: 99, value: d.vms[v.ref], class: 'input input-xs', 'aria-label': K.t('Palier'),
          onchange: () => { d.vms[v.ref] = Math.max(1, Math.min(99, parseInt(tier.value, 10) || 1)); save(d); } });
        right.append(h('div', { class: 'vm-dest-row' }, K.icon('monitor'), h('div', { class: 'lk-txt' }, h('div', { class: 'lk-name' }, v.name),
          h('div', { class: 'lk-sub' }, K.t('stockage') + ' : ' + (ds ? (ds.dst_ref || K.t('à créer')) : K.t('non lié')) + ' · ' + K.t('pool') + ' : ' + (fo ? fo.dst_ref : '—')),
          h('div', { class: 'lk-sub' }, nets.join(' · '))), h('label', { class: 'tier' }, K.t('Palier'), tier)));
      }
    }
    el.append(h('div', { class: 'toolbar' }, K.field('Présentation', mode)), h('div', { class: 'lk-body vm-body' }, tree, right));
    draw();
  }

  /* ---------------------------------------------------------------- options */
  function optionsPage(el, d) {
    const o = d.options = d.options || { method: 'replication', rpo_minutes: 15, reverse: true, checks: { rdp: true, https: false, ssh: true, tcp: [] }, shutdown_timeout: 600, tier_delay_s: 0, source_after: 'keep' };
    const dstKind = d.dstKind;
    const bind = (inp, key, conv) => { inp.addEventListener('change', () => { o[key] = conv ? conv(inp) : inp.value; save(d); }); return inp; };
    const num = (key, attrs) => bind(K.input(Object.assign({ type: 'number', value: o[key] }, attrs)), key, (i) => parseInt(i.value, 10) || 0);
    const chk = (label, key, hint, obj) => { const t = obj || o; const c = K.check(K.t(label), !!t[key], {}, hint ? K.t(hint) : null); c.input.addEventListener('change', (e) => { t[key] = e.target.checked; save(d); }); return c.el; };
    const method = K.radios('method', dstKind === 'vsphere'
      ? [['vmotion', 'vMotion entre vCenter (à chaud, sans arrêt)'], ['replication', 'Réplication kigrate (test, bascule, retour)']]
      : [['replication', 'Réplication kigrate (test, bascule, retour)']], o.method);
    method.addEventListener('change', (e) => { o.method = e.target.value; save(d); });
    const guestUser = bind(K.input({ value: o.guest_user || '', autocomplete: 'off' }), 'guest_user');
    const guestPw = K.input({ type: 'password', autocomplete: 'new-password' });
    guestPw.addEventListener('change', () => { d.guestPw = guestPw.value; });
    delete d.rdpPw; delete o.rdp_user;                       // brouillon d'une version précédente : le contrôle RDP n'a plus de compte
    const tcp = K.input({ value: (o.checks.tcp || []).join(', ') });
    tcp.addEventListener('change', () => { o.checks.tcp = K.lines(tcp.value).map((x) => parseInt(x, 10)).filter((x) => x > 0 && x < 65536); save(d); });
    const httpsC = K.check(K.t('HTTPS (code HTTP et certificat)'), !!o.checks.https);
    httpsC.input.addEventListener('change', (e) => { o.checks.https = e.target.checked; save(d); });
    const https = httpsC.el;
    const pre = K.input({ value: ((o.hooks || {}).pre || []).map((x) => x.cmd).join(' ; ') });
    const post = K.input({ value: ((o.hooks || {}).post || []).map((x) => x.cmd).join(' ; ') });
    const hk = () => { o.hooks = {}; if (pre.value.trim()) o.hooks.pre = [{ where: 'appliance', cmd: pre.value.trim() }]; if (post.value.trim()) o.hooks.post = [{ where: 'appliance', cmd: post.value.trim() }]; save(d); };
    pre.addEventListener('change', hk); post.addEventListener('change', hk);
    const after = bind(K.select([['keep', K.t('conserver éteinte, verrouillée et renommée')], ['delete', K.t('supprimer')]], o.source_after), 'source_after');
    const wbus = bind(K.select([['sata', K.t('SATA (pilote de Windows, démarrage garanti)')], ['scsi', K.t('VirtIO SCSI (pilote vioscsi installé par la préparation)')]], o.windows_disk_bus || 'sata'), 'windows_disk_bus');
    el.append(h('div', { class: 'form' },
      K.field('Méthode', method),
      h('div', { class: 'form-grid' }, K.field('Intervalle de réplication (minutes)', num('rpo_minutes', { min: 0, max: 1440 }), '0 : réplication à la demande seulement'),
        K.field('Délai entre paliers (secondes)', num('tier_delay_s', { min: 0, max: 86400 }), 'Après la réussite des contrôles d\'un palier')),
      chk('Réplication inverse après la bascule (retour possible avec les écritures faites sur la cible)', 'reverse'),
      h('div', { class: 'form-grid' }, K.field('Compte invité (préparation des pilotes)', guestUser, 'Remis à la VM : compte propre à elle. Windows : administrateur local ; Linux : root'), K.field('Mot de passe du compte invité', guestPw, 'Chiffré sur l\'appliance')),
      h('div', { class: 'sep' }),
      h('h4', {}, K.t('Contrôles après démarrage (ping toujours fait)')),
      chk('RDP (port 3389 et NLA, sans compte)', 'rdp', null, o.checks), https, chk('SSH (bannière)', 'ssh', null, o.checks),
      K.field('Ports TCP supplémentaires', tcp, 'ex. 1433, 8080'),
      K.advanced('Arrêt, scripts, source après confirmation',
        h('div', { class: 'form-grid' }, K.field('Délai d\'arrêt propre de la source (s)', num('shutdown_timeout', { min: 30, max: 7200 })),
          K.field('Source après confirmation', after)),
        K.field('Disque de démarrage des VM Windows', wbus, 'Linux : VirtIO SCSI'),
        chk('Forcer l\'arrêt si l\'arrêt propre échoue', 'force_poweroff'),
        chk('Snapshots avec quiescence (VMware Tools) pendant la réplication à chaud', 'quiesce'),
        K.field('Script avant bascule (sur l\'appliance)', pre, 'Variables KIGRATE_VM, KIGRATE_IP, KIGRATE_VMID, KIGRATE_PHASE'),
        K.field('Script après bascule (sur l\'appliance)', post))));
  }

  /* ---------------------------------------------------------------- page */
  K.pages.assistant = {
    title: 'Assistant de migration',
    async render(el, q) {
      const d = load();
      const step = Math.max(0, Math.min(STEPS.length - 1, parseInt(q.get('step') || '0', 10) || 0));
      const eps = await K.get('/api/v1/endpoints');
      const st = STEPS[step];
      el.append(K.pageHead(K.t('Assistant de migration'), K.t('Étape {i} sur {n} · {t}', { i: step + 1, n: STEPS.length, t: K.t(st.title) }), null, { icon: 'wand-sparkles' }));
      const nav = h('ol', { class: 'wiz-steps wiz-steps-h' }, STEPS.map((s, k) => h('li', { class: 'wiz-step' + (k === step ? ' cur' : k < step ? ' done' : '') },
        h('a', { href: k <= (d.maxStep || 0) ? '#/assistant?step=' + k : null }, h('span', { class: 'n' }, k < step ? K.icon('check') : String(k + 1)), h('span', { class: 't' }, s.title)))));
      const body = h('section', { class: 'card wiz-page' });
      el.append(nav, body);
      body.append(h('h2', { class: 'wiz-title' }, K.icon(st.icon), ' ', K.t(st.title)));
      const go = (k) => { d.maxStep = Math.max(d.maxStep || 0, k); save(d); K.go('assistant?step=' + k); };
      let check = async () => null;
      if (st.key === 'platforms') {
        const srcs = eps.filter((e) => e.kind === 'vsphere');
        const name = K.input({ value: d.name || '', maxlength: 63 });
        const s = K.select([['', K.t('— choisir —')]].concat(srcs.map((e) => [e.id, e.name + ' (' + e.host + ')'])), d.src || '');
        const t = K.select([['', K.t('— choisir —')]].concat(eps.map((e) => [e.id, e.name + ' · ' + (e.kind === 'vsphere' ? 'vCenter' : 'Proxmox VE') + ' (' + e.host + ')'])), d.dst || '');
        const dc = K.select([['', K.t('— choisir la source d\'abord —')]], d.dc || '');
        const fillDc = async () => {
          K.clear(dc);
          if (!s.value) { dc.append(h('option', { value: '' }, K.t('— choisir la source d\'abord —'))); return; }
          dc.append(h('option', { value: '' }, K.t('lecture de l\'inventaire…')));
          const inv = await inventory(s.value);
          K.clear(dc).append(...inv.folders.filter((f) => f.kind === 'datacenter').map((f) => h('option', { value: f.name, selected: f.name === d.dc }, f.name)));
        };
        s.addEventListener('change', fillDc);
        fillDc();
        body.append(h('p', { class: 'kg-wiz-lead' }, K.t('Choisir le vCenter source et la plateforme de destination (Proxmox VE, ou un autre vCenter pour une migration entre vCenter).')),
          h('div', { class: 'form' }, K.field('Nom du plan', name, 'ex. lot-applis — minuscules, chiffres, « - », « . » ou « _ »'),
            h('div', { class: 'form-grid' }, K.field('Source (vCenter)', s), K.field('Centre de données de la source', dc), K.field('Destination', t))),
          eps.length < 2 ? K.note(h('span', {}, K.t('Deux plateformes sont nécessaires : '), h('a', { href: '#/platforms' }, K.t('ajouter une plateforme')), '.'), 'warn') : '');
        check = async () => {
          if (!/^[a-z0-9][a-z0-9_.-]{1,62}$/.test(name.value.trim())) return K.t('Nom du plan invalide.');
          if (!s.value || !t.value) return K.t('Choisir la source et la destination.');
          if (s.value === t.value) return K.t('La source et la destination doivent être différentes.');
          if (!dc.value) return K.t('Choisir le centre de données de la source.');
          const se = eps.find((e) => e.id === s.value), te = eps.find((e) => e.id === t.value);
          if (d.src !== s.value || d.dst !== t.value) d.vms = {};
          Object.assign(d, { name: name.value.trim(), src: s.value, dst: t.value, dc: dc.value, srcName: se.name, dstName: te.name, dstKind: te.kind });
          return null;
        };
      } else if (['network', 'folder', 'rpool', 'datastore'].includes(st.key)) {
        if (!d.src) { K.go('assistant?step=0'); return; }
        const leads = { network: 'Relier chaque réseau de la source à un réseau de la destination, ou demander sa création (même VLAN).',
          folder: 'Relier les dossiers de VM aux pools (Proxmox) ou dossiers (vCenter) de la destination, ou les créer.',
          rpool: 'Relier les pools de ressources de la source : réservations, limites et parts sont reportées sur l\'équivalent créé.',
          datastore: 'Relier chaque datastore à un stockage de la destination (ZFS ou LVM-thin pour la réplication), ou le créer sur un disque libre du nœud.' };
        body.append(h('p', { class: 'kg-wiz-lead' }, K.t(leads[st.key])));
        await linker(body, d, st.key);
        check = async () => {
          const left = d.unresolved ? d.unresolved() : [];
          if (left.length && (st.key === 'network' || st.key === 'datastore')) return K.t('Objets sans correspondance : {l}', { l: left.slice(0, 6).join(', ') + (left.length > 6 ? '…' : '') });
          return null;
        };
      } else if (st.key === 'vms') {
        if (!d.src) { K.go('assistant?step=0'); return; }
        body.append(h('p', { class: 'kg-wiz-lead' }, K.t('Choisir une ou plusieurs VM, un dossier entier ou un pool de ressources. Le palier fixe l\'ordre de bascule (palier 1 d\'abord).')));
        await vmPage(body, d);
        check = async () => (Object.keys(d.vms || {}).length ? null : K.t('Choisir au moins une VM.'));
      } else if (st.key === 'options') {
        optionsPage(body, d);
      } else {
        if (!d.src) { K.go('assistant?step=0'); return; }
        const maps = await K.get('/api/v1/mappings?src=' + enc(d.src) + '&dst=' + enc(d.dst));
        const src = await inventory(d.src);
        const sel = src.vms.filter((v) => (d.vms || {})[v.ref]);
        const o = d.options || {};
        const cnt = (k, a) => maps.filter((m) => m.kind === k && (!a || m.action === a)).length;
        const firstC = K.check(K.t('Lancer la première réplication tout de suite'), d.firstSync !== false);
        firstC.input.addEventListener('change', (e) => { d.firstSync = e.target.checked; save(d); });
        const first = firstC.el;
        K.add(body, K.summary([['Plan', d.name], ['Source', d.srcName], ['Destination', d.dstName], ['Méthode', o.method === 'vmotion' ? 'vMotion entre vCenter' : 'Réplication kigrate'],
          ['Réseaux', K.t('{n} liés, {c} à créer', { n: cnt('network'), c: cnt('network', 'create') })], ['Dossiers', K.t('{n} liés, {c} à créer', { n: cnt('folder'), c: cnt('folder', 'create') })],
          ['Pools de ressources', K.t('{n} liés, {c} à créer', { n: cnt('rpool'), c: cnt('rpool', 'create') })], ['Stockages', K.t('{n} liés, {c} à créer', { n: cnt('datastore'), c: cnt('datastore', 'create') })],
          ['VM', sel.map((v) => v.name + ' (' + K.t('palier {t}', { t: d.vms[v.ref] }) + ')').join(', ')], ['Intervalle de réplication', (o.rpo_minutes || 0) + ' min'],
          ['Contrôles', ['ping'].concat(Object.entries(o.checks || {}).filter(([k, v]) => k !== 'tcp' && v).map(([k]) => k.toUpperCase()), (o.checks && o.checks.tcp || []).map((p) => 'TCP ' + p)).join(', ')]]),
          cnt('network', 'create') + cnt('folder', 'create') + cnt('rpool', 'create') + cnt('datastore', 'create') ? K.note('Les objets « à créer » sont créés sur la destination au lancement.', 'info') : null, first);
      }
      const prev = step > 0 ? K.btn('Précédent', () => go(step - 1), '', {}, 'chevron-left') : null;
      const next = step < STEPS.length - 1 ? K.btn('Suivant', async () => { const err = await check(); if (err) { K.toast(err, 'error'); return; } save(d); go(step + 1); }, 'btn-primary', {}, 'chevron-right') : null;
      const launch = step === STEPS.length - 1 ? K.btn('Créer le plan et lancer', () => launchPlan(d), 'btn-primary', {}, 'rocket') : null;
      el.append(h('div', { class: 'wiz-foot' }, K.btn('Recommencer', () => { sessionStorage.removeItem(KEY); K.go('assistant?step=0'); }, 'btn-ghost left', {}, 'rotate-ccw'), prev, next, launch));
    },
  };

  async function launchPlan(d) {
    const o = Object.assign({ checks: {} }, d.options || {});
    const log = h('pre', { class: 'joblog' });
    const m = K.modal(K.t('Création du plan {n}', { n: d.name }), log, [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'rocket' });
    const say = (t) => { log.append(t + '\n'); };
    try {
      let plan = (await K.get('/api/v1/plans')).find((p) => p.name === d.name);
      const body = { name: d.name, src: d.src, dst: d.dst, options: o, guest_password: d.guestPw || null };
      plan = plan ? await K.put('/api/v1/plans/' + enc(plan.id), body) : await K.post('/api/v1/plans', body);
      say(K.t('plan {n} enregistré', { n: d.name }));
      const ap = await K.post('/api/v1/mappings/apply?src=' + enc(d.src) + '&dst=' + enc(d.dst));
      for (const l of ap.log) say('  ' + l);
      for (const r of ap.results) say('  ' + r.kind + ' ' + r.src + ' → ' + (r.dst || '') + ' : ' + r.state);
      const tiers = {};
      for (const [ref, t] of Object.entries(d.vms || {})) (tiers[t] = tiers[t] || []).push(ref);
      for (const [t, refs] of Object.entries(tiers)) {
        const r = await K.post('/api/v1/plans/' + enc(plan.id) + '/vms', { vms: refs, tier: parseInt(t, 10) });
        say(K.t('palier {t} : {l}', { t, l: r.added.join(', ') || K.t('(déjà présentes)') }));
      }
      if (d.firstSync !== false && o.method !== 'vmotion') {
        const r = await K.post('/api/v1/plans/' + enc(plan.id) + '/run/sync', {});
        say(K.t('première réplication lancée (session {s})', { s: r.session }));
      }
      sessionStorage.removeItem(KEY);
      m.foot.append(K.btn('Ouvrir le plan', () => { m.close(); K.go('plans?sel=p:' + plan.id); }, 'btn-primary', {}, 'list-checks'));
    } catch (e) { say(K.t('ERREUR : ') + (e.detail || e.message)); }
  }
})();
