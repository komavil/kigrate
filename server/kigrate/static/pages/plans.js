/* kigrate — plans de migration (paliers, opérations groupées), migration d'une VM (cycle, réplication, durées
   d'arrêt, contrôles, rapports) et rapports. Les opérations qui touchent la production (bascule, annulation de la
   bascule, confirmation, vMotion) demandent une confirmation. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  async function runOp(url, op, name) {
    if (K.OP_DANGER[op]) {
      const msg = { cutover: 'La source est arrêtée proprement, verrouillée, puis la VM démarre sur la destination avec la même IP et la même MAC.',
        rollback: 'La destination est arrêtée ; ses écritures sont reportées sur la source, qui redémarre.',
        confirm: 'La migration est définitive : la réplication inverse s\'arrête et la source reste éteinte (ou est supprimée selon le plan).',
        vmotion: 'La VM passe à chaud sur le vCenter de destination (hôte, pool, datastore et réseaux donnés par les correspondances), sans arrêt.' }[op];
      if (!(await K.confirm(K.t(K.OP_LABEL[op]) + ' · ' + name, msg))) return;
    }
    const r = await K.post(url, {});
    await K.watchSession(r.session, K.t(K.OP_LABEL[op] || op) + ' · ' + name, { icon: K.OP_ICON[op] });
    K.refresh();
  }

  const migOps = (m) => K.opsFor(m).filter((op) => !(op === 'sync' && m.state === 'basculee' && !m.target.vmid)).map((op) =>
    K.btn(K.OP_LABEL[op], () => runOp('/api/v1/migrations/' + enc(m.id) + '/' + op, op, m.name), K.OP_DANGER[op] ? (op === 'cutover' || op === 'vmotion' ? 'btn-primary' : 'btn-danger') : '', { disabled: !!m.session }, K.OP_ICON[op]));

  /* ---------------------------------------------------------------- cycle */
  const CYCLE = ['inventoriee', 'synchro', 'test', 'basculee', 'retour', 'migree'];
  function cycle(state) {
    return h('ol', { class: 'cycle' }, CYCLE.map((s) => {
      const [l, k, i] = K.MIG_STATE[s];
      return h('li', { class: 'cy cy-' + k + (s === state ? ' cur' : '') }, K.icon(i), h('span', {}, l));
    }));
  }

  /* ---------------------------------------------------------------- plans */
  K.pages.plans = {
    title: 'Migrations',
    async render(el) {
      const [plans, bandeau] = await Promise.all([K.get('/api/v1/plans'), K.abBandeau()]);
      el.append(K.pageHead(null, 'Groupes de VM migrées ensemble : paliers ordonnés, délais, scripts, contrôles. Chaque VM suit le cycle réplication → test → bascule → confirmation, avec retour possible.',
        [K.btn('Assistant', () => K.go('assistant?step=0'), 'btn-primary', {}, 'wand-sparkles')]));
      if (bandeau) el.append(bandeau);
      K.master(el, {
        groups: [{ key: 'p', title: 'Plans', icon: 'list-checks', items: plans, id: (p) => p.id, cols: 3,
          empty: K.empty('list-checks', 'Aucun plan', 'L\'assistant de migration crée un plan : réseaux, dossiers, pools, stockages, puis les VM.', [K.btn('Assistant', () => K.go('assistant?step=0'), 'btn-primary', {}, 'wand-sparkles')], true),
          row: (p) => {
            const st = {}; for (const v of p.vms) st[v.state] = (st[v.state] || 0) + 1;
            return { icon: 'list-checks', tone: 'protect', name: p.name, sub: p.method === 'vmotion' ? K.t('vMotion entre vCenter') : K.t('Réplication kigrate'),
              cols: [['VM', String(p.vms.length)], ['États', Object.entries(st).map(([k, n]) => n + ' ' + K.t((K.MIG_STATE[k] || [k])[0]).toLowerCase()).join(', ')], ['Intervalle', (p.options.rpo_minutes || 0) + ' min']] };
          } }],
        detail(p) {
          const tiers = {};
          for (const v of p.vms) (tiers[v.tier] = tiers[v.tier] || []).push(v);
          const plan = (op) => K.btn(K.t(K.OP_LABEL[op]) + ' ' + K.t('(tout le plan)'), () => runOp('/api/v1/plans/' + enc(p.id) + '/run/' + op, op, p.name), K.OP_DANGER[op] ? 'btn-sm' : 'btn-sm', {}, K.OP_ICON[op]);
          return { icon: 'list-checks', tone: 'protect', title: p.name, sub: p.method === 'vmotion' ? K.t('vMotion entre vCenter') : K.t('Réplication kigrate'),
            body: [
              K.summary([['Intervalle de réplication', (p.options.rpo_minutes || 0) + ' min'], ['Réplication inverse', p.options.reverse ? K.t('oui') : K.t('non')],
                ['Délai entre paliers', K.secs(p.options.tier_delay_s || 0)], ['Contrôles', ['ping'].concat(Object.entries(p.options.checks || {}).filter(([k, v]) => k !== 'tcp' && v).map(([k]) => k.toUpperCase()), (p.options.checks.tcp || []).map((x) => 'TCP ' + x)).join(', ')],
                ['Compte invité', p.options.guest_user ? p.options.guest_user + (p.guest_password_set ? '' : ' · ' + K.t('mot de passe absent')) : '—']]),
              Object.keys(tiers).sort((a, b) => a - b).map((t) => K.dsection(K.t('Palier {t}', { t }), 'layers',
                tiers[t].map((v) => K.rel('monitor', v.name, h('span', {}, K.migState(v.state), v.error ? h('span', { class: 'muted' }, ' · ' + v.error.slice(0, 90)) : null,
                  v.session ? h('span', { class: 'muted' }, ' · ', K.t('session en cours')) : null), '#/migration?id=' + enc(v.id))))),
            ],
            actions: [...(p.options.method === 'vmotion' ? [plan('vmotion')] : [plan('sync'), plan('prepare'), plan('test'), plan('test-cancel'), plan('cutover'), plan('rollback'), plan('confirm')]),
              K.btn('Supprimer', () => K.confirmDanger('Supprimer le plan', 'Refusé si une VM est en test ou basculée. Les VM répliquées restent sur la destination.', p.name, async () => {
                await K.del('/api/v1/plans/' + enc(p.id)); K.toast('Plan supprimé.', 'ok'); K.refresh(); }), 'btn-sm btn-danger', {}, 'trash-2')] };
        },
      });
      if (plans.some((p) => p.vms.some((v) => v.session))) K.autoRefresh(5000);
    },
  };

  /* ---------------------------------------------------------------- migration d'une VM */
  K.pages.migration = {
    title: 'Migration d\'une VM',
    async render(el, q) {
      const m = await K.get('/api/v1/migrations/' + enc(q.get('id')));
      const t = m.target || {}, r = m.repl || {}, me = m.metrics || {};
      el.append(K.pageHead(m.name, K.t('Palier {t}', { t: m.tier }), migOps(m), { icon: 'monitor', crumbs: [m.name],
        stats: [['', K.t((K.MIG_STATE[m.state] || [m.state])[0]), K.t('État')], ['', t.vmid ? String(t.vmid) : '—', 'VMID'],
          ['', m.last_sync ? K.ago(m.last_sync) : '—', K.t('Dernière réplication')], ['', r.passes ? String(r.passes) : '0', K.t('Passes')]] }));
      el.append(cycle(m.state));
      if (m.session) {
        el.append(K.note(h('span', {}, K.t('Opération en cours : '), h('b', {}, K.t(K.KIND_LABEL[m.session.kind] || m.session.kind)), ' ',
          K.btn('Suivre', () => K.watchSession(m.session.id, K.t(K.KIND_LABEL[m.session.kind] || m.session.kind) + ' · ' + m.name), 'btn-sm', {}, 'activity')), 'info'));
      }
      if (m.error) el.append(K.note(m.error, 'danger'));
      const last = r.last || {};
      const rv = (r.reverse || {}).last || {};
      const disks = (t.disks || []).map((d) => [d.label, K.gib(d.capacity) + ' → ' + d.volid]);
      const net = (t.network || []).map((n) => [n.mac, (n.ipv4 || []).map((a) => a.ip + '/' + a.prefix).join(', ') + (n.gateway ? ' · gw ' + n.gateway : '')]);
      el.append(h('div', { class: 'grid2' },
        K.card('Destination', K.summary([['VM', t.name ? t.name + ' (' + t.vmid + ')' : '—'], ['Nœud', t.node], ['Système', t.os], ['Bus disque', t.bus],
          ['Préparation de l\'invité', t.prepared ? K.date(t.prepared) : K.t('à faire')]].concat(disks)), null, 'target'),
        K.card('Réplication', K.summary([['Dernière passe', last.bytes !== undefined ? K.bytes(last.bytes) + ' · ' + K.secs(last.seconds) : '—'],
          ['Passes directes', String(r.passes || 0)], ['Réplication inverse', r.reverse ? K.t('active (génération {g})', { g: r.reverse.gen }) : '—'],
          ['Dernière passe inverse', rv.bytes !== undefined ? K.bytes(rv.bytes) + ' · ' + K.secs(rv.seconds) : '—']].concat(net)), null, 'refresh-cw')));
      const cuts = (me.bascules || []).map((c) => ({ ...c, kind: K.t('Bascule') })).concat((me.retours || []).map((c) => ({ ...c, kind: K.t('Retour') })))
        .sort((a, b) => b.quand - a.quand);
      el.append(K.card('Durées d\'arrêt mesurées', cuts.length ? K.table([
        { label: 'Quand', render: (c) => K.date(c.quand) }, { label: 'Opération', render: (c) => c.kind },
        { label: 'Arrêt (ping)', render: (c) => h('b', {}, K.secs(c.arret_s)) }, { label: 'Service rendu (contrôles)', render: (c) => K.secs(c.service_s) },
        { label: 'Passe finale', render: (c) => K.secs(c.passe_finale_s || c.retour_final_s) + ' · ' + K.bytes(c.passe_finale_octets || c.retour_final_octets || 0) },
        { label: 'Démarrage', render: (c) => K.secs(c.demarrage_ping_s) }], cuts) : K.empty('timer', 'Aucune bascule', 'Les durées d\'arrêt sont mesurées à chaque bascule et à chaque retour.', null, true), null, 'timer'));
      el.append(K.card('Rapports', (m.reports || []).length ? h('div', {}, m.reports.map(reportView)) : K.empty('clipboard-check', 'Aucun rapport', '', null, true), null, 'clipboard-check'));
      if (m.session) K.autoRefresh(4000);
    },
  };

  function reportView(rp) {
    const d = rp.data || {};
    const checks = d.checks || [];
    return h('details', { class: 'report' + (rp.ok ? ' ok' : ' ko') },
      h('summary', {}, K.pill(rp.ok ? K.t('réussi') : K.t('échec'), rp.ok ? 'ok' : 'danger', rp.ok ? 'check' : 'x'), ' ', h('b', {}, K.t(OP_TITLE[rp.op] || rp.op)), ' · ', K.date(rp.created),
        rp.vm ? ' · ' + rp.vm : '', d.downtime ? h('span', { class: 'muted' }, ' · ', d.downtime.arret_s != null ? K.t('arrêt {s}', { s: K.secs(d.downtime.arret_s) })
          : K.t('interruption du ping {s}', { s: K.secs(d.downtime.interruption_s || 0) })) : null,
        checks.length ? h('span', { class: 'chk-row' }, checks.map(K.checkPill)) : null),
      checks.length ? K.table([{ label: 'Contrôle', render: (c) => c.kind.toUpperCase() }, { label: 'Cible', render: (c) => h('code', {}, c.target) },
        { label: 'Résultat', render: (c) => K.checkPill(c) }, { label: 'Détail', render: (c) => c.detail }], checks) : null,
      d.error ? K.note(d.error, 'danger') : null,
      d.traces ? K.note(d.traces.length ? K.t('Traces restantes : {l}', { l: d.traces.join(', ') }) : K.t('Aucune trace restante sur la destination (VM, volumes, pont, espace de noms).'), d.traces.length ? 'danger' : 'ok') : null,
      d.vms ? K.table([{ label: 'Palier', render: (v) => String(v.tier) }, { label: 'VM', render: (v) => v.vm }, { label: 'Opération', render: (v) => K.sessState(v.state) },
        { label: 'Arrêt', render: (v) => (v.downtime ? K.secs(v.downtime.arret_s != null ? v.downtime.arret_s : (v.downtime.interruption_s || 0)) : '—') }], d.vms) : null,
      (d.steps || []).length ? h('ol', { class: 'steps-log' }, d.steps.map((s) => h('li', {}, h('span', { class: 'muted' }, '+' + K.secs(s.t)), ' ', s.step,
        Object.keys(s).filter((k) => k !== 't' && k !== 'step').length ? h('code', { class: 'mono-sm' }, ' ' + JSON.stringify(Object.fromEntries(Object.entries(s).filter(([k]) => k !== 't' && k !== 'step')))) : null))) : null);
  }
  const OP_TITLE = { test: 'Test de migration', 'annulation-test': 'Annulation du test', bascule: 'Bascule', 'annulation-bascule': 'Annulation de la bascule',
    'confirmation-retour': 'Confirmation du retour', confirmation: 'Confirmation de la migration', 'plan-cutover': 'Bascule du plan', 'plan-test': 'Test du plan',
    'plan-rollback': 'Retour du plan', 'plan-confirm': 'Confirmation du plan', 'plan-sync': 'Réplication du plan', 'plan-prepare': 'Préparation du plan',
    'plan-test-cancel': 'Annulation du test du plan', 'plan-confirm-return': 'Confirmation du retour du plan', vmotion: 'vMotion entre vCenter', 'plan-vmotion': 'vMotion du plan', forward_pass: 'Réplication', _sync: 'Réplication', prepare: 'Préparation de l\'invité',
    test_start: 'Test de migration', test_cancel: 'Annulation du test', cutover: 'Bascule', rollback: 'Annulation de la bascule', confirm: 'Confirmation de la migration', confirm_return: 'Confirmation du retour' };
  K.reportView = reportView;

  /* ---------------------------------------------------------------- rapports */
  K.pages.reports = {
    title: 'Rapports',
    async render(el) {
      const rows = await K.get('/api/v1/reports?limit=300');
      el.append(K.pageHead(null, 'Rapport de chaque opération : étapes horodatées, contrôles (ping, RDP, HTTPS, SSH, TCP), durées d\'arrêt, traces restantes après une annulation.'));
      el.append(rows.length ? h('div', { class: 'reports' }, rows.map(reportView)) : K.empty('clipboard-check', 'Aucun rapport', 'Les rapports apparaissent après le premier test ou la première bascule.'));
    },
  };
})();
