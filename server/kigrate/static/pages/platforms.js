/* kigrate — plateformes : vCenter (source ou cible) et nœuds Proxmox VE (cible). Empreinte du certificat lue puis
   épinglée ; pour Proxmox, clé d'hôte SSH épinglée, clé de l'appliance déposée avec le mot de passe root (utilisé une
   seule fois, jamais conservé), jeton d'API chiffré sur l'appliance. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  function addPlatform(kind) {
    const name = K.input({ maxlength: 63, autocomplete: 'off' });
    const host = K.input({ autocomplete: 'off' });
    const user = K.input({ autocomplete: 'off' });
    const cred = K.input({ type: 'password', autocomplete: 'new-password' });
    const root = K.input({ type: 'password', autocomplete: 'new-password' });
    const fpBox = h('div');
    let fp = null, sshfp = null;
    const probe = async () => {
      fp = null; sshfp = null;
      K.clear(fpBox).append(K.loading('Lecture des empreintes…'));
      try {
        const r = await K.get('/api/v1/endpoints/probe?kind=' + kind + '&host=' + enc(host.value.trim()));
        fp = r.thumbprint; sshfp = r.ssh_fingerprint || null;
        K.clear(fpBox).append(K.note(h('span', {}, K.t('Empreinte SHA-256 du certificat présenté par {h} : ', { h: host.value.trim() }), h('div', { class: 'fp' }, fp),
          sshfp ? [K.t('Clé d\'hôte SSH : '), h('div', { class: 'fp' }, sshfp)] : null, r.ssh_error ? h('div', {}, r.ssh_error) : null,
          K.t('Comparer avec les empreintes affichées par la plateforme avant de continuer : elles sont épinglées et vérifiées à chaque connexion.')), 'warn'));
      } catch (e) { K.clear(fpBox).append(K.note(e.detail || e.message, 'danger')); }
    };
    const title = kind === 'vsphere' ? 'Ajouter un vCenter' : 'Ajouter un nœud Proxmox VE';
    K.modal(title, h('div', { class: 'form' },
      K.field('Nom dans kigrate', name, kind === 'vsphere' ? 'ex. vcenter-source — minuscules, chiffres, « - », « . » ou « _ »' : 'ex. pve-cible — minuscules, chiffres, « - », « . » ou « _ »'),
      h('div', { class: 'search-hero' }, K.field('Adresse', host, 'Nom DNS ou adresse IP'), K.btn('Lire les empreintes', probe, '', {}, 'fingerprint')),
      fpBox,
      h('div', { class: 'form-grid' },
        K.field(kind === 'vsphere' ? 'Compte de service' : 'Jeton d\'API (identifiant)', user,
          kind === 'vsphere' ? 'ex. kigrate@vsphere.local ; privilèges : voir la documentation' : 'ex. root@pam!kigrate (pveum user token add root@pam kigrate --privsep 0)'),
        K.field(kind === 'vsphere' ? 'Mot de passe' : 'Jeton d\'API (valeur)', cred)),
      kind === 'proxmox' ? K.field('Mot de passe root du nœud (facultatif)', root, 'Sert une seule fois à déposer la clé SSH de l\'appliance ; jamais enregistré. Vide si la clé est déjà dans /root/.ssh/authorized_keys.') : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Ajouter', kind: 'btn-primary', icon: 'check', action: async () => {
        if (!fp) { K.toast('Lire et vérifier les empreintes d\'abord.', 'error'); return true; }
        const r = await K.post('/api/v1/endpoints', { kind, name: name.value.trim(), host: host.value.trim(), username: user.value.trim(), credential: cred.value,
          thumbprint: fp, ssh_fingerprint: sshfp, root_password: root.value || null });
        K.toast(K.t('Plateforme ajoutée ({v}).', { v: r.version || '' }), 'ok');
        K.refresh();
      } }], { wide: true, icon: 'server', tone: 'infra' });
  }

  K.pages.platforms = {
    title: 'Plateformes',
    async render(el) {
      const eps = await K.get('/api/v1/endpoints');
      const sys = await K.get('/api/v1/appliance');
      el.append(K.pageHead(null, 'Les vCenter et les nœuds Proxmox VE entre lesquels kigrate migre des VM. Chaque connexion vérifie les empreintes épinglées ; les secrets sont chiffrés sur l\'appliance.',
        [K.btn('Ajouter un vCenter', () => addPlatform('vsphere'), 'btn-primary', {}, 'plus'), K.btn('Ajouter un nœud Proxmox', () => addPlatform('proxmox'), '', {}, 'plus')]));
      if (sys.ssh_public_key) {
        el.append(K.note(h('span', {}, K.t('Clé SSH publique de l\'appliance (à placer dans /root/.ssh/authorized_keys des nœuds Proxmox si le mot de passe root n\'est pas fourni) : '),
          h('div', { class: 'fp' }, sys.ssh_public_key)), 'info'));
      }
      const icon = (e) => (e.kind === 'vsphere' ? 'server' : 'boxes');
      K.master(el, {
        search: false,
        groups: [{ key: 'e', title: 'Plateformes', icon: 'server', items: eps, id: (e) => e.id, cols: 3,
          empty: K.empty('server', 'Aucune plateforme', 'Ajouter le vCenter source et la plateforme cible.', null, true),
          row: (e) => ({ icon: icon(e), tone: 'infra', name: e.name, sub: e.host,
            cols: [['Type', e.kind === 'vsphere' ? 'VMware vCenter' : 'Proxmox VE'], ['Version', e.options.version || '—'], ['Ajoutée le', K.date(e.created)]] }) }],
        detail(e) {
          return { icon: icon(e), tone: 'infra', title: e.name, sub: e.host,
            body: K.summary([['Type', e.kind === 'vsphere' ? 'VMware vCenter' : 'Proxmox VE'], ['Compte', e.username], ['Version', e.options.version],
              ['Empreinte SHA-256', h('span', { class: 'fp' }, e.thumbprint)], e.options.ssh_fingerprint ? ['Clé d\'hôte SSH', h('span', { class: 'fp' }, e.options.ssh_fingerprint)] : null,
              e.options.node ? ['Nœud', e.options.node] : null, e.options.instance_uuid ? ['UUID d\'instance', h('span', { class: 'mono-sm' }, e.options.instance_uuid)] : null]),
            actions: [K.btn('Inventaire', () => showInventory(e), '', {}, 'list'),
              K.btn('Retirer', () => K.confirmDanger('Retirer la plateforme', 'Ses correspondances sont oubliées. Refusé si un plan l\'utilise.', e.name, async () => {
                await K.del('/api/v1/endpoints/' + enc(e.id)); K.toast('Plateforme retirée.', 'ok'); K.refresh();
              }), 'btn-danger', {}, 'trash-2')] };
        },
      });
      el.append(virtioCard(sys.virtio_tools || {}));
    },
  };

  /* Outils invités Windows (pilotes VirtIO et agent QEMU installés pendant la préparation des VM Windows). */
  function virtioCard(vt) {
    const file = h('input', { type: 'file', accept: '.exe', class: 'input' });
    const vu = h('code', { class: 'mono-sm' }, '—');
    let sha = null;
    file.addEventListener('change', async () => {
      const f = file.files[0]; sha = null; vu.textContent = '—';
      if (!f) return;
      if (f.size > 512 * 2 ** 20) { K.toast(K.t('fichier trop gros ({n} Mio au plus)', { n: 512 }), 'error'); return; }
      vu.textContent = K.t('Calcul de l\'empreinte…');
      const d = await crypto.subtle.digest('SHA-256', await f.arrayBuffer());
      if (file.files[0] !== f) return;
      sha = [...new Uint8Array(d)].map((o) => o.toString(16).padStart(2, '0')).join(''); vu.textContent = sha;
    });
    return K.card('Outils invités Windows', h('div', { class: 'form' },
      K.note('virtio-win-guest-tools.exe (projet virtio-win, licence GPL / BSD) : pilotes VirtIO (disque vioscsi, réseau netkvm) et agent QEMU, installés dans les VM Windows pendant leur préparation. Le fichier est déposé par l\'administrateur, depuis la version téléchargée du site du projet.', 'info'),
      K.summary([['Fichier présent', vt.present ? K.t('oui') : K.t('non')], ['Empreinte SHA-256', vt.sha256 ? h('code', { class: 'mono-sm' }, vt.sha256) : '—'], ['Taille', vt.size ? K.bytes(vt.size) : '—']]),
      K.field('Déposer virtio-win-guest-tools.exe', file, 'Ce fichier est exécuté en administrateur dans les VM Windows : le comparer à l\'empreinte du fichier téléchargé. 512 Mio au plus.'),
      K.summary([['Empreinte du fichier choisi', vu]]),
      h('div', { class: 'btn-row' }, K.btn('Envoyer', async () => {
        if (!sha) { K.toast('Choisir le fichier et attendre son empreinte.', 'error'); return; }
        const a = await K.preuve((x) => K.post('/api/v1/tools/virtio/accord', Object.assign({ sha256: sha }, x)));
        if (!a) return;
        await K.upload('/api/v1/tools/virtio?ticket=' + enc(a.ticket), file.files[0]);
        K.toast('Outils invités enregistrés.', 'ok'); K.refresh();
      }, 'btn-primary', {}, 'upload'))), null, 'package');
  }

  async function showInventory(e) {
    const box = h('div', {}, K.loading('Lecture de l\'inventaire…'));
    K.modal(K.t('Inventaire de {n}', { n: e.name }), box, [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'list', tone: 'infra' });
    try {
      const inv = await K.get('/api/v1/endpoints/' + enc(e.id) + '/inventory?refresh=true');
      const rows = inv.kind === 'vsphere'
        ? [['VM', inv.vms.length], ['Réseaux (groupes de ports)', inv.networks.filter((n) => n.kind === 'portgroup' || n.kind === 'dvportgroup').length],
          ['Dossiers', inv.folders.filter((f) => f.kind === 'folder').length], ['Pools de ressources', inv.pools.filter((p) => !p.root).length], ['Datastores', inv.datastores.length]]
        : [['VM', inv.vms.length], ['Ponts', inv.networks.bridges.length], ['VNet SDN', inv.networks.vnets.length], ['Pools', inv.pools.length], ['Stockages', inv.storages.length],
          ['Disques libres', inv.free_disks.map((d) => d.dev + ' (' + K.bytes(d.size) + ')').join(', ') || '—']];
      K.clear(box).append(K.summary(rows.map(([k, v]) => [k, String(v)])));
    } catch (err) { K.clear(box).append(K.note(err.detail || err.message, 'danger')); }
  }
})();
