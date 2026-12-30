/* kigrate — Administration › Sauvegarde de l'application : fichier .kbak chiffré qui remet l'appliance exactement dans
   son état (base complète, secrets et clé maîtresse, clé SSH, certificat, outils invités), distinct de la
   configuration. Sauvegarde planifiée vers un partage SMB, NFS ou SFTP, rétention, restauration (fichier envoyé ou
   pris sur la destination) avec ré-authentification. Composants partagés avec l'assistant de premier démarrage :
   K.abDestForm (destination), K.abRestore (choix du fichier, phrase, aperçu). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const TYPES = [['smb', 'SMB 2/3 (partage Windows, NAS)'], ['nfs', 'NFS v3'], ['sftp', 'SFTP (SSH)']];
  const JOURS = ['lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche'];
  const ACTIONS = { sauvegarde: 'Sauvegarde', lancement: 'Lancement', reglages: 'Réglages', test: 'Test de la destination',
    envoi: 'Fichier envoyé', rapatriement: 'Fichier rapatrié', telechargement: 'Téléchargement', suppression: 'Suppression',
    restauration: 'Restauration' };
  K.abDate = (iso) => (iso ? new Date(iso).toLocaleString(K.locale()) : '—');

  /* Formulaire de destination : type, hôte, partage / export, dossier, compte, mot de passe (jamais réaffiché). */
  K.abDestForm = function (d, opts = {}) {
    d = Object.assign({ type: 'smb', hote: '', partage: '', export: '', chemin: 'kigrate', port: 22, utilisateur: '', domaine: '' }, d || {});
    const type = K.select(TYPES, d.type);
    const hote = K.input({ value: d.hote, spellcheck: 'false' });
    const partage = K.input({ value: d.partage });
    const exp = K.input({ value: d.export });
    const chemin = K.input({ value: d.chemin });
    const util = K.input({ value: d.utilisateur, autocomplete: 'off' });
    const dom = K.input({ value: d.domaine });
    const port = K.input({ type: 'number', min: 1, max: 65535, value: d.port || 22 });
    const mdp = K.input({ type: 'password', autocomplete: 'new-password' });
    const fPartage = K.field('Partage', partage, 'Nom du partage, sans chemin'), fExport = K.field('Export NFS', exp, 'Chemin exporté par le serveur (NFS v3, sans montage sur l\'appliance)');
    const fUtil = K.field('Utilisateur', util), fDom = K.field('Domaine', dom, 'Facultatif (compte de domaine Windows)');
    const fPort = K.field('Port SSH', port), fMdp = K.field('Mot de passe', mdp, opts.passwordSet ? 'Enregistré (chiffré, jamais réaffiché) : laisser vide pour le garder' : 'Chiffré sur l\'appliance, jamais réaffiché');
    const maj = () => {
      const t = type.value;
      fPartage.hidden = t !== 'smb'; fDom.hidden = t !== 'smb';
      fExport.hidden = t !== 'nfs';
      fPort.hidden = t !== 'sftp';
      fUtil.hidden = t === 'nfs'; fMdp.hidden = t === 'nfs';
    };
    type.addEventListener('change', maj);
    maj();
    const el = h('div', { class: 'form' },
      K.row(K.field('Type', type), K.field('Serveur', hote, 'Nom ou adresse IP')),
      K.row(fPartage, fExport, K.field('Dossier', chemin, 'Sous-dossier créé s\'il manque')),
      K.row(fUtil, fDom, fPort), fMdp,
      h('p', { class: 'muted' }, K.t('Flux sortants : 445/TCP (SMB) ; 111/TCP puis 2049/TCP et le port mountd du serveur (NFS) ; 22/TCP (SFTP).')));
    return {
      el,
      value: () => ({ type: type.value, hote: hote.value.trim(), partage: partage.value.trim(), export: exp.value.trim(),
        chemin: chemin.value.trim(), utilisateur: util.value.trim(), domaine: dom.value.trim(), port: Number(port.value) || 22 }),
      password: () => mdp.value,
    };
  };

  /* Aperçu d'un fichier vérifié (phrase juste, intégrité, compatibilité). */
  K.abApercu = function (a) {
    const c = (a.extra && a.extra.contenu) || {};
    const compte = (a.extra && a.extra.compte) || {};
    return h('div', {},
      K.note('Fichier vérifié : phrase de passe, intégrité (sha256 de chaque élément) et compatibilité.', 'ok'),
      K.summary([['Application', a.entete.app + ' ' + a.entete.version], ['Appliance d\'origine', a.entete.host], ['Créé le', K.abDate(a.entete.created)],
        ['Compte administrateur', compte.username ? compte.username + (compte.totp === 'on' ? ' · ' + K.t('double authentification') : '') : '—'],
        ['Plateformes', String(c.plateformes ?? '—')], ['Plans', String(c.plans ?? '—')], ['Migrations', String(c.migrations ?? '—')],
        ['Correspondances', String(c.correspondances ?? '—')], ['Rapports', String(c.rapports ?? '—')],
        ['Éléments', K.t('{n} fichiers, {t}', { n: a.elements.length, t: K.bytes(a.elements.reduce((s, e) => s + e.taille, 0)) })]]));
  };

  /* Choix du fichier à restaurer : envoyé depuis le poste, ou pris sur une destination ; phrase de passe ; aperçu.
     api = { upload(file) → en-tête, list(dest, mdp) → {files}, preview(sel) → aperçu } ; sel = { source, nom, phrase,
     destination, password }. Rend { el, selection(), apercu }. */
  K.abRestore = function (api, opts = {}) {
    const sel = { source: opts.source || 'import', nom: opts.nom || '', phrase: '', destination: null, password: '' };
    const src = K.radios('ab-src', [['import', 'Fichier .kbak du poste'], ['destination', 'Partage de sauvegarde (SMB, NFS, SFTP)']], sel.source);
    const zone = h('div', {});
    const phrase = K.input({ type: 'password', autocomplete: 'off' });
    const res = h('div', {});
    const dest = K.abDestForm(opts.destination);
    const liste = h('div', {});
    function dessiner() {
      K.clear(zone); K.clear(res);
      sel.source = src.val();
      if (sel.source === 'import') {
        const f = h('input', { type: 'file', class: 'input', accept: '.kbak' });
        const info = h('div', {});
        f.addEventListener('change', async () => {
          K.clear(info).append(K.loading('Envoi du fichier…'));
          try {
            const e = await api.upload(f.files[0]);
            sel.nom = e.fichier;
            K.clear(info).append(K.note(K.t('Reçu : {n} ({a} {v}, {h}, {d}).', { n: e.fichier, a: e.app, v: e.version, h: e.host, d: K.abDate(e.created) }), 'ok'));
          } catch (er) { sel.nom = ''; K.clear(info).append(K.note(er.detail || er.message, 'danger')); }
        });
        K.add(zone, K.field('Fichier de sauvegarde', f), info);
      } else {
        K.clear(liste);
        K.add(zone, dest.el, h('div', { class: 'btn-row' }, K.btn('Lister les sauvegardes', async () => {
          K.clear(liste).append(K.loading());
          sel.destination = dest.value(); sel.password = dest.password();
          try {
            const r = await api.list(sel.destination, sel.password);
            const kb = r.files.filter((x) => /^kigrate-/.test(x.nom)).sort((a, b) => (a.nom < b.nom ? 1 : -1));
            if (!kb.length) { K.clear(liste).append(K.note(K.t('Aucune sauvegarde kigrate sur {d}.', { d: r.destination }), 'warn')); return; }
            const s = K.select(kb.map((x) => [x.nom, x.nom + ' · ' + K.bytes(x.taille)]), kb[0].nom);
            sel.nom = kb[0].nom;
            s.addEventListener('change', () => { sel.nom = s.value; });
            K.clear(liste).append(K.field(K.t('Sauvegardes sur {d}', { d: r.destination }), s));
          } catch (er) { K.clear(liste).append(K.note(er.detail || er.message, 'danger')); }
        }, '', {}, 'search')), liste);
      }
    }
    if (!opts.fixed) src.addEventListener('change', dessiner);
    const o = {
      apercu: null,
      el: h('div', { class: 'form' }, opts.fixed ? K.field('Fichier', h('code', {}, sel.nom)) : [src, zone],
        K.field('Phrase de passe de la sauvegarde', phrase, 'Celle choisie quand la sauvegarde a été réglée'),
        h('div', { class: 'btn-row' }, K.btn('Vérifier le fichier', async () => {
          o.apercu = null;
          if (!sel.nom) { K.toast('Choisir le fichier.', 'error'); return; }
          sel.phrase = phrase.value;
          K.clear(res).append(K.loading('Vérification…'));
          try { o.apercu = await api.preview(sel); K.clear(res).append(K.abApercu(o.apercu)); } catch (er) { K.clear(res).append(K.note(er.detail || er.message, 'danger')); }
        }, '', {}, 'shield-check')), res),
      selection: () => Object.assign({}, sel, { phrase: phrase.value }),
    };
    if (!opts.fixed) dessiner();
    return o;
  };

  /* Restauration depuis l'administration : aperçu puis ré-authentification (code TOTP frais, sinon mot de passe). */
  async function restaurer(opts) {
    const moi = await K.moi();
    const api = {
      upload: (f) => K.upload('/api/v1/appbackup/upload?name=' + enc(f ? f.name : ''), f),
      list: async () => K.get('/api/v1/appbackup/destination'),
      preview: (s) => K.post('/api/v1/appbackup/preview', { source: s.source === 'destination' ? 'destination' : 'local', nom: s.nom, phrase: s.phrase }),
    };
    const r = K.abRestore(api, opts);
    const reauth = moi.totp ? K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, class: 'input mono code-totp' })
      : K.input({ type: 'password', autocomplete: 'current-password' });
    const body = h('div', { class: 'form' },
      K.note('L\'état actuel de l\'appliance est remplacé par celui du fichier (plateformes, plans, migrations, rapports, comptes, secrets). Une copie de l\'état actuel est faite d\'abord sur l\'appliance (fichier « avant-restauration »). Le service redémarre ensuite : se reconnecter avec le compte de la sauvegarde.', 'warn'),
      r.el, K.field(moi.totp ? 'Code à 6 chiffres affiché par l\'application' : 'Mot de passe actuel', reauth, 'Confirmation de l\'identité, exigée pour restaurer'));
    K.modal('Restaurer une sauvegarde', body, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Restaurer', kind: 'btn-danger', icon: 'rotate-ccw', action: async () => {
      if (!r.apercu) { K.toast('Vérifier le fichier d\'abord.', 'error'); return true; }
      const s = r.selection();
      const out = await K.post('/api/v1/appbackup/restore', { source: s.source === 'destination' ? 'destination' : 'local', nom: s.nom, phrase: s.phrase,
        password: moi.totp ? '' : reauth.value, code: moi.totp ? reauth.value.trim() : '' });
      K.modal('Restauration terminée', h('div', { class: 'form' },
        K.note(K.t('État restauré depuis {n}. Le service redémarre : se reconnecter dans quelques secondes.', { n: s.nom }), 'ok'),
        K.summary([['Sauvegarde', out.entete.host + ' · ' + out.entete.version + ' · ' + K.abDate(out.entete.created)],
          ['Copie de l\'état précédent', out.avant || '—'], ['Certificat HTTPS', out.tls === 'restauré' ? K.t('restauré') : K.t('celui de cette appliance (adresse différente)')]])),
      [{ label: 'Se reconnecter', kind: 'btn-primary', action: () => K.apresRedemarrage() }], { icon: 'rotate-ccw', tone: 'system', sticky: true });
      return false;
    } }], { wide: true, icon: 'rotate-ccw', tone: 'system' });
  }
  K.abRestaurer = restaurer;

  function reglagesCard(st) {
    const r = st.settings;
    const actif = K.check('Sauvegarde planifiée', r.actif, {}, 'Le fichier est créé sur l\'appliance puis envoyé sur la destination ; les plus anciens au-delà de la rétention y sont supprimés.');
    const freq = K.select([['quotidienne', 'Quotidienne'], ['hebdomadaire', 'Hebdomadaire']], r.frequence);
    const jour = K.select(JOURS.map((j, i) => [String(i), j]), String(r.jour || 0));
    const heure = K.input({ type: 'time', value: r.heure, step: 60 });
    const ret = K.input({ type: 'number', min: 1, max: 365, value: r.retention });
    const outils = K.check('Inclure les outils invités Windows (virtio-win-guest-tools.exe)', r.options.outils !== false);
    const phrase = K.input({ type: 'password', autocomplete: 'new-password' });
    const phrase2 = K.input({ type: 'password', autocomplete: 'new-password' });
    const dest = K.abDestForm(r.destination.hote ? r.destination : null, { passwordSet: r.destination_password_set });
    const fJour = K.field('Jour', jour);
    const maj = () => { fJour.hidden = freq.value !== 'hebdomadaire'; };
    freq.addEventListener('change', maj); maj();
    const valeurs = () => ({ actif: actif.input.checked, frequence: freq.value, jour: Number(jour.value), heure: heure.value, retention: Number(ret.value),
      options: { outils: outils.input.checked }, destination: dest.value() });
    return K.card('Sauvegarde planifiée', h('div', { class: 'form' },
      actif.el, K.row(K.field('Fréquence', freq), fJour, K.field('Heure (heure de l\'appliance)', heure), K.field('Rétention (fichiers)', ret)),
      h('div', { class: 'label-upper' }, 'Destination de la sauvegarde'), dest.el,
      h('div', { class: 'label-upper' }, 'Chiffrement'),
      K.row(K.field('Phrase de passe', phrase, (r.passphrase_set ? K.t('Enregistrée : laisser vide pour la garder.') + ' ' : '') + K.t('12 caractères minimum ; chiffrée sur l\'appliance, jamais réaffichée. Sans elle, aucune restauration possible : la noter en lieu sûr.')), K.field('Confirmation', phrase2)),
      outils.el,
      h('div', { class: 'btn-row' },
        K.btn('Enregistrer', async () => {
          if (phrase.value !== phrase2.value) { K.toast('Les deux phrases diffèrent.', 'error'); return; }
          const corps = { settings: valeurs(), passphrase: phrase.value || null, destination_password: dest.password() || null };
          if (!await K.preuve((x) => K.put('/api/v1/appbackup/settings', Object.assign({}, corps, x)))) return;
          K.toast('Réglages enregistrés.', 'ok'); K.refresh();
        }, 'btn-primary', {}, 'save'),
        K.btn('Tester la destination', async () => {
          const t = await K.post('/api/v1/appbackup/test', { destination: dest.value(), password: dest.password() || null });
          K.toast(K.t('Destination joignable : écriture, lecture, liste et suppression réussies ({d}).', { d: t.destination }), 'ok', 8000);
        }, '', {}, 'circle-check'),
        r.destination_password_set ? K.btn('Oublier le mot de passe', async () => {
          const corps = { settings: Object.assign({}, r), clear_destination_password: true };
          if (!await K.preuve((x) => K.put('/api/v1/appbackup/settings', Object.assign({}, corps, x)))) return;
          K.toast('Mot de passe de la destination effacé.', 'ok'); K.refresh();
        }, 'btn-ghost', {}, 'trash-2') : null)), null, 'calendar-clock');
  }

  function etatCard(st) {
    const s = st.status;
    const rr = s.derniere_reussite, ee = s.dernier_echec;
    const lancer = (vers) => async () => {
      const r = await K.post('/api/v1/appbackup/run', { destination: vers });
      await K.watchSession(r.session, 'Sauvegarde de l\'application', { icon: 'archive' });
      K.refresh();
    };
    return K.card('État', h('div', { class: 'form' },
      s.en_echec ? K.note(K.t('Dernière sauvegarde en échec ({d}) : {e}', { d: K.date(ee.t), e: ee.erreur }), 'danger') : null,
      st.session ? K.note(h('span', {}, K.t('Sauvegarde en cours'), ' ', K.btn('Suivre', () => K.watchSession(st.session.id, 'Sauvegarde de l\'application', { icon: 'archive' }), 'btn-sm', {}, 'activity')), 'info') : null,
      K.summary([
        ['Planification', s.actif ? K.pill(K.t('active'), 'ok', 'check') : K.pill(K.t('non planifiée'), 'warn', 'circle-pause')],
        ['Prochaine sauvegarde', s.prochaine ? K.abDate(s.prochaine) : '—'],
        ['Dernière réussite', rr ? K.t('{d} · {f} ({t}) · {dest}', { d: K.date(rr.t), f: rr.fichier, t: K.bytes(rr.taille), dest: rr.destination || K.t('sur l\'appliance') }) : K.t('jamais')],
        ['Dernier échec', ee ? K.date(ee.t) + ' · ' + ee.erreur : '—'],
        ['Phrase de passe', st.settings.passphrase_set ? K.t('enregistrée') : K.t('à choisir dans les réglages')]]),
      h('div', { class: 'btn-row' },
        K.btn('Sauvegarder maintenant', lancer(true), 'btn-primary', { disabled: !st.settings.passphrase_set || !!st.session || !st.settings.destination.hote }, 'archive'),
        K.btn('Sauvegarder sur l\'appliance', lancer(false), '', { disabled: !st.settings.passphrase_set || !!st.session }, 'hard-drive-download'),
        K.btn('Restaurer une sauvegarde', () => restaurer({}), 'btn-danger', {}, 'rotate-ccw'))), null, 'archive');
  }

  function fichiersCard(st) {
    const distants = h('div', {});
    const rows = st.local.map((f) => [f.nom, f.created ? K.abDate(f.created) : '—', K.bytes(f.taille || 0), f.version || '—',
      f.origine === 'import' ? K.t('envoyé ou rapatrié') : K.t('créé ici'),
      h('div', { class: 'btn-row' },
        h('a', { class: 'btn btn-sm', href: '/api/v1/appbackup/files/' + enc(f.nom), download: f.nom }, K.icon('download'), K.t('Télécharger')),
        K.btn('Restaurer', () => restaurer({ fixed: true, nom: f.nom, source: 'local' }), 'btn-sm', {}, 'rotate-ccw'),
        K.btn('Supprimer', async () => {
          if (!(await K.confirm('Supprimer le fichier', f.nom))) return;
          await K.del('/api/v1/appbackup/files/' + enc(f.nom)); K.refresh();
        }, 'btn-sm btn-ghost', {}, 'trash-2'))]);
    return K.card('Fichiers de sauvegarde', h('div', { class: 'form' },
      h('div', { class: 'label-upper' }, 'Sur l\'appliance'),
      rows.length ? K.table([{ label: 'Fichier', key: 0, cls: 'mono' }, { label: 'Créé le', key: 1 }, { label: 'Taille', key: 2 }, { label: 'Version', key: 3 }, { label: 'Origine', key: 4 }, { label: '', key: 5 }], rows, { compact: true })
        : K.empty('archive', 'Aucun fichier', 'Les fichiers créés ici, envoyés depuis le poste ou rapatriés de la destination apparaissent ici.', null, true),
      h('div', { class: 'label-upper' }, 'Sur la destination'),
      st.settings.destination.hote ? h('div', { class: 'btn-row' }, K.btn('Afficher les fichiers de la destination', async () => {
        K.clear(distants).append(K.loading());
        try {
          const r = await K.get('/api/v1/appbackup/destination');
          const l = r.files.sort((a, b) => (a.nom < b.nom ? 1 : -1));
          K.clear(distants).append(h('p', { class: 'muted' }, r.destination), l.length ? K.table([{ label: 'Fichier', key: 0, cls: 'mono' }, { label: 'Taille', key: 1 }, { label: '', key: 2 }],
            l.map((f) => [f.nom, K.bytes(f.taille), h('div', { class: 'btn-row' },
              K.btn('Restaurer', () => restaurer({ fixed: true, nom: f.nom, source: 'destination' }), 'btn-sm', {}, 'rotate-ccw'),
              K.btn('Rapatrier', async () => { await K.post('/api/v1/appbackup/fetch', { nom: f.nom }); K.toast('Fichier rapatrié sur l\'appliance.', 'ok'); K.refresh(); }, 'btn-sm', {}, 'cloud-download'))]), { compact: true })
            : K.note('Aucun fichier .kbak sur la destination.'));
        } catch (er) { K.clear(distants).append(K.note(er.detail || er.message, 'danger')); }
      }, '', {}, 'folder-open')) : K.note('Aucune destination réglée.'),
      distants), null, 'folder');
  }

  function journalCard(st) {
    const rows = st.journal.map((j) => [K.date(j.t), K.t(ACTIONS[j.action] || j.action), j.acteur === 'planificateur' ? K.t('planificateur') : j.acteur === 'assistant' ? K.t('assistant') : j.acteur,
      j.ok ? K.pill('OK', 'ok', 'check') : K.pill(K.t('échec'), 'danger', 'x'), h('span', { class: 'muted' }, j.detail)]);
    return K.card('Journal', rows.length ? K.table([{ label: 'Date', key: 0 }, { label: 'Action', key: 1 }, { label: 'Par', key: 2 }, { label: 'Résultat', key: 3 }, { label: 'Détail', key: 4 }], rows, { compact: true })
      : K.empty('scroll-text', 'Journal vide', 'Chaque sauvegarde, réglage, essai, téléchargement et restauration y est noté (et dans le journal du système).', null, true), null, 'scroll-text');
  }

  K.pages.appbackup = {
    title: 'Sauvegarde de l\'application',
    async render(el, q) {
      const st = await K.get('/api/v1/appbackup');
      el.append(K.pageHead(null, 'Fichier .kbak chiffré qui remet l\'appliance exactement dans son état : plateformes et leurs secrets, correspondances, plans, migrations et état de la réplication, rapports, historique des opérations, compte et double authentification, clé SSH, certificat.'));
      el.append(K.note(h('span', {}, h('b', {}, K.t('Sauvegarde ≠ configuration.')), ' ', K.t('La configuration décrit une installation (réglages choisis au déploiement : propriétés OVF). La sauvegarde de l\'application contient tout l\'état de l\'appliance et sert à la reconstruire à l\'identique, par exemple sur une OVA neuve depuis son assistant de premier démarrage.'))));
      el.append(etatCard(st), reglagesCard(st), fichiersCard(st), journalCard(st));
      if (st.session) K.autoRefresh(3000);
      if (q && q.get('restore')) restaurer({}).catch(K.err);
    },
  };

  /* Bandeau du tableau de bord (page d'accueil) : dernière réussite, échec, absence de planification. */
  K.abBandeau = async function () {
    let s;
    try { s = await K.get('/api/v1/appbackup/status'); } catch (_) { return null; }
    const lien = h('a', { href: '#/appbackup' }, K.t('Sauvegarde de l\'application'));
    if (s.en_echec) return K.note(h('span', {}, lien, ' : ', K.t('en échec le {d} — {e}', { d: K.date(s.dernier_echec.t), e: s.dernier_echec.erreur })), 'danger');
    if (s.derniere_reussite) return K.note(h('span', {}, lien, ' : ', K.t('dernière réussite le {d}', { d: K.date(s.derniere_reussite.t) }), s.prochaine ? ' · ' + K.t('prochaine le {d}', { d: K.abDate(s.prochaine) }) : ''), s.actif ? 'ok' : 'warn');
    return K.note(h('span', {}, lien, ' : ', s.actif ? K.t('planifiée, aucune encore réussie') : K.t('non planifiée')), 'warn');
  };

  /* Premier démarrage d'une appliance dont le compte vient de l'OVF : restaurer une sauvegarde ou planifier. */
  K.abPremier = function () {
    const fait = async () => { try { await K.post('/api/v1/appbackup/premier', {}); } catch (_) { /* proposée à nouveau */ } };
    K.modal('Premier démarrage', h('div', { class: 'form' },
      h('p', {}, K.t('Restaurer une sauvegarde de l\'application (fichier .kbak d\'une autre appliance kigrate) pour retrouver plateformes, plans, migrations et rapports, ou planifier la sauvegarde de celle-ci (quotidienne à 02:00 par défaut, modifiable).'))),
    [{ label: 'Plus tard', kind: 'btn-ghost', action: fait },
      { label: 'Planifier la sauvegarde', kind: '', icon: 'calendar-clock', action: () => { K.go('appbackup'); } },
      { label: 'Restaurer une sauvegarde', kind: 'btn-primary', icon: 'rotate-ccw', action: () => { K.go('appbackup?restore=1'); } }], { icon: 'wand-sparkles', tone: 'system' });
  };
})();
