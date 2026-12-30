// SPDX-License-Identifier: AGPL-3.0-or-later
/* kigrate — parties propres à kigrate de l'assistant de premier démarrage commun (ksocle) : étape « Sauvegarde
   planifiée » et restauration d'une sauvegarde .kbak au lieu de créer le compte. Contrat du socle : zone (contenu de
   l'étape), session (session d'enrôlement), suite() (étape suivante), retour(), erreur(ex, élément). */
'use strict';
(function () {
  const { h } = K;
  const boutons = (...b) => h('div', { class: 'btn-row' }, b);
  const zoneErreur = () => h('div', { class: 'form-erreur', role: 'alert' });

  K.etapeSauvegarde = function (zone, { session, suite, erreur }) {
    zone.className = 'kg';
    zone.dataset.section = 'system';
    const err = zoneErreur();
    const freq = K.select([['quotidienne', 'Quotidienne'], ['hebdomadaire', 'Hebdomadaire']], 'quotidienne');
    const heure = K.input({ type: 'time', value: '02:00', step: 60 });
    const ret = K.input({ type: 'number', min: 1, max: 365, value: 14 });
    const dest = K.abDestForm(null);
    const phrase = K.input({ type: 'password', autocomplete: 'new-password' });
    const phrase2 = K.input({ type: 'password', autocomplete: 'new-password' });
    async function envoyer(e) {
      e.preventDefault();
      err.textContent = '';
      if (phrase.value !== phrase2.value) { err.textContent = K.t('Les deux phrases diffèrent.'); return; }
      try {
        await K.put('/api/v1/setup/appbackup', { session, passphrase: phrase.value, destination_password: dest.password() || null,
          settings: { actif: true, frequence: freq.value, heure: heure.value, jour: 0, retention: Number(ret.value), destination: dest.value(), options: { outils: true } } });
        suite();
      } catch (ex) { erreur(ex, err); }
    }
    K.add(K.clear(zone), h('form', { class: 'form', novalidate: true, onsubmit: envoyer },
      h('p', { class: 'kg-wiz-lead' }, 'La sauvegarde de l\'application n\'est pas le fichier de configuration : elle contient tout l\'état de l\'appliance pour la reconstruire à l\'identique.'),
      K.row(K.field('Fréquence', freq), K.field('Heure (heure de l\'appliance)', heure), K.field('Rétention (fichiers)', ret)),
      dest.el,
      K.row(K.field('Phrase de passe', phrase, '12 caractères minimum ; chiffrée sur l\'appliance, jamais réaffichée. Sans elle, aucune restauration possible : la noter en lieu sûr.'), K.field('Confirmation', phrase2)),
      err,
      boutons(h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => suite() }, 'Plus tard'),
        K.btn('Tester la destination', async () => {
          err.textContent = '';
          try {
            const r = await K.post('/api/v1/setup/appbackup/test', { session, destination: dest.value(), password: dest.password() });
            K.toast(K.t('Destination joignable : écriture, lecture, liste et suppression réussies ({d}).', { d: r.destination }), 'ok', 8000);
          } catch (ex) { erreur(ex, err); }
        }, '', {}, 'circle-check'),
        h('button', { class: 'btn btn-primary', type: 'submit' }, 'Continuer', K.icon('chevron-right')))));
  };

  function restaure(zone, out, fichier) {
    K.add(K.clear(zone), h('div', { class: 'form' },
      K.note('L\'état de la sauvegarde est restauré ; le service redémarre. Se connecter avec le compte de la sauvegarde.', 'ok'),
      K.summary([['Fichier', h('code', {}, fichier)], ['Sauvegarde', out.entete.host + ' · ' + out.entete.version + ' · ' + K.abDate(out.entete.created)],
        ['Compte', h('code', {}, out.username || '—')], ['Double authentification', out.totp ? K.t('activée') : K.t('désactivée')],
        ['Certificat HTTPS', out.tls === 'restauré' ? K.t('restauré') : K.t('celui de cette appliance (adresse différente)')]]),
      boutons(K.btn('Se connecter', async () => { await K.apresRedemarrage(); }, 'btn-primary', {}, 'log-in'))));
  }

  K.restaurerAssistant = function (zone, { session, retour, erreur }) {
    zone.className = 'kg';
    zone.dataset.section = 'system';
    const err = zoneErreur();
    const corps = (x) => ({ session, source: x.source, nom: x.nom, phrase: x.phrase, destination: x.destination, password: x.password || '' });
    const r = K.abRestore({
      upload: (f) => K.upload('/api/v1/setup/restore/upload?session=' + encodeURIComponent(session) + '&name=' + encodeURIComponent(f ? f.name : ''), f),
      list: (d, pw) => K.post('/api/v1/setup/restore/list', { session, destination: d, password: pw }),
      preview: (x) => K.post('/api/v1/setup/restore/preview', corps(x)),
    });
    K.add(K.clear(zone), h('div', { class: 'form' },
      h('p', { class: 'kg-wiz-lead' }, 'Nouvelle appliance, ou remplacement d\'une appliance kigrate dont un fichier de sauvegarde (.kbak) existe ? La restauration reprend tout son état : plateformes, plans, migrations, rapports, compte administrateur.'),
      r.el, err,
      boutons(h('button', { class: 'btn', type: 'button', onclick: () => retour() }, K.icon('chevron-left'), 'Nouvelle installation'),
        K.btn('Restaurer', async () => {
          err.textContent = '';
          if (!r.apercu) { err.textContent = K.t('Vérifier le fichier d\'abord.'); return; }
          const x = r.selection();
          try { restaure(zone, await K.post('/api/v1/setup/restore/run', corps(x)), x.nom); } catch (ex) { erreur(ex, err); }
        }, 'btn-danger', {}, 'rotate-ccw'))));
  };

  /* Le service redémarre après une restauration : page rechargée dès qu'il répond de nouveau (20 essais). */
  K.apresRedemarrage = function () {
    return new Promise((fin) => {
      let reste = 20;
      const essai = async () => {
        try { if ((await fetch('/api/v1/auth/methods', { cache: 'no-store' })).ok) { fin(); location.replace('/'); return; } } catch (_) { /* pas encore revenu */ }
        if (--reste > 0) setTimeout(essai, 1500); else { fin(); K.toast('serveur injoignable', 'error'); }
      };
      setTimeout(essai, 1500);
    });
  };
})();
