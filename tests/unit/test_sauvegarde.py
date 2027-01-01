"""Sauvegarde de l'application (.kbak) : aller-retour complet (état identique élément par élément), phrase fausse,
appli et version incompatibles, droits et ré-authentification, réglages, planificateur, assistant de premier
démarrage, certificat."""
import datetime as dt
import hashlib
import json
import os
import time

import pytest
from kigrate import app as appmod
from kigrate import appbackup as ab
from kigrate import administration, cli, config, db, jobs, sauvegarde
from outils_admin import (ENTETES, assistant, autre, client as ouvrir, code as code_a, compte, entrer, oublier_codes, poser,
                          totp_nouveau, vider)

MDP = 'mot de passe assez long'
PHRASE = 'phrase de passe des sauvegardes'
TABLES = ('endpoint', 'mapping', 'plan', 'migration', 'report', 'session')


@pytest.fixture()
def propre(tmp_path, monkeypatch):
    """Base, clé et dossiers neufs pour chaque test."""
    monkeypatch.setattr(config, 'DB', str(tmp_path / 'var' / 'kigrate.sqlite'))
    monkeypatch.setattr(config, 'SECRET_KEY', str(tmp_path / 'etc' / 'secret.key'))
    monkeypatch.setattr(config, 'TLS_CERT', str(tmp_path / 'etc' / 'tls.crt'))
    monkeypatch.setattr(config, 'TLS_KEY', str(tmp_path / 'etc' / 'tls.key'))
    monkeypatch.setattr(config, 'SSH_DIR', str(tmp_path / 'etc' / 'ssh'))
    monkeypatch.setattr(config, 'OUTILS', str(tmp_path / 'var' / 'outils'))
    monkeypatch.setattr(config, 'VAR', str(tmp_path / 'var'))
    monkeypatch.setattr(sauvegarde, 'DOSSIER', str(tmp_path / 'var' / 'appbackup'))
    monkeypatch.setattr(sauvegarde, 'IMPORT', str(tmp_path / 'var' / 'appbackup' / 'import'))
    administration.fermer()
    db.init()
    yield tmp_path
    administration.fermer()


def connecter(creer=True):
    c = ouvrir()
    if creer:
        poser('admin', MDP)
    assert entrer(c, MDP).status_code == 200
    return c


def lire_secret_socle(nom):
    return administration.en_service().acces.lire_secret(nom)


def peupler(tmp):
    now = int(time.time())
    db.x("INSERT INTO endpoint VALUES('e1','vsphere','vc-src','vc.exemple','svc@vsphere','AA:BB','{}',?)", (now,))
    db.x("INSERT INTO endpoint VALUES('e2','proxmox','pve','pve.exemple','root@pam!k','CC:DD','{\"node\":\"pve1\"}',?)",
         (now,))
    db.write_secret('endpoint-e1', 'mot de passe vcenter')
    db.write_secret('endpoint-e2', 'jeton proxmox')
    db.x("INSERT INTO mapping(id,kind,src,dst,src_ref,src_label,dst_ref,dst_label,action,spec,state,created) "
         "VALUES('m1','network','e1','e2','dvportgroup-1','lan','vmbr0','vmbr0','map','{\"vlan\":10}','fait',?)", (now,))
    db.x("INSERT INTO plan VALUES('p1','vague-1','e1','e2','replication','{\"tiers\":[1,2]}','prêt',?,?)", (now, now))
    db.write_secret('guest-plan-p1', 'compte invité')
    db.x("INSERT INTO migration(id,plan_id,src_ref,src_uuid,name,tier,state,repl,created,updated) "
         "VALUES('g1','p1','vm-1','u-1','web01',2,'synchro','{\"cbt\":\"52 a\"}',?,?)", (now, now))
    db.x("INSERT INTO report VALUES('r1','g1','p1','test',?,1,'{\"etapes\":[1,2]}')", (now,))
    db.x("INSERT INTO session(id,kind,target,target_name,actor,state,created,log) "
         "VALUES('s1','mig-sync','g1','web01','admin','réussie',?,'journal')", (now,))
    os.makedirs(config.SSH_DIR, exist_ok=True)
    open(os.path.join(config.SSH_DIR, 'id_ed25519'), 'w').write('CLE PRIVEE')
    open(os.path.join(config.SSH_DIR, 'known_hosts'), 'w').write('pve ssh-ed25519 AAAA')
    os.makedirs(config.OUTILS, exist_ok=True)
    open(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe'), 'wb').write(b'MZ' + os.urandom(5000))


def photo() -> dict:
    """État comparable : tables, secrets en clair, réglages (hors journal et état des sauvegardes), fichiers."""
    st = {t: db.q(f'SELECT * FROM {t} ORDER BY id') for t in TABLES}
    st['secrets'] = {r['k']: db.read_secret(r['k']) for r in db.q('SELECT k FROM secret ORDER BY k')
                     if r['k'] not in sauvegarde.EXCLUS_SECRETS}         # clé des sessions : jamais sauvegardée
    st['settings'] = {r['k']: r['v'] for r in db.q('SELECT * FROM setting ORDER BY k')
                      if r['k'] not in (sauvegarde.K_JOURNAL, sauvegarde.K_ETAT)}
    fichiers = {}
    for d in (config.SSH_DIR, config.OUTILS):
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            fichiers[os.path.join(d, n)] = hashlib.sha256(open(os.path.join(d, n), 'rb').read()).hexdigest()
    st['fichiers'] = fichiers
    st['cle'] = open(config.SECRET_KEY, 'rb').read() if os.path.exists(config.SECRET_KEY) else None
    return st


def sauver(acteur='admin'):
    s = jobs.run_inline('appbackup', sauvegarde.CIBLE, 'Sauvegarde', acteur, {'destination': False})
    assert s['state'] == 'réussie', s['log']
    return json.loads(s['result'])['fichier'], s['id']


def regler(c, **kw):
    r = c.put('/api/v1/appbackup/settings', json={'settings': {'actif': False, **kw}, 'passphrase': PHRASE,
                                                    'confirmation': MDP})
    assert r.status_code == 200, r.text
    return r.json()


def test_aller_retour_etat_identique(propre):
    c = connecter()
    peupler(propre)
    regler(c)
    nom, sid = sauver()
    attendu = photo()
    # l'appliance perd tout : base vidée, clé maîtresse neuve, clé SSH et outils effacés
    for t in TABLES:
        db.x(f'DELETE FROM {t}')
    db.x('DELETE FROM secret')
    db.set_setting('ovf-admin', {'username': 'autre'})
    os.unlink(config.SECRET_KEY)
    for d in (config.SSH_DIR, config.OUTILS):
        for n in os.listdir(d):
            os.unlink(os.path.join(d, n))
    open(os.path.join(config.SSH_DIR, 'en-trop'), 'w').write('x')
    assert photo() != attendu
    c = connecter(creer=False)              # nouvelle clé : nouvelle session
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.status_code == 200, r.text
    assert r.json()['avant'].startswith('avant-restauration-kigrate-')
    apres = photo()
    for k in attendu:
        if k == 'session':
            continue
        assert apres[k] == attendu[k], k
    # sessions : identiques, celle de la sauvegarde figure terminée dans le fichier
    s_av = {s['id']: s for s in attendu['session']}
    s_ap = {s['id']: s for s in apres['session']}
    assert set(s_av) == set(s_ap)
    assert s_ap['s1'] == s_av['s1']
    assert s_ap[sid]['state'] == 'réussie'
    # journal : la restauration y figure, avec la copie de l'état précédent
    j = db.get_setting(sauvegarde.K_JOURNAL)
    assert j[-1]['action'] == 'restauration' and 'avant-restauration-' in j[-1]['detail']


def test_contenu_et_entete(propre):
    c = connecter()
    peupler(propre)
    regler(c)
    nom, _ = sauver()
    e = ab.lire_entete(sauvegarde.chemin_local(nom))
    assert e['app'] == 'kigrate' and e['version'] == appmod.__version__ and e['host'] == sauvegarde.hote()
    assert nom.startswith(f'kigrate-{sauvegarde.hote()}-') and nom.endswith(f'-v{appmod.__version__}.kbak')
    a = c.post('/api/v1/appbackup/preview', json={'source': 'local', 'nom': nom, 'phrase': PHRASE}).json()
    chemins = {x['chemin'] for x in a['elements']}
    assert {'db/kigrate.db', 'etc/secret.key', 'etc/ssh/id_ed25519', 'etc/ssh/known_hosts',
            'var/outils/virtio-win-guest-tools.exe'} <= chemins
    assert a['extra']['contenu'] == {'plateformes': 2, 'plans': 1, 'migrations': 1, 'correspondances': 1,
                                     'rapports': 1}
    # option : sans les outils invités
    regler(c, options={'outils': False})
    nom2, _ = sauver()
    a2 = c.post('/api/v1/appbackup/preview', json={'source': 'local', 'nom': nom2, 'phrase': PHRASE}).json()
    assert not any(x['chemin'].startswith('var/outils') for x in a2['elements'])
    # téléchargement
    r = c.get('/api/v1/appbackup/files/' + nom)
    assert r.status_code == 200 and r.content.startswith(ab.MAGIC)


def test_cle_des_sessions_hors_des_sauvegardes_et_neuve_a_la_restauration(propre, tmp_path):
    """Clé de signature des sessions : absente du .kbak ; les sessions d'avant la restauration ne valent plus (comme ksocle
    0.5.2, revue kuvago 0.1.0 KV-ATK-06). Le mot de passe du serveur d'e-mail, lui, est sauvegardé et remis."""
    c = connecter()
    peupler(propre)
    regler(c)
    c.socle.acces.ecrire_secret('smtp-password', 'motdepasse-smtp')
    cle = open(os.path.join(config.VAR, 'secrets', 'session.key'), 'rb').read()
    assert len(cle) >= 32
    nom, _ = sauver()
    d = tmp_path / 'ouvert'
    _, manifest = ab.ouvrir(sauvegarde.chemin_local(nom), PHRASE, str(d))
    chemins = {x['chemin'] for x in manifest['elements']}
    assert chemins >= {'db/kigrate.db', 'etc/secret.key', 'secrets/smtp-password'}
    assert not chemins & {'secrets/session.key', 'secrets/enroll-code'}
    for f in d.rglob('*'):
        assert not f.is_file() or (cle not in f.read_bytes() and cle.strip() not in f.read_bytes()), f
    c.socle.acces.ecrire_secret('smtp-password', 'autre')
    cookies = dict(c.cookies)
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.status_code == 200, r.text
    assert lire_secret_socle('smtp-password') == 'motdepasse-smtp'
    assert c.get('/api/v1/me').status_code == 401                        # cookie du navigateur fermé
    c.cookies.clear()
    c.cookies.update(cookies)
    assert c.get('/api/v1/me').status_code == 401
    administration.fermer()                                              # le service redémarre
    connecter(creer=False)                                               # nouvelle connexion : acceptée


def test_mot_de_passe_de_la_destination_jamais_envoye_ailleurs(propre, monkeypatch):
    """Adresse, port, type ou compte différents : le mot de passe enregistré n'est ni essayé ni gardé pour cette cible."""
    c = connecter()
    ici = {'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak', 'utilisateur': 'kbak'}
    j = regler(c, destination=ici)
    c.put('/api/v1/appbackup/settings', json={'settings': j, 'destination_password': 'secret du partage', 'confirmation': MDP})
    vus = []
    monkeypatch.setattr(ab.Destination, 'tester', lambda self: vus.append(self.mdp) or {'ok': True})
    assert c.post('/api/v1/appbackup/test', json={'destination': ici}).status_code == 200
    for autre_ in ({'hote': '192.0.2.66'}, {'utilisateur': 'intrus'}, {'type': 'sftp', 'port': 22, 'chemin': '/kbak'}, {'domaine': 'AUTRE'}):
        c.post('/api/v1/appbackup/test', json={'destination': {**ici, **autre_}})
        r = c.put('/api/v1/appbackup/settings', json={'settings': {**j, 'destination': {**ici, **autre_}}, 'confirmation': MDP})
        assert r.status_code == 400 and sauvegarde.reglages()['destination']['hote'] == '192.0.2.10', autre_
    assert vus[0] == 'secret du partage' and not any(vus[1:]), vus
    assert db.read_secret(sauvegarde.S_DEST) == 'secret du partage'
    # NFS n'a pas de mot de passe : l'ancien est effacé avec la destination
    r = c.put('/api/v1/appbackup/settings', json={'settings': {**j, 'destination': {'type': 'nfs', 'hote': '192.0.2.10',
                                                                                 'export': '/srv/kbak'}},
                                                    'confirmation': MDP})
    assert r.status_code == 200 and db.read_secret(sauvegarde.S_DEST) is None


@pytest.mark.parametrize('vol', ['phrase', 'destination', 'dossier', 'mot de passe du partage', 'oubli du mot de passe'])
def test_session_volee_ne_detourne_pas_la_sauvegarde(propre, vol):
    """Session ouverte sans le mot de passe du compte : ni phrase choisie, ni autre destination ; rien n'est enregistré."""
    c = connecter()
    ici = {'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak', 'utilisateur': 'kbak'}
    j = regler(c, destination=ici)
    assert c.put('/api/v1/appbackup/settings', json={'settings': j, 'destination_password': 'secret du partage',
                                                     'confirmation': MDP}).status_code == 200
    avant = sauvegarde.reglages()
    corps = {'phrase': {'settings': j, 'passphrase': 'phrase choisie par le voleur'},
             'destination': {'settings': {**j, 'destination': {**ici, 'hote': '192.0.2.66'}}, 'destination_password': 'x'},
             'dossier': {'settings': {**j, 'destination': {**ici, 'partage': 'public'}}},
             'mot de passe du partage': {'settings': j, 'destination_password': 'autre'},
             'oubli du mot de passe': {'settings': j, 'clear_destination_password': True}}[vol]
    for preuve in ({}, {'confirmation': ''}, {'confirmation': 'faux'}):
        r = c.put('/api/v1/appbackup/settings', json={**corps, **preuve})
        assert r.status_code == 401 and r.json()['key'] == 'auth.reauth', r.text
    assert sauvegarde.reglages() == avant
    assert db.read_secret(sauvegarde.S_PHRASE) == PHRASE and db.read_secret(sauvegarde.S_DEST) == 'secret du partage'
    assert c.get('/api/v1/appbackup').json()['journal'][0]['ok'] is False
    assert c.put('/api/v1/appbackup/settings', json={**corps, 'confirmation': MDP}).status_code in (200, 400)


def test_lancer_et_planifier_sans_preuve(propre):
    """Lancement avec la phrase réglée, téléchargement, horaire et rétention plus longue : comme avant. Une phrase glissée dans l'appel de
    lancement n'est jamais prise."""
    c = connecter()
    j = regler(c)
    for corps in ({'destination': False}, {'destination': False, 'passphrase': 'phrase choisie par le voleur',
                                           'phrase': 'phrase choisie par le voleur'}):
        assert c.post('/api/v1/appbackup/run', json=corps).status_code == 200
        db.x("UPDATE session SET state='annulée'")
    assert db.read_secret(sauvegarde.S_PHRASE) == PHRASE
    nom, _ = sauver()
    ab.ouvrir(sauvegarde.chemin_local(nom), PHRASE, str(propre / 'ouvert'))
    assert c.get(f'/api/v1/appbackup/files/{nom}').status_code == 200
    assert c.put('/api/v1/appbackup/settings', json={'settings': {**j, 'heure': '04:30', 'retention': 30}}).status_code == 200


def test_sauvegardes_coupees_effacees_ou_deplacees_avec_preuve(propre):
    """Session volée : planification coupée, copies à effacer, destination retirée ou simplement absente de l'appel."""
    c = connecter()
    regler(c)
    r = {'actif': True, 'heure': '02:00', 'retention': 30, 'destination': {'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak'}}
    url = '/api/v1/appbackup/settings'
    assert c.put(url, json={'settings': r, 'confirmation': MDP}).status_code == 200
    avant = sauvegarde.reglages()
    for essai in ({**r, 'actif': False}, {**r, 'retention': 1}, {k: v for k, v in r.items() if k != 'retention'},
                  {k: v for k, v in r.items() if k != 'actif'}, {k: v for k, v in r.items() if k != 'destination'},
                  {**r, 'destination': {}}, {}):
        for preuve in ({}, {'confirmation': 'mauvais mot de passe'}):
            assert c.put(url, json={'settings': essai, **preuve}).status_code in (400, 401), essai
            assert sauvegarde.reglages() == avant
        administration.en_service().acces._echecs.clear()          # le blocage après échecs a ses propres tests
    assert c.put(url, json={'settings': {**r, 'retention': 7}, 'confirmation': MDP}).status_code == 200
    assert c.put(url, json={'settings': {**r, 'retention': 7, 'actif': False}, 'confirmation': MDP}).status_code == 200
    assert sauvegarde.reglages()['retention'] == 7 and not sauvegarde.reglages()['actif']


def test_preuve_par_code_a_usage_unique(propre):
    c = connecter()
    regler(c)
    s = totp_nouveau()
    poser('admin', MDP, s)
    entrer(c, MDP, totp=code_a(s))
    oublier_codes()
    corps = {'settings': {}, 'passphrase': 'nouvelle phrase de passe', 'confirmation': code_a(s)}
    assert c.put('/api/v1/appbackup/settings', json=corps).status_code == 200
    assert c.put('/api/v1/appbackup/settings', json=corps).status_code == 401


def test_phrase_fausse_et_incompatibles(propre, tmp_path):
    c = connecter()
    regler(c)
    nom, _ = sauver()
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': 'pas la bonne phrase',
                                                  'password': MDP})
    assert r.status_code == 400 and r.json()['code'] == 'phrase'
    assert r.json()['detail_en'] == 'Wrong passphrase, or the file was altered.'
    # autre appli, version plus récente : refusés avant tout déchiffrement
    src = tmp_path / 'src'
    src.mkdir()
    (src / 'x').write_text('x')
    for app, ver, code in (('kbmc', '0.1.0', 'appli'), ('kigrate', '99.0.0', 'version')):
        f = tmp_path / f'{app}-{ver}.kbak'
        ab.creer(str(f), appli=app, version=ver, hote='h', phrase=PHRASE, dossier=str(src))
        up = c.post(f'/api/v1/appbackup/upload?name={f.name}', content=f.read_bytes())
        assert up.status_code == 200, up.text
        r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': f.name, 'phrase': PHRASE,
                                                      'password': MDP})
        assert r.status_code == 400 and r.json()['code'] == code, r.text
    # fichier qui n'est pas un .kbak : refusé à l'envoi
    r = c.post('/api/v1/appbackup/upload?name=faux.kbak', content=b'pas une sauvegarde')
    assert r.status_code == 400 and r.json()['code'] == 'magic'
    assert not os.path.exists(os.path.join(sauvegarde.IMPORT, 'faux.kbak'))
    # nom de fichier piégé
    assert c.post('/api/v1/appbackup/upload?name=../x.kbak', content=b'x').status_code == 400


def test_droits_et_reauthentification(propre):
    vider()
    c = ouvrir()
    anonyme = autre(c)
    for m, u in (('get', '/api/v1/appbackup'), ('get', '/api/v1/appbackup/settings'),
                 ('put', '/api/v1/appbackup/settings'), ('post', '/api/v1/appbackup/run'),
                 ('post', '/api/v1/appbackup/restore'), ('post', '/api/v1/appbackup/test'),
                 ('get', '/api/v1/appbackup/files/x.kbak'), ('post', '/api/v1/appbackup/upload?name=x.kbak')):
        assert getattr(anonyme, m)(u).status_code in (401, 422), u
    c = connecter()
    regler(c)
    nom, _ = sauver()
    # sans l'en-tête X-Requested-With (formulaire d'un autre site) : refusé
    assert ENTETES and c.post('/api/v1/appbackup/run', json={}, headers={'X-Requested-With': ''}).status_code == 403
    # mot de passe faux
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': 'faux'})
    assert r.status_code == 403
    # double authentification active : le mot de passe ne suffit plus, un code frais est exigé
    cle_totp = totp_nouveau()
    poser('admin', MDP, cle_totp)
    assert entrer(c, MDP, totp=code_a(cle_totp)).status_code == 200
    oublier_codes()
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.status_code == 403
    code = code_a(cle_totp)
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'code': code})
    assert r.status_code == 200, r.text
    # code déjà utilisé : refusé (rejeu)
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'code': code})
    assert r.status_code in (401, 403)


def test_restauration_refusee_pendant_une_operation(propre):
    c = connecter()
    regler(c)
    nom, _ = sauver()
    db.x("INSERT INTO session(id,kind,target,target_name,actor,state,created) "
         "VALUES('s9','mig-sync','g1','web01','admin','en cours',?)", (int(time.time()),))
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.status_code == 400 and 'web01' in r.json()['detail']


def test_operations_en_attente_non_rejouees(propre):
    c = connecter()
    regler(c)
    db.x("INSERT INTO session(id,kind,target,target_name,actor,state,created) "
         "VALUES('s8','mig-cutover','g1','web01','admin','en attente',?)", (int(time.time()),))
    nom, _ = sauver()
    db.x("DELETE FROM session WHERE id='s8'")
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.status_code == 200
    assert db.one("SELECT state FROM session WHERE id='s8'")['state'] == 'annulée'


def test_reglages(propre):
    c = connecter()
    r = c.get('/api/v1/appbackup/settings').json()
    assert r['actif'] is False and r['heure'] == '02:00' and r['retention'] == 14 and r['frequence'] == 'quotidienne'
    # planifiée sans phrase de passe : refusé
    r = c.put('/api/v1/appbackup/settings', json={'settings': {'actif': True, 'destination': {
        'type': 'nfs', 'hote': '192.0.2.10', 'export': '/srv/kbak'}}, 'confirmation': MDP})
    assert r.status_code == 400
    # phrase trop courte
    r = c.put('/api/v1/appbackup/settings', json={'settings': {}, 'passphrase': 'court', 'confirmation': MDP})
    assert r.status_code == 400 and r.json()['code'] == 'phrase_courte'
    r = c.put('/api/v1/appbackup/settings', json={'settings': {
        'actif': True, 'heure': '03:15', 'retention': 5, 'destination': {
            'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak', 'chemin': 'kigrate', 'utilisateur': 'kbak'}},
        'passphrase': PHRASE, 'destination_password': 'secret du partage', 'confirmation': MDP})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j['passphrase_set'] and j['destination_password_set'] and j['prochaine']
    texte = json.dumps(c.get('/api/v1/appbackup').json())
    assert 'secret du partage' not in texte and PHRASE not in texte
    assert db.read_secret(sauvegarde.S_DEST) == 'secret du partage'
    # valeurs refusées
    for bad in ({'heure': '25:00'}, {'retention': 0}, {'frequence': 'mensuelle'},
                {'actif': True, 'destination': {'type': 'smb', 'hote': 'a b', 'partage': 'x'}},
                {'actif': True, 'destination': {'type': 'smb', 'hote': 'h', 'partage': 'x', 'chemin': '../etc'}}):
        assert c.put('/api/v1/appbackup/settings', json={'settings': bad}).status_code == 400, bad
    # effacer le mot de passe de la destination
    c.put('/api/v1/appbackup/settings', json={'settings': {**j}, 'clear_destination_password': True, 'confirmation': MDP})
    assert db.read_secret(sauvegarde.S_DEST) is None
    # le journal garde chaque modification
    assert [e['action'] for e in c.get('/api/v1/appbackup').json()['journal']].count('reglages') >= 2


def test_planificateur(propre, monkeypatch):
    c = connecter()
    j = regler(c, actif=False)
    assert sauvegarde.verifier_echeance() is None
    c.put('/api/v1/appbackup/settings', json={'settings': {**j, 'actif': True, 'heure': '02:00', 'destination': {
        'type': 'nfs', 'hote': '192.0.2.10', 'export': '/srv/kbak'}}, 'confirmation': MDP})
    tz = dt.datetime.now().astimezone().tzinfo
    veille = dt.datetime(2026, 12, 25, 23, 0, tzinfo=tz)
    sauvegarde._maj_etat(derniere_tentative=int(veille.timestamp()))
    assert sauvegarde.verifier_echeance(dt.datetime(2026, 12, 26, 1, 59, tzinfo=tz)) is None
    sid = sauvegarde.verifier_echeance(dt.datetime(2026, 12, 26, 2, 0, 30, tzinfo=tz))
    assert sid and db.one('SELECT actor FROM session WHERE id=?', (sid,))['actor'] == 'planificateur'
    # pas de seconde exécution dans la même échéance, ni de rattrapage multiple après un long arrêt
    db.x("UPDATE session SET state='réussie' WHERE id=?", (sid,))
    assert sauvegarde.verifier_echeance(dt.datetime(2026, 12, 26, 2, 5, tzinfo=tz)) is None
    sid2 = sauvegarde.verifier_echeance(dt.datetime(2026, 12, 30, 9, 0, tzinfo=tz))
    assert sid2
    db.x("UPDATE session SET state='réussie' WHERE id=?", (sid2,))
    assert sauvegarde.verifier_echeance(dt.datetime(2026, 12, 30, 9, 1, tzinfo=tz)) is None


def test_echec_alerte_et_tableau_de_bord(propre, monkeypatch):
    c = connecter()
    regler(c, destination={'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak'})
    alertes = []
    monkeypatch.setattr(sauvegarde, '_syslog', lambda m, p='user.info': alertes.append((p, m)))

    def refus(self, local, nom):
        raise ab.ErreurSauvegarde('destination', detail='NT_STATUS_ACCESS_DENIED')
    monkeypatch.setattr(ab.Destination, 'envoyer', refus)
    s = jobs.run_inline('appbackup', sauvegarde.CIBLE, 'Sauvegarde', 'planificateur', {'destination': True})
    assert s['state'] == 'échec' and 'NT_STATUS_ACCESS_DENIED' in s['error']
    st = c.get('/api/v1/appbackup/status').json()
    assert st['en_echec'] and 'NT_STATUS_ACCESS_DENIED' in st['dernier_echec']['erreur']
    assert any(p == 'user.err' and 'ALERTE' in m for p, m in alertes)
    # réussite suivante : plus en échec
    envois = []
    monkeypatch.setattr(ab.Destination, 'envoyer', lambda self, local, nom: envois.append(nom))
    monkeypatch.setattr(ab.Destination, 'appliquer_retention', lambda self, a, h, g: [])
    s = jobs.run_inline('appbackup', sauvegarde.CIBLE, 'Sauvegarde', 'planificateur', {'destination': True})
    assert s['state'] == 'réussie' and envois
    st = c.get('/api/v1/appbackup/status').json()
    assert not st['en_echec'] and st['derniere_reussite']['fichier'] == envois[0]


def test_assistant_premier_demarrage_restaure(propre):
    c = connecter()
    peupler(propre)
    regler(c)
    nom, _ = sauver()
    contenu = open(sauvegarde.chemin_local(nom), 'rb').read()
    attendu = photo()
    # appliance neuve : plus rien, code de premier accès sur la console
    for t in TABLES:
        db.x(f'DELETE FROM {t}')
    db.x('DELETE FROM secret')
    db.x('DELETE FROM setting')
    os.unlink(config.SECRET_KEY)
    os.unlink(sauvegarde.chemin_local(nom))
    vider()
    w = ouvrir()
    code = lire_secret_socle('enroll-code')
    assert w.get('/api/v1/setup/status').json()['needs_enrollment']
    # sans session d'assistant : refusé
    assert w.post(f'/api/v1/setup/restore/upload?session=x&name={nom}', content=contenu).status_code == 400
    s = w.post('/api/v1/setup/start', json={'code': code}).json()['session']
    up = w.post(f'/api/v1/setup/restore/upload?session={s}&name={nom}', content=contenu)
    assert up.status_code == 200 and up.json()['app'] == 'kigrate'
    p = w.post('/api/v1/setup/restore/preview', json={'session': s, 'nom': nom, 'phrase': PHRASE})
    assert p.status_code == 200 and p.json()['extra']['compte']['username'] == 'admin'
    r = w.post('/api/v1/setup/restore/run', json={'session': s, 'nom': nom, 'phrase': PHRASE})
    assert r.status_code == 200 and r.json()['username'] == 'admin'
    apres = photo()
    for k in ('endpoint', 'mapping', 'plan', 'migration', 'report', 'secrets', 'fichiers', 'cle'):
        assert apres[k] == attendu[k], k
    # le compte restauré se connecte ; l'assistant est fermé
    assert entrer(w, MDP).json()['ok']
    assert w.get('/api/v1/appbackup/status').json()['premier'] is False
    assert w.post('/api/v1/setup/restore/run', json={'session': s, 'nom': nom, 'phrase': PHRASE}).status_code in (400, 409)


def test_assistant_planifie_la_sauvegarde(propre, monkeypatch):
    w = ouvrir()
    s, r = assistant(w, lire_secret_socle('enroll-code'), 'admin', MDP)
    assert r.status_code == 200
    reg = {'actif': True, 'heure': '02:00', 'destination': {'type': 'smb', 'hote': '192.0.2.10', 'partage': 'kbak'}}
    monkeypatch.setattr(ab.Destination, 'tester', lambda self: {'ok': True})
    assert w.post('/api/v1/setup/appbackup/test', json={'session': s, 'destination': reg['destination'], 'password': 'x'}).status_code == 200
    # réglage refusé : rien n'est enregistré, l'étape reste ouverte
    r = w.put('/api/v1/setup/appbackup', json={'session': s, 'settings': {**reg, 'heure': '99:00'}, 'passphrase': PHRASE})
    assert r.status_code == 400 and not sauvegarde.reglages_publics()['actif'] and not sauvegarde.reglages_publics()['passphrase_set']
    r = w.put('/api/v1/setup/appbackup', json={'session': s, 'settings': reg, 'passphrase': PHRASE, 'destination_password': 'x'})
    assert r.status_code == 200, r.text
    st = sauvegarde.reglages_publics()
    assert st['actif'] and st['passphrase_set'] and st['destination']['hote'] == '192.0.2.10'
    assert w.post('/api/v1/setup/finish', json={'session': s}).status_code == 200 and compte()['utilisateur'] == 'admin'
    assert w.get('/api/v1/appbackup/status').json()['premier'] is False


def test_assistant_sauvegarde_exige_le_compte(propre):
    """Session de l'assistant sans compte créé : ni réglage, ni connexion vers une destination."""
    w = ouvrir()
    s = w.post('/api/v1/setup/start', json={'code': lire_secret_socle('enroll-code')}).json()['session']
    assert w.put('/api/v1/setup/appbackup', json={'session': s, 'settings': {}}).status_code in (400, 401, 409)
    assert w.post('/api/v1/setup/appbackup/test', json={'session': s, 'destination': {}}).status_code in (400, 401, 409)


def test_premier_demarrage_ovf_propose_une_fois(propre):
    c = connecter()
    assert c.get('/api/v1/appbackup/status').json()['premier'] is True
    assert c.post('/api/v1/appbackup/premier').status_code == 200
    assert c.get('/api/v1/appbackup/status').json()['premier'] is False


def test_certificat_restaure_seulement_pour_la_meme_adresse(propre):
    c = connecter()
    regler(c)
    cli.certificat('192.0.2.50', [])
    ancien = open(config.TLS_CERT, 'rb').read()
    nom, _ = sauver()
    cli.certificat('192.0.2.50', [])
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.json()['tls'] == 'restauré' and open(config.TLS_CERT, 'rb').read() == ancien
    # autre adresse (appliance neuve ailleurs) : certificat local gardé
    cli.certificat('192.0.2.51', [])
    local = open(config.TLS_CERT, 'rb').read()
    c = connecter(creer=False)              # la restauration a fermé les sessions (clé des sessions neuve)
    r = c.post('/api/v1/appbackup/restore', json={'source': 'local', 'nom': nom, 'phrase': PHRASE, 'password': MDP})
    assert r.json().get('tls') == 'gardé', r.text
    assert open(config.TLS_CERT, 'rb').read() == local


def test_retention_locale(propre, monkeypatch):
    c = connecter()
    regler(c)
    noms = []
    for i in range(4):
        q = dt.datetime(2026, 12, 20 + i, 2, 0).astimezone()
        monkeypatch.setattr('ksocle.kbak._maintenant', lambda q=q: q)
        noms.append(sauver()[0])
    sauvegarde._retention_locale(2)
    restants = [f['nom'] for f in c.get('/api/v1/appbackup').json()['local']]
    assert restants == sorted(noms[2:], reverse=True)
