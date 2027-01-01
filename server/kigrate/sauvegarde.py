"""Sauvegarde de l'application kigrate (fichier .kbak, norme commune des applis : docs/norme-sauvegarde-applis.md du
workspace), distincte de la configuration.

Contenu (sous data/ dans l'archive) :
- db/kigrate.db : base complète, copiée à chaud par l'API de sauvegarde SQLite — réglages, compte administrateur et
  double authentification, alertes, page Sécurité (tables socle_*), secrets chiffrés (mots de passe et jetons des
  plateformes, comptes invités, mot de passe de la destination et phrase de passe des sauvegardes), plateformes
  (vCenter, Proxmox) avec leurs empreintes, correspondances réseau / dossier / pool / stockage, plans (groupes,
  paliers, ordre, réglages), migrations et leur état de réplication, sessions (historique et journaux des
  opérations), rapports ;
- secrets/ : secrets de l'administration commune (mot de passe du serveur d'e-mail) ;
- etc/secret.key : clé maîtresse qui chiffre les secrets de la base ;
- etc/ssh/ : clé SSH de l'appliance (autorisée sur les nœuds Proxmox) et empreintes connues ;
- etc/tls.crt, etc/tls.key : certificat HTTPS ;
- var/outils/ : outils invités Windows déposés (virtio-win-guest-tools.exe), option « outils » (oui par défaut).
Non sauvegardé : identité réseau de la VM (nom d'hôte, adresse : propriétés OVF), état du premier démarrage, fichiers
.kbak locaux, clé de signature des sessions (qui avait la sauvegarde et sa phrase forgeait un cookie de session
administrateur) et code de premier accès (EXCLUS_SECRETS).

Restauration : refusée pendant une opération du moteur ; état courant sauvegardé d'abord (fichier
« avant-restauration » local) ; base, clé maîtresse, clé SSH, outils remis ; certificat remis dans l'image Docker seulement, s'il couvre
les noms de celui en service (une appliance garde le sien) ; opérations en attente dans la sauvegarde annulées (rien n'est rejoué) ; schéma mis à niveau
(db.init), compte d'une version jusqu'à 0.5.1 repris (kigrate/administration.py) ; sessions ouvertes avant la restauration
fermées ; service redémarré."""
from __future__ import annotations

import contextlib
import datetime as _dt
import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time

from ksocle.appliance import travaux
from ksocle.destinations import CONFIGURATION

from . import __version__, administration, appbackup as ab, config, db, jobs

APP = 'kigrate'
DOSSIER = os.environ.get('KIGRATE_APPBACKUP_DIR', os.path.join(config.VAR, 'appbackup'))
IMPORT = os.path.join(DOSSIER, 'import')
GARDER_LOCAL = 3                       # fichiers planifiés gardés sur l'appliance (la destination garde N)
S_DEST = 'appbackup-dest-password'
S_PHRASE = 'appbackup-passphrase'
K_REGLAGES = 'appbackup'
K_ETAT = 'appbackup-etat'
K_JOURNAL = 'appbackup-journal'
K_PREMIER = 'appbackup-premier'        # proposition du premier démarrage faite (restaurer / planifier)
# secrets de cette machine, jamais sauvegardés ni remplacés : clé de signature des cookies de session, code de premier accès ;
# les versions jusqu'à 0.5.1 gardaient les leurs dans la table `secret`, retirés de la copie de la base
MDP_A_RESSAISIR = 'La destination a changé : ressaisissez son mot de passe, ou effacez-le.'
EXCLUS_SECRETS = ('session.key', 'enroll-code')
CIBLE = 'appbackup'                    # cible des sessions (une seule sauvegarde à la fois)
OPTIONS_DEFAUT = {'outils': True}


def hote() -> str:
    return socket.gethostname().split('.')[0] or 'kigrate'


def _maintenant() -> _dt.datetime:
    return _dt.datetime.now().astimezone()


# ---------------------------------------------------------------------------------------------- journal, alertes
def _syslog(message: str, prio: str = 'user.info') -> None:
    """Journal du système (journald/syslog), canal d'alerte de l'appliance."""
    if config.SIMULATION:
        return
    try:
        subprocess.run(['logger', '-t', 'kigrate', '-p', prio, message], check=False, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass


def journal(action: str, acteur: str, detail: str = '', ok: bool = True) -> None:
    """Journal des actions de sauvegarde (200 dernières, visible dans la page) + journal du système."""
    l = db.get_setting(K_JOURNAL, []) or []
    l.append({'t': int(time.time()), 'action': action, 'acteur': acteur, 'detail': detail[:500], 'ok': ok})
    db.set_setting(K_JOURNAL, l[-200:])
    _syslog(f'appbackup.{action} acteur={acteur} ok={"oui" if ok else "non"} {detail}'[:900],
            'user.info' if ok else 'user.err')


# ---------------------------------------------------------------------------------------------- réglages
def reglages() -> dict:
    r = db.get_setting(K_REGLAGES, None)
    if not r:
        r = ab.reglages_defaut()
        r['options'] = dict(OPTIONS_DEFAUT)
    r['options'] = {**OPTIONS_DEFAUT, **(r.get('options') or {})}
    return r


def reglages_publics() -> dict:
    r = reglages()
    return {**r, 'passphrase_set': bool(db.read_secret(S_PHRASE)),
            'destination_password_set': bool(db.read_secret(S_DEST)),
            'prochaine': _iso(ab.prochaine_echeance(r, _maintenant()))}


def enregistrer_reglages(d: dict, mot_de_passe: str | None = None, phrase: str | None = None,
                         effacer_mot_de_passe: bool = False) -> dict:
    r = ab.valider_reglages(d)
    if phrase:
        ab.verifier_phrase(phrase)
    if r['actif'] and not (phrase or db.read_secret(S_PHRASE)):
        raise ab.ErreurSauvegarde('phrase_courte', min=ab.PHRASE_MIN)
    if not (mot_de_passe or effacer_mot_de_passe) and db.read_secret(S_DEST) and not _meme_cible(r['destination']):
        if r['destination'].get('hote') and r['destination'].get('type') != 'nfs':
            raise ValueError(MDP_A_RESSAISIR)
        effacer_mot_de_passe = True                     # plus de destination, ou NFS : ce mot de passe ne sert plus
    db.set_setting(K_REGLAGES, r)
    if phrase:
        db.write_secret(S_PHRASE, phrase)
    if effacer_mot_de_passe:
        db.delete_secret(S_DEST)
    elif mot_de_passe:
        db.write_secret(S_DEST, mot_de_passe)
    return reglages_publics()


def destination_changee(d: dict) -> bool:
    """Réglages proposés : leur destination diffère de celle enregistrée (sans serveur des deux côtés : non)."""
    avant, apres = reglages()['destination'], ab.valider_reglages(d)['destination']
    return bool(avant.get('hote') or apres.get('hote')) and avant != apres


def moins_de_copies(d: dict) -> bool:
    """Réglages proposés : sauvegarde planifiée coupée, ou moins de copies gardées (champ absent : valeur par défaut)."""
    avant, apres = reglages(), ab.valider_reglages(d)
    return bool(avant['actif'] and not apres['actif']) or apres['retention'] < avant['retention']


def _meme_cible(dest: dict) -> bool:
    """Mot de passe enregistré : pour cette destination seulement, jamais présenté à un autre serveur ou un autre compte."""
    r = reglages()['destination']
    try:
        dest = ab.valider_destination(dest)            # mêmes valeurs par défaut (port…) que la destination réglée
    except ab.ErreurSauvegarde:
        return False
    return not ab.mot_de_passe_ailleurs(r, dest) and all(        # serveur, port, clé d'hôte (ksocle) ; et le compte
        str(dest.get(k) or '') == str(r.get(k) or '') for k in ('type', 'hote', 'port', 'utilisateur', 'domaine'))


def destination(dest: dict | None = None, mot_de_passe: str | None = None) -> ab.Destination:
    """Destination réglée, ou celle donnée (essai, assistant) ; mot de passe réglé si aucun n'est donné."""
    r = reglages()
    d = dest if dest is not None else r['destination']
    if not d.get('hote'):
        raise ab.ErreurSauvegarde('champ', champ='hote')
    if mot_de_passe:
        mdp = mot_de_passe
    elif dest is None or _meme_cible(dest):
        mdp = db.read_secret(S_DEST) or ''
    else:
        mdp = ''
    os.makedirs(DOSSIER, exist_ok=True)
    return ab.Destination(d, mdp, dossier_etat=DOSSIER)


def destination_configuration() -> ab.Destination | None:
    """La même destination, pour la copie de la configuration signée de l'appliance (fichiers .kconf)."""
    r = reglages()['destination']
    if not r.get('hote'):
        return None
    return ab.Destination(r, db.read_secret(S_DEST) or '', dossier_etat=DOSSIER, suffixe=CONFIGURATION)


def etat() -> dict:
    return db.get_setting(K_ETAT, {}) or {}


def _maj_etat(**kv) -> None:
    e = etat()
    e.update(kv)
    db.set_setting(K_ETAT, e)


def _iso(d: _dt.datetime | None) -> str | None:
    return d.isoformat(timespec='seconds') if d else None


# ---------------------------------------------------------------------------------------------- collecte
def _copier_arbre(src: str, dst: str) -> None:
    if not os.path.isdir(src):
        return
    for racine, _, fichiers in os.walk(src):
        for n in fichiers:
            p = os.path.join(racine, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            c = os.path.join(dst, os.path.relpath(p, src))
            os.makedirs(os.path.dirname(c), exist_ok=True)
            shutil.copy2(p, c)


def _secrets() -> str:
    return os.path.join(config.VAR, 'secrets')          # secrets de l'administration commune (ksocle.admin)


def _remettre_secrets(src: str) -> None:
    """Secrets de l'administration remplacés par ceux de la sauvegarde ; ceux de cette machine (EXCLUS_SECRETS) gardés."""
    dst = _secrets()
    os.makedirs(dst, mode=0o700, exist_ok=True)
    for n in os.listdir(dst):
        p = os.path.join(dst, n)
        if n not in EXCLUS_SECRETS and (os.path.islink(p) or os.path.isfile(p)):
            os.unlink(p)
    for n in os.listdir(src) if os.path.isdir(src) else ():
        p = os.path.join(src, n)
        if n not in EXCLUS_SECRETS and os.path.isfile(p) and not os.path.islink(p):
            shutil.copyfile(p, os.path.join(dst, n + '.tmp'))
            os.chmod(os.path.join(dst, n + '.tmp'), 0o600)
            os.replace(os.path.join(dst, n + '.tmp'), os.path.join(dst, n))


def preparer(dossier: str, options: dict, session: str | None = None) -> dict:
    base = os.path.join(dossier, 'db', 'kigrate.db')
    ab.copier_sqlite(config.DB, base)
    c = sqlite3.connect(base)
    try:
        if session:
            # la copie est prise pendant la session de sauvegarde : elle y figure terminée (sinon « service redémarré »)
            c.execute("UPDATE session SET state='réussie', progress=1, ended=?, log=log || ? WHERE id=?",
                      (int(time.time()), time.strftime('%Y-%m-%d %H:%M:%S') + ' base copiée dans ce fichier\n',
                       session))
        # clé des sessions d'une version d'avant retirée de la copie : secure_delete écrase la ligne, VACUUM réécrit le fichier sans pages
        # libres (rien de la clé chiffrée ne reste, la clé maîtresse est dans le même fichier .kbak)
        c.execute('PRAGMA secure_delete=ON')
        c.executemany('DELETE FROM secret WHERE k=?', [(k,) for k in EXCLUS_SECRETS])
        c.commit()
        c.execute('VACUUM')
    finally:
        c.close()
    os.makedirs(os.path.join(dossier, 'etc'), exist_ok=True)
    db._key()                                          # clé maîtresse créée si elle manque
    shutil.copy2(config.SECRET_KEY, os.path.join(dossier, 'etc', 'secret.key'))
    for p, n in ((config.TLS_CERT, 'tls.crt'), (config.TLS_KEY, 'tls.key')):
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(dossier, 'etc', n))
    _copier_arbre(config.SSH_DIR, os.path.join(dossier, 'etc', 'ssh'))
    _copier_arbre(_secrets(), os.path.join(dossier, 'secrets'))
    for n in os.listdir(os.path.join(dossier, 'secrets')) if os.path.isdir(os.path.join(dossier, 'secrets')) else ():
        if n in EXCLUS_SECRETS or n.endswith('.tmp'):
            os.unlink(os.path.join(dossier, 'secrets', n))
    compte = administration.en_service().compte() or {}
    if options.get('outils', True):
        _copier_arbre(config.OUTILS, os.path.join(dossier, 'var', 'outils'))
    return {'options': options, 'hote': hote(),
            'compte': {'username': compte.get('utilisateur'), 'totp': compte.get('totp_etat')} if compte else {},
            'contenu': {'plateformes': db.one('SELECT COUNT(*) n FROM endpoint')['n'],
                        'plans': db.one('SELECT COUNT(*) n FROM plan')['n'],
                        'migrations': db.one('SELECT COUNT(*) n FROM migration')['n'],
                        'correspondances': db.one('SELECT COUNT(*) n FROM mapping')['n'],
                        'rapports': db.one('SELECT COUNT(*) n FROM report')['n']}}


def creer_local(phrase: str, prefixe: str = '', session: str | None = None, options: dict | None = None) -> dict:
    """Fichier .kbak dans le dossier local (prefixe : « avant-restauration- » pour la copie de sécurité)."""
    opts = {**reglages()['options'], **(options or {})}
    os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
    info = ab.sauvegarder(appli=APP, version=__version__, hote=hote(), phrase=phrase,
                          preparer=lambda d: preparer(d, opts, session), dossier_sortie=DOSSIER)
    if prefixe:
        nouveau = os.path.join(DOSSIER, prefixe + info['fichier'])
        os.replace(info['chemin'], nouveau)
        info.update(chemin=nouveau, fichier=os.path.basename(nouveau))
    os.chmod(info['chemin'], 0o600)
    return info


def _retention_locale(garder: int) -> list[str]:
    noms = [n for n in os.listdir(DOSSIER) if n.endswith(ab.EXTENSION)]
    partis = ab.a_supprimer(noms, APP, hote(), garder)
    for n in partis:
        os.unlink(os.path.join(DOSSIER, n))
    return partis


@jobs.register('appbackup')
def _session_sauvegarde(ctx) -> dict:
    """Session de sauvegarde (manuelle ou planifiée) : fichier local, envoi, rétention."""
    acteur = ctx.session['actor']
    vers = bool(ctx.params.get('destination', True))
    r = reglages()
    try:
        phrase = db.read_secret(S_PHRASE)
        if not phrase:
            raise ab.ErreurSauvegarde('phrase_courte', min=ab.PHRASE_MIN)
        ctx.log('collecte de l\'état et chiffrement')
        info = creer_local(phrase, session=ctx.id)
        ctx.log(f'fichier {info["fichier"]} ({info["taille"]} octets, sha256 {info["sha256"][:16]}…)')
        ctx.progress(0.5)
        res = {'fichier': info['fichier'], 'taille': info['taille'], 'sha256': info['sha256'], 'destination': None}
        if vers and r['destination'].get('hote'):
            d = destination()
            ctx.log(f'envoi vers {d.decrire()}')
            d.envoyer(info['chemin'], info['fichier'])
            partis = d.appliquer_retention(APP, hote(), r['retention'])
            res.update(destination=d.decrire(), supprimes=partis)
            ctx.log(f'rétention ({r["retention"]} fichiers) : ' + (', '.join(partis) if partis else 'rien à supprimer'))
        # appliance : 3 fichiers si la destination a les siens, sinon la rétention réglée
        _retention_locale(GARDER_LOCAL if res['destination'] else r['retention'])
        ctx.progress(1)
        _maj_etat(derniere_reussite={'t': int(time.time()), 'fichier': info['fichier'], 'taille': info['taille'],
                                     'destination': res['destination'], 'acteur': acteur})
        journal('sauvegarde', acteur, f'{info["fichier"]} → {res["destination"] or "appliance"}')
        return res
    except Exception as e:  # noqa: BLE001 - tout échec est noté, alerté et rendu à la session
        msg = e.message('fr') if isinstance(e, ab.ErreurSauvegarde) else str(e)
        _maj_etat(dernier_echec={'t': int(time.time()), 'erreur': msg, 'acteur': acteur})
        journal('sauvegarde', acteur, msg, ok=False)
        _syslog(f'ALERTE sauvegarde de l\'application en échec : {msg}', 'user.err')
        raise RuntimeError(msg) from None


def lancer(acteur: str, vers_destination: bool = True) -> str:
    if jobs.active_for(CIBLE):
        raise RuntimeError('Une sauvegarde de l\'application est déjà en cours.')
    if not db.read_secret(S_PHRASE):
        raise ab.ErreurSauvegarde('phrase_courte', min=ab.PHRASE_MIN)
    return jobs.submit('appbackup', CIBLE, 'Sauvegarde de l\'application', acteur, {'destination': vers_destination})


# ---------------------------------------------------------------------------------------------- fichiers
def fichiers_locaux() -> list[dict]:
    res = []
    for dossier, origine in ((DOSSIER, 'appliance'), (IMPORT, 'import')):
        if not os.path.isdir(dossier):
            continue
        for n in sorted(os.listdir(dossier)):
            p = os.path.join(dossier, n)
            if not n.endswith(ab.EXTENSION) or not os.path.isfile(p):
                continue
            try:
                e = ab.lire_entete(p)
            except ab.ErreurSauvegarde:
                e = {'fichier': n, 'taille': os.path.getsize(p), 'illisible': True}
            res.append({'nom': n, 'origine': origine, 'taille': e.get('taille'), 'version': e.get('version'),
                        'created': e.get('created'), 'host': e.get('host'), 'illisible': e.get('illisible', False)})
    return sorted(res, key=lambda x: x['nom'], reverse=True)


def chemin_local(nom: str) -> str:
    ab.nom_valide(nom)
    for d in (DOSSIER, IMPORT):
        p = os.path.join(d, nom)
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(nom)


def rapatrier(nom: str, dest: ab.Destination) -> str:
    """Fichier de la destination → dossier d'import."""
    ab.nom_valide(nom)
    os.makedirs(IMPORT, mode=0o700, exist_ok=True)
    p = os.path.join(IMPORT, nom)
    with travaux.en_cours('rapatriement'):
        dest.recuperer(nom, p + '.partiel')
        os.chmod(p + '.partiel', 0o600)
        os.replace(p + '.partiel', p)
    return p


# ---------------------------------------------------------------------------------------------- restauration
def _cert_couvre(pem: bytes) -> bool:
    """Image Docker : certificat de la sauvegarde encore bon pour l'adresse de cette installation (celle du certificat en
    service). Appliance : son certificat est à elle, gardé par le moteur root, jamais remis par une sauvegarde."""
    from cryptography import x509
    if config.appliance() or not os.path.isfile(config.TLS_CERT):
        return False

    def noms(b: bytes) -> set:
        try:
            return set(x509.load_pem_x509_certificate(b).extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        except (ValueError, x509.ExtensionNotFound):
            return set()
    with open(config.TLS_CERT, 'rb') as f:
        ici = noms(f.read())
    return bool(ici) and ici <= noms(pem)


def _remplacer_arbre(src: str, dst: str, mode: int = 0o700) -> None:
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(dst, mode=mode, exist_ok=True)
    _copier_arbre(src, dst)


def appliquer(d: str, manifest: dict) -> dict:
    """Remet l'état contenu dans d (data/ d'un .kbak vérifié)."""
    res = {'tls': 'gardé'}
    base = os.path.join(d, 'db', 'kigrate.db')
    cle = os.path.join(d, 'etc', 'secret.key')
    if not os.path.isfile(base) or not os.path.isfile(cle):
        raise ab.ErreurSauvegarde('integrite', detail='base ou clé maîtresse absente')
    # clé maîtresse et base ensemble : les secrets de la base sont chiffrés par cette clé
    os.makedirs(os.path.dirname(config.SECRET_KEY), exist_ok=True)
    shutil.copyfile(cle, config.SECRET_KEY + '.restaure')
    os.chmod(config.SECRET_KEY + '.restaure', 0o600)
    os.replace(config.SECRET_KEY + '.restaure', config.SECRET_KEY)
    socle = administration.en_service()
    generation = socle.acces.generation()
    _remettre_secrets(os.path.join(d, 'secrets'))
    ab.remplacer_sqlite(base, config.DB)
    db.init()                                           # schéma de la version installée (tables ajoutées)
    refus = socle.apres_restauration(generation)
    if refus:
        res['compte'] = refus
    now = int(time.time())
    # rien de la sauvegarde n'est rejoué : opérations en attente annulées, celles en cours closes
    db.x("UPDATE session SET state='annulée', ended=?, error='restauration de la sauvegarde de l''application' "
         "WHERE state IN ('en attente','en cours')", (now,))
    _maj_etat(derniere_tentative=now)                  # pas de sauvegarde planifiée rattrapée aussitôt
    if os.path.isdir(os.path.join(d, 'etc', 'ssh')):
        _remplacer_arbre(os.path.join(d, 'etc', 'ssh'), config.SSH_DIR)
    if os.path.isdir(os.path.join(d, 'var', 'outils')):
        _remplacer_arbre(os.path.join(d, 'var', 'outils'), config.OUTILS, 0o755)
    crt, key = os.path.join(d, 'etc', 'tls.crt'), os.path.join(d, 'etc', 'tls.key')
    if os.path.isfile(crt) and os.path.isfile(key):
        pem = open(crt, 'rb').read()
        if _cert_couvre(pem):
            for s, c in ((key, config.TLS_KEY), (crt, config.TLS_CERT)):
                shutil.copyfile(s, c + '.restaure')
                os.chmod(c + '.restaure', 0o600 if c == config.TLS_KEY else 0o644)
                os.replace(c + '.restaure', c)
            res['tls'] = 'restauré'
    return res


def occupe() -> list[str]:
    return [s['target_name'] for s in db.q("SELECT target_name FROM session WHERE state IN ('en attente','en cours')")]


@travaux.en_cours('restauration')
def restaurer(chemin: str, phrase: str, acteur: str, sauver_avant: bool = True) -> dict:
    """Restauration complète. sauver_avant : copie de l'état courant (refusée seulement si la phrase est trop courte)."""
    o = occupe()
    if o:
        raise RuntimeError('Restauration impossible pendant des opérations en cours : ' + ', '.join(o[:5]) + '.')
    nom = os.path.basename(chemin)
    sortie: dict = {}

    def avant():
        if not sauver_avant:
            return None
        p = db.read_secret(S_PHRASE) or phrase
        return creer_local(p, prefixe='avant-restauration-')['fichier']

    def _appliquer(d, manifest):
        sortie.update(appliquer(d, manifest))
    r = ab.restaurer(chemin, phrase, appli=APP, version_installee=__version__, appliquer=_appliquer, avant=avant)
    journal('restauration', acteur, f'{nom} (version {r["entete"]["version"]}, {r["entete"]["host"]}, '
                                    f'{r["entete"]["created"]}) ; état précédent : {r["avant"] or "non sauvegardé"} ; '
                                    f'certificat {sortie.get("tls")}')
    return {'entete': {k: r['entete'].get(k) for k in ('app', 'version', 'created', 'host')}, 'avant': r['avant'],
            **sortie}


def apres_restauration() -> None:
    """Service relancé (fils, planificateurs et caches repartent de l'état restauré) : le processus s'arrête, systemd
    (Restart=on-failure) ou Docker (restart: unless-stopped) le relance."""
    if config.SIMULATION:
        return
    travaux.ouvrir('restauration', suite=True)          # finie quand le service aura redémarré, qui efface les annonces
    threading.Timer(3, os._exit, (75,)).start()


def apercu(chemin: str, phrase: str) -> dict:
    a = ab.apercu(chemin, phrase, APP, __version__)
    return {'entete': {k: a['entete'].get(k) for k in ('app', 'version', 'created', 'host', 'sha256')},
            'extra': a['extra'], 'elements': a['elements']}


# ---------------------------------------------------------------------------------------------- planificateur
_stop = threading.Event()
fils: list[threading.Thread] = []


def verifier_echeance(maintenant: _dt.datetime | None = None) -> str | None:
    """Lance la sauvegarde planifiée si son heure est passée depuis la dernière tentative (une seule, sans
    rattrapage multiple après un arrêt)."""
    maintenant = maintenant or _maintenant()
    r = reglages()
    if not ab.a_lancer(r, etat().get('derniere_tentative'), maintenant):
        return None
    _maj_etat(derniere_tentative=int(maintenant.timestamp()))
    if jobs.active_for(CIBLE):
        return None
    if not db.read_secret(S_PHRASE):
        _maj_etat(dernier_echec={'t': int(time.time()), 'erreur': 'phrase de passe absente', 'acteur': 'planificateur'})
        journal('sauvegarde', 'planificateur', 'phrase de passe absente', ok=False)
        return None
    return jobs.submit('appbackup', CIBLE, 'Sauvegarde de l\'application', 'planificateur', {'destination': True})


def _boucle():
    while not _stop.wait(30):
        try:
            verifier_echeance()
        except Exception as e:  # noqa: BLE001 - le planificateur ne s'arrête pas
            print(f'kigrate : planificateur des sauvegardes : {e}', flush=True)


def start():
    if etat().get('derniere_tentative') is None:
        _maj_etat(derniere_tentative=int(time.time()))
    fils[:] = [threading.Thread(target=_boucle, daemon=True, name='kigrate-appbackup')]
    fils[0].start()


def resume() -> dict:
    """Tableau de bord : dernière réussite, dernier échec, prochaine échéance."""
    e = etat()
    r = reglages()
    rr, ee = e.get('derniere_reussite'), e.get('dernier_echec')
    return {'actif': r['actif'], 'prochaine': _iso(ab.prochaine_echeance(r, _maintenant())),
            'derniere_reussite': rr, 'dernier_echec': ee,
            'en_echec': bool(ee and (not rr or ee['t'] > rr['t']))}


def nettoyer_temporaires() -> None:
    """Fichiers partiels laissés par un arrêt brutal."""
    for d in (DOSSIER, IMPORT):
        if os.path.isdir(d):
            for n in os.listdir(d):
                if n.endswith('.partiel') or n.startswith('kbak-'):
                    p = os.path.join(d, n)
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.unlink(p)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe.part'))

