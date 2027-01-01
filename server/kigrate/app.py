"""API REST (/api/v1, documentée en OpenAPI sur /api/docs) et interface web de kigrate."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import os
import secrets
import tarfile
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.requests import ClientDisconnect

import ksocle
from ksocle.admin import Identite, Refus
from ksocle.admin.sauvegarde import MAX_RECU
from ksocle.appliance import sante, travaux
from ksocle.appliance.page import installer as installer_immuable
from ksocle.cache import installer_cache

from . import __version__, administration, appbackup, config, db, engine, hotadd, infra, jobs, plans, proxmox, sauvegarde, sshnode, vsphere

STATIC = os.path.join(os.path.dirname(__file__), 'static')
api = APIRouter()


USER = Depends(administration.utilisateur)


def ip_of(r: Request) -> str:
    return r.client.host if r.client else '?'


def startup():
    """Tâches de fond du service ; rien en essai (KIGRATE_NO_WORKERS=1)."""
    travaux.demarrer(Path(config.VAR), 'kigrate')
    if os.environ.get('KIGRATE_NO_WORKERS') == '1':
        return
    for ep in db.q("SELECT * FROM endpoint WHERE kind='vsphere'"):
        try:
            c = vsphere.Conn(ep, delai=60)       # le service attend ce nettoyage pour démarrer
            try:
                with travaux.en_cours('disque', suite=True):
                    hotadd.cleanup_leftovers(c)
            finally:
                c.close()
        except Exception as e:  # noqa: BLE001 - vCenter injoignable au démarrage : nettoyage au prochain essai
            print(f'kigrate : nettoyage au démarrage impossible sur {ep["host"]} : {e}', flush=True)
    jobs.start()
    sauvegarde.nettoyer_temporaires()
    sauvegarde.start()
    # bascule ou annulation de bascule interrompue par l'arrêt du service : reprise selon l'état réel des VM
    engine.resume_interrupted()
    plans.start()


@api.get('/api/v1/health')
def health(request: Request):
    """Santé réelle (publique) : base lisible, tâches de fond vivantes, accès vérifiés ; 503 sinon."""
    return sante.reponse({'status': 'ok', 'version': __version__}, (lambda: db.q('SELECT k FROM setting LIMIT 1'), lambda: administration.en_service().stock.reglage('alertes')),
                         getattr(request.app.state, 'taches', ()), (*jobs.fils, *plans.fils, *sauvegarde.fils),
                         administration.en_service().garde)


# ============================================================================================== premier démarrage
# Le compte, la connexion et l'assistant viennent du socle (ksocle.admin). Propre à kigrate : l'étape « sauvegarde planifiée »
# (compte déjà créé) et la restauration d'une sauvegarde au lieu de créer un compte. Ces routes sont publiques : chacune exige
# la session ouverte par le code de premier accès de la console.
class AppBackupSettingsIn(BaseModel):
    settings: dict = Field(default_factory=dict)
    destination_password: str | None = Field(None, max_length=500)
    passphrase: str | None = Field(None, max_length=500)
    clear_destination_password: bool = False
    confirmation: str | None = Field(None, max_length=1024)        # mot de passe ou code du compte (session ouverte)


class SetupBackupIn(AppBackupSettingsIn):
    session: str = Field(max_length=64)


class SetupTestIn(BaseModel):
    session: str = Field(max_length=64)
    destination: dict = Field(default_factory=dict)
    password: str = Field('', max_length=500)


@api.put('/api/v1/setup/appbackup')
def setup_backup(b: SetupBackupIn):
    """Étape « sauvegarde planifiée » : réglages refusés = rien d'enregistré."""
    u = administration.en_service().acces.setup_identite(b.session)
    r = sauvegarde.enregistrer_reglages(b.settings, b.destination_password, b.passphrase)
    sauvegarde.journal('reglages', u.utilisateur, 'sauvegarde planifiée réglée au premier démarrage')
    db.set_setting(sauvegarde.K_PREMIER, True)
    return r


@api.post('/api/v1/setup/appbackup/test')
def setup_backup_test(b: SetupTestIn):
    administration.en_service().acces.setup_identite(b.session)
    return sauvegarde.destination(b.destination, b.password).tester()


# ============================================================================================== plateformes
class EndpointIn(BaseModel):
    kind: str = Field(pattern=r'^(vsphere|proxmox)$')
    name: str = Field(pattern=r'^[a-z0-9][a-z0-9_.-]{1,62}$')
    host: str = Field(pattern=r'^[A-Za-z0-9:][A-Za-z0-9.:-]{0,252}$')
    username: str = Field(max_length=200, pattern=r'^[^\x00-\x1f\x7f]+$')
    credential: str = Field(max_length=500, pattern=r'^[^\x00-\x1f\x7f]+$')
    thumbprint: str = Field(pattern=r'^[0-9A-Fa-f:]{40,200}$')
    node: str | None = Field(None, pattern=r'^[a-z0-9][a-z0-9.-]{0,62}$')
    root_password: str | None = Field(None, max_length=200)
    ssh_fingerprint: str | None = Field(None, pattern=r'^SHA256:[A-Za-z0-9+/=]{20,80}$')


@api.get('/api/v1/endpoints/probe')
def endpoint_probe(host: str = Query(pattern=r'^[A-Za-z0-9:][A-Za-z0-9.:-]{0,252}$'), kind: str = Query(pattern=r'^(vsphere|proxmox)$'),
                   _: Identite = USER):
    """Empreintes à vérifier avant l'ajout (certificat TLS ; clé SSH du nœud pour Proxmox)."""
    try:
        if kind == 'vsphere':
            sha256, _pem = vsphere.fetch_thumbprint(host)
            return {'thumbprint': sha256}
        out = {'thumbprint': proxmox.fetch_thumbprint(host)}
    except OSError as e:                  # hôte éteint, port fermé, nom inconnu : message lisible, pas une erreur 500
        raise HTTPException(502, f'{host} injoignable : {e.strerror or e}') from None
    try:
        out['ssh_fingerprint'] = sshnode.scan_host_key(host)[1]
    except sshnode.SshError as e:
        out['ssh_error'] = str(e)
    return out


@api.get('/api/v1/endpoints')
def endpoints(_: Identite = USER):
    out = []
    for e in db.q('SELECT id, kind, name, host, username, thumbprint, options, created FROM endpoint ORDER BY name'):
        e['options'] = json.loads(e['options'] or '{}')
        out.append(e)
    return out


@api.post('/api/v1/endpoints')
def endpoint_add(b: EndpointIn, _: Identite = USER):
    try:
        return infra.add_endpoint(b.kind, b.name, b.host, b.username, b.credential, b.thumbprint, b.ssh_fingerprint,
                                  b.node, b.root_password)
    except ValueError as e:
        raise HTTPException(409 if 'déjà' in str(e) else 400, str(e))
    except Exception as e:  # noqa: BLE001 - tout échec de connexion annule l'ajout, message rendu tel quel
        raise HTTPException(400, f'connexion à {b.host} impossible : {e}')


@api.delete('/api/v1/endpoints/{eid}')
def endpoint_del(eid: str, _: Identite = USER):
    e = db.one('SELECT * FROM endpoint WHERE id=?', (eid,))
    if not e:
        raise HTTPException(404, 'plateforme inconnue')
    if db.one('SELECT 1 FROM plan WHERE src=? OR dst=?', (eid, eid)):
        raise HTTPException(409, 'plateforme utilisée par un plan')
    db.x('DELETE FROM mapping WHERE src=? OR dst=?', (eid, eid))
    db.x('DELETE FROM endpoint WHERE id=?', (eid,))
    db.delete_secret(f'endpoint-{eid}')
    return {'ok': True}


_inv_cache: dict[str, tuple[float, dict]] = {}


@api.get('/api/v1/endpoints/{eid}/inventory')
def endpoint_inventory(eid: str, refresh: bool = False, _: Identite = USER):
    e = engine.endpoint(eid)
    c = _inv_cache.get(eid)
    if c and not refresh and time.time() - c[0] < 120:
        return c[1]
    inv = infra.inventory(e)
    _inv_cache[eid] = (time.time(), inv)
    return inv


# ============================================================================================== correspondances
class MappingIn(BaseModel):
    kind: str = Field(pattern=r'^(network|folder|rpool|datastore)$')
    src: str
    dst: str
    src_ref: str = Field(max_length=300)
    src_label: str = Field(max_length=300)
    dst_ref: str | None = Field(None, max_length=300)
    dst_label: str | None = Field(None, max_length=300)
    action: str = Field('map', pattern=r'^(map|create|ignore)$')
    spec: dict = Field(default_factory=dict)


@api.get('/api/v1/mappings')
def mappings(src: str, dst: str, _: Identite = USER):
    return infra.list_mappings(src, dst)


@api.post('/api/v1/mappings')
def mapping_set(b: MappingIn, _: Identite = USER):
    engine.endpoint(b.src)
    engine.endpoint(b.dst)
    r = infra.set_mapping(b.kind, b.src, b.dst, b.src_ref, b.src_label, b.dst_ref, b.dst_label, b.action, b.spec)
    return r


@api.delete('/api/v1/mappings/{mid}')
def mapping_del(mid: str, _: Identite = USER):
    infra.delete_mapping(mid)
    return {'ok': True}


@api.get('/api/v1/mappings/propose')
def mapping_propose(src: str, dst: str, _: Identite = USER):
    return infra.propose(endpoint_inventory(src, False, _), endpoint_inventory(dst, False, _))


@api.post('/api/v1/mappings/apply')
def mapping_apply(src: str, dst: str, _: Identite = USER):
    log: list[str] = []
    with travaux.en_cours('correspondances') as t:
        def noter(ligne: str) -> None:
            log.append(ligne)
            t.avance()
        res = infra.apply(engine.endpoint(src), engine.endpoint(dst), noter)
    _inv_cache.pop(dst, None)
    return {'log': log, 'results': [{'kind': r['kind'], 'src': r['src_label'], 'dst': r['dst_ref'],
                                     'state': r['state']} for r in res]}


# ============================================================================================== plans
class PlanIn(BaseModel):
    name: str = Field(pattern=r'^[a-z0-9][a-z0-9_.-]{1,62}$')
    src: str
    dst: str
    options: plans.PlanOptions = Field(default_factory=plans.PlanOptions)
    guest_password: str | None = Field(None, max_length=200)


def _plan_public(p: dict) -> dict:
    p = dict(p)
    p['options'] = json.loads(p['options']) if isinstance(p['options'], str) else p['options']
    p['vms'] = [_mig_public(m) for m in plans.members(p['id'])]
    p['guest_password_set'] = bool(db.read_secret(f'guest-plan-{p["id"]}'))
    return p


@api.get('/api/v1/plans')
def plans_list(_: Identite = USER):
    return [_plan_public(p) for p in db.q('SELECT * FROM plan ORDER BY name')]


@api.get('/api/v1/plans/{pid}')
def plan_get(pid: str, _: Identite = USER):
    return _plan_public(plans.get(pid))


def _plan_check(b: PlanIn):
    s, d = engine.endpoint(b.src), engine.endpoint(b.dst)
    if s['kind'] != 'vsphere':
        raise HTTPException(400, 'source : un vCenter est attendu')
    if b.options.method == 'vmotion' and d['kind'] != 'vsphere':
        raise HTTPException(400, 'vMotion : la cible doit être un vCenter')
    if b.src == b.dst:
        raise HTTPException(400, 'source et cible identiques')


@api.post('/api/v1/plans')
def plan_add(b: PlanIn, u: Identite = USER):
    _plan_check(b)
    if db.one('SELECT 1 FROM plan WHERE name=?', (b.name,)):
        raise HTTPException(409, 'plan existant')
    pid = db.new_id('p')
    now = int(time.time())
    db.x('INSERT INTO plan(id, name, src, dst, method, options, created, updated) VALUES(?,?,?,?,?,?,?,?)',
         (pid, b.name, b.src, b.dst, b.options.method, b.options.model_dump_json(), now, now))
    if b.guest_password:
        db.write_secret(f'guest-plan-{pid}', b.guest_password)
    return plan_get(pid, u)


@api.put('/api/v1/plans/{pid}')
def plan_put(pid: str, b: PlanIn, u: Identite = USER):
    plans.get(pid)
    _plan_check(b)
    db.x('UPDATE plan SET name=?, src=?, dst=?, method=?, options=?, updated=? WHERE id=?',
         (b.name, b.src, b.dst, b.options.method, b.options.model_dump_json(), int(time.time()), pid))
    if b.guest_password:
        db.write_secret(f'guest-plan-{pid}', b.guest_password)
    return plan_get(pid, u)


@api.delete('/api/v1/plans/{pid}')
def plan_del(pid: str, _: Identite = USER):
    plans.get(pid)
    busy = [m['name'] for m in plans.members(pid) if m['state'] in ('test', 'basculee')]
    if busy:
        raise HTTPException(409, f'VM en test ou basculées : {", ".join(busy)} (annuler ou confirmer d\'abord)')
    for m in plans.members(pid):
        db.delete_secret(f'guest-{m["id"]}')
    db.x('DELETE FROM migration WHERE plan_id=?', (pid,))
    db.x('DELETE FROM plan WHERE id=?', (pid,))
    db.delete_secret(f'guest-plan-{pid}')
    return {'ok': True}


class MemberIn(BaseModel):
    vms: list[str] = Field(default_factory=list, max_length=500)          # moid des VM
    folders: list[str] = Field(default_factory=list, max_length=100)      # moid de dossiers (VM incluses)
    pools: list[str] = Field(default_factory=list, max_length=100)        # moid de pools de ressources
    tier: int = Field(1, ge=1, le=99)
    options: dict = Field(default_factory=dict)


@api.post('/api/v1/plans/{pid}/vms')
def plan_add_vms(pid: str, b: MemberIn, u: Identite = USER):
    p = plans.get(pid)
    inv = endpoint_inventory(p['src'], False, u)
    folders = {f['ref']: f for f in inv['folders']}

    def under(fref, ref):
        while ref:
            if ref == fref:
                return True
            ref = folders.get(ref, {}).get('parent')
        return False
    picked = {v['ref']: v for v in inv['vms'] if v['ref'] in b.vms
              or any(under(f, v['folder']) for f in b.folders) or v['pool'] in b.pools}
    added = []
    now = int(time.time())
    try:
        options = plans.options_vm(b.options)
    except ValueError as e:
        raise HTTPException(422, f'options invalides : {e}')
    for v in picked.values():
        if db.one('SELECT 1 FROM migration WHERE src_uuid=? AND state NOT IN (\'migree\')', (v['uuid'],)):
            continue
        mid = db.new_id('g')
        db.x('INSERT INTO migration(id, plan_id, src_ref, src_uuid, name, tier, state, options, created, updated) '
             'VALUES(?,?,?,?,?,?,?,?,?,?)', (mid, pid, v['ref'], v['uuid'], v['name'], b.tier, 'inventoriee',
                                              json.dumps(options),
                                              now, now))
        added.append(v['name'])
    return {'added': added}


class MigPatch(BaseModel):
    tier: int | None = Field(None, ge=1, le=99)
    options: dict | None = None
    guest_password: str | None = Field(None, max_length=200)


@api.put('/api/v1/migrations/{mid}')
def mig_patch(mid: str, b: MigPatch, _: Identite = USER):
    m = engine.migration(mid)
    if b.tier is not None:
        db.x('UPDATE migration SET tier=? WHERE id=?', (b.tier, mid))
    if b.options is not None:
        o = {**m['options'], **b.options}
        # mêmes règles que les options du plan (noms de stockage, de pont, délais…)
        try:
            plans.options_vm(b.options)
            plans.PlanOptions.model_validate({**engine.plan_of(m)['options'], **{k: v for k, v in o.items() if k not in ('ip', 'vmid')}})
        except ValueError as e:
            raise HTTPException(422, f'options invalides : {e}')
        db.x('UPDATE migration SET options=? WHERE id=?', (json.dumps(o), mid))
    if b.guest_password:
        db.write_secret(f'guest-{mid}', b.guest_password)
    return _mig_public(engine.migration(mid))


@api.delete('/api/v1/migrations/{mid}')
def mig_del(mid: str, _: Identite = USER):
    m = engine.migration(mid)
    if m['state'] in ('test', 'basculee'):
        raise HTTPException(409, 'VM en test ou basculée')
    db.x('DELETE FROM migration WHERE id=?', (mid,))
    db.delete_secret(f'guest-{mid}')
    return {'ok': True}


def _mig_public(m: dict) -> dict:
    m = dict(m)
    for k in ('options', 'target', 'repl', 'metrics'):
        if isinstance(m.get(k), str):
            m[k] = json.loads(m[k] or '{}')
    rv = (m.get('repl') or {}).get('reverse')
    if rv and 'alloc' in rv:
        # liste des zones allouées de la source : interne au moteur, seul son volume est exposé
        m['repl'] = {**m['repl'], 'reverse': {**{k: v for k, v in rv.items() if k != 'alloc'},
                     'alloc_bytes': {d: sum(l for _, l in z) for d, z in (rv['alloc'] or {}).items()}}}
    try:
        m['method'] = engine.plan_of(m)['options'].get('method', 'replication')
    except (KeyError, TypeError):
        m['method'] = 'replication'
    m['session'] = jobs.active_for(m['id'])
    return m


@api.get('/api/v1/migrations')
def migs(plan: str | None = None, _: Identite = USER):
    rows = db.q('SELECT * FROM migration' + (' WHERE plan_id=?' if plan else '') + ' ORDER BY tier, name',
                (plan,) if plan else ())
    return [_mig_public(m) for m in rows]


@api.get('/api/v1/migrations/{mid}')
def mig_get(mid: str, _: Identite = USER):
    m = _mig_public(engine.migration(mid))
    m['reports'] = [{**r, 'data': json.loads(r['data'])} for r in
                    db.q('SELECT * FROM report WHERE migration_id=? ORDER BY created DESC LIMIT 50', (mid,))]
    return m


@api.post('/api/v1/migrations/{mid}/{op}')
def mig_op(mid: str, op: str, u: Identite = USER):
    if op not in engine.OPS:
        raise HTTPException(404, 'opération inconnue')
    if jobs.active_for(mid):
        raise HTTPException(409, 'une opération est déjà en cours pour cette VM')
    sid = engine.submit(op, mid, u.utilisateur)
    return {'session': sid}


@api.post('/api/v1/plans/{pid}/run/{op}')
def plan_op(pid: str, op: str, u: Identite = USER):
    if op not in plans.OP_STATES:
        raise HTTPException(404, 'opération inconnue')
    if jobs.active_for('plan-' + pid):
        raise HTTPException(409, 'une opération est déjà en cours pour ce plan')
    sid = plans.submit(pid, op, u.utilisateur)
    return {'session': sid}


@api.get('/api/v1/reports')
def reports(plan: str | None = None, limit: int = Query(200, le=2000), _: Identite = USER):
    rows = db.q('SELECT r.*, m.name vm FROM report r LEFT JOIN migration m ON m.id=r.migration_id'
                + (' WHERE r.plan_id=?' if plan else '') + ' ORDER BY r.created DESC LIMIT ?',
                ((plan, limit) if plan else (limit,)))
    for r in rows:
        r['data'] = json.loads(r['data'])
    return rows


# ============================================================================================== sauvegarde de l'application
# Fichier .kbak (norme commune des applis) : tout l'état de l'appliance, distinct de la configuration. Un seul compte
# (administrateur) : toutes les routes exigent la session ; la restauration exige en plus un code TOTP frais (double
# authentification active) ou le mot de passe.
class AppBackupRunIn(BaseModel):
    destination: bool = True


class AppBackupFileIn(BaseModel):
    source: str = Field('local', pattern=r'^(local|destination)$')
    nom: str = Field(max_length=220)
    phrase: str = Field(max_length=500)


class AppBackupRestoreIn(AppBackupFileIn):
    password: str = Field('', max_length=200)
    code: str = Field('', max_length=16)


class AppBackupTestIn(BaseModel):
    destination: dict | None = None
    password: str | None = Field(None, max_length=500)


class AppBackupNomIn(BaseModel):
    nom: str = Field(max_length=220)


def _kbak(source: str, nom: str, dest: appbackup.Destination | None = None) -> str:
    """Chemin local du fichier ; « destination » : rapatrié d'abord dans le dossier d'import."""
    if source == 'destination':
        return sauvegarde.rapatrier(nom, dest or sauvegarde.destination())
    try:
        return sauvegarde.chemin_local(nom)
    except FileNotFoundError:
        raise HTTPException(404, 'fichier de sauvegarde inconnu') from None


async def _ecrire_flux(request: Request, chemin: str, maxi: int) -> tuple[int, str]:
    """Corps brut écrit par morceaux ; rend (taille, SHA-256). Trop gros ou envoi coupé : fichier partiel effacé."""
    lg = request.headers.get('content-length') or ''
    trop = HTTPException(413, f'fichier trop gros ({maxi >> 20} Mio au plus)')
    if lg.isdigit() and int(lg) > maxi:
        raise trop
    n, h = 0, hashlib.sha256()
    try:
        with travaux.en_cours('envoi') as t, open(chemin, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            async for m in request.stream():
                t.avance()
                n += len(m)
                if n > maxi:
                    raise trop
                h.update(m)
                f.write(m)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):         # refusé pendant une mise en service : rien commencé
            os.unlink(chemin)
        raise
    return n, h.hexdigest()


async def _recevoir(request: Request, nom: str) -> dict:
    """Fichier .kbak envoyé par le navigateur (corps brut, en flux) → dossier d'import ; rend l'en-tête lisible."""
    appbackup.nom_valide(nom)
    os.makedirs(sauvegarde.IMPORT, mode=0o700, exist_ok=True)
    p = os.path.join(sauvegarde.IMPORT, nom)
    tmp = p + '.partiel'
    await _ecrire_flux(request, tmp, MAX_RECU)
    try:
        e = appbackup.lire_entete(tmp)
    except appbackup.ErreurSauvegarde:
        os.unlink(tmp)
        raise
    os.replace(tmp, p)
    return dict(e, fichier=nom)


@api.get('/api/v1/appbackup')
def appbackup_state(_: Identite = USER):
    return {'settings': sauvegarde.reglages_publics(), 'status': sauvegarde.resume(),
            'local': sauvegarde.fichiers_locaux(), 'journal': list(reversed(db.get_setting(sauvegarde.K_JOURNAL, []) or []))[:50],
            'session': jobs.active_for(sauvegarde.CIBLE), 'ports': appbackup.PORTS_DESTINATION,
            'app': sauvegarde.APP, 'host': sauvegarde.hote(), 'version': __version__}


@api.get('/api/v1/appbackup/status')
def appbackup_status(_: Identite = USER):
    return {**sauvegarde.resume(), 'premier': not db.get_setting(sauvegarde.K_PREMIER, False)}


@api.get('/api/v1/appbackup/destination')
def appbackup_remote(_: Identite = USER):
    d = sauvegarde.destination()
    return {'destination': d.decrire(), 'files': d.lister()}


@api.post('/api/v1/appbackup/run')
def appbackup_run(b: AppBackupRunIn, u: Identite = USER):
    sid = sauvegarde.lancer(u.utilisateur, b.destination)
    sauvegarde.journal('lancement', u.utilisateur, 'vers la destination' if b.destination else 'sur l\'appliance')
    return {'session': sid}


@api.get('/api/v1/appbackup/settings')
def appbackup_settings(_: Identite = USER):
    return sauvegarde.reglages_publics()


@api.put('/api/v1/appbackup/settings')
def appbackup_settings_put(b: AppBackupSettingsIn, request: Request, u: Identite = USER):
    """Phrase de passe, destination ou son mot de passe, sauvegarde planifiée coupée, moins de copies gardées : identité
    redemandée. Qui a volé une session ne se fait pas envoyer une sauvegarde qu'il saurait ouvrir et n'efface pas celles en place."""
    if b.passphrase or b.destination_password or b.clear_destination_password or sauvegarde.destination_changee(b.settings) \
            or sauvegarde.moins_de_copies(b.settings):
        try:
            administration.en_service().acces.reauth(u, b.confirmation, request.cookies, ip_of(request))
        except Refus:
            if b.confirmation:
                sauvegarde.journal('reglages', u.utilisateur, 'ré-authentification refusée', ok=False)
            raise
    r = sauvegarde.enregistrer_reglages(b.settings, b.destination_password, b.passphrase, b.clear_destination_password)
    d = r['destination']
    sauvegarde.journal('reglages', u.utilisateur, ('planifiée ' + r['frequence'] + ' ' + r['heure'] if r['actif'] else 'non planifiée')
                       + (f' ; {d["type"]} {d["hote"]}' if d.get('hote') else '') + f' ; rétention {r["retention"]}'
                       + (' ; phrase de passe changée' if b.passphrase else '')
                       + (' ; mot de passe de la destination changé' if b.destination_password else ''))
    db.set_setting(sauvegarde.K_PREMIER, True)
    return r


@api.post('/api/v1/appbackup/test')
def appbackup_test(b: AppBackupTestIn, u: Identite = USER):
    d = sauvegarde.destination(b.destination, b.password)
    try:
        r = d.tester()
    except appbackup.ErreurSauvegarde as e:
        sauvegarde.journal('test', u.utilisateur, f'{d.decrire()} : {e.message("fr")}', ok=False)
        raise
    sauvegarde.journal('test', u.utilisateur, d.decrire())
    return r


@api.post('/api/v1/appbackup/upload')
async def appbackup_upload(request: Request, name: str = Query(max_length=220), u: Identite = USER):
    e = await _recevoir(request, name)
    sauvegarde.journal('envoi', u.utilisateur, f'{name} ({e.get("taille")} octets) envoyé par le navigateur')
    return e


@api.post('/api/v1/appbackup/fetch')
def appbackup_fetch(b: AppBackupNomIn, u: Identite = USER):
    p = sauvegarde.rapatrier(b.nom, sauvegarde.destination())
    sauvegarde.journal('rapatriement', u.utilisateur, b.nom)
    return appbackup.lire_entete(p)


@api.get('/api/v1/appbackup/files/{nom}')
def appbackup_download(nom: str, u: Identite = USER):
    p = _kbak('local', nom)
    sauvegarde.journal('telechargement', u.utilisateur, nom)
    return FileResponse(p, media_type='application/octet-stream', filename=nom)


@api.delete('/api/v1/appbackup/files/{nom}')
def appbackup_delete(nom: str, u: Identite = USER):
    os.unlink(_kbak('local', nom))
    sauvegarde.journal('suppression', u.utilisateur, nom)
    return {'ok': True}


@api.post('/api/v1/appbackup/preview')
def appbackup_preview(b: AppBackupFileIn, _: Identite = USER):
    return sauvegarde.apercu(_kbak(b.source, b.nom), b.phrase)


@api.post('/api/v1/appbackup/restore')
def appbackup_restore(b: AppBackupRestoreIn, request: Request, u: Identite = USER):
    try:
        administration.en_service().confirmer_restauration(u, b.password, b.code, ip_of(request))
    except Refus:
        sauvegarde.journal('restauration', u.utilisateur, f'{b.nom} : ré-authentification refusée', ok=False)
        raise
    p = _kbak(b.source, b.nom)
    try:
        r = sauvegarde.restaurer(p, b.phrase, u.utilisateur)
    except appbackup.ErreurSauvegarde as e:
        sauvegarde.journal('restauration', u.utilisateur, f'{b.nom} : {e.message("fr")}', ok=False)
        raise
    _inv_cache.clear()
    sauvegarde.apres_restauration()
    return {'ok': True, **r}


# ---------------------------------------------------------------------------------------------- assistant : restaurer
# Premier démarrage sans compte : le code de premier accès (console de la VM) ouvre la session de l'assistant, qui peut
# restaurer une sauvegarde au lieu de créer un compte (le compte restauré sert ensuite à se connecter).
class SetupRestoreIn(BaseModel):
    session: str = Field(max_length=64)
    source: str = Field('import', pattern=r'^(import|destination)$')
    nom: str = Field('', max_length=220)
    phrase: str = Field('', max_length=500)
    destination: dict | None = None
    password: str = Field('', max_length=500)


def _setup_session(t: str) -> None:
    a = administration.en_service().acces
    a._session_setup(t)
    if not a.besoin_enrolement():
        raise Refus(409, 'enrol.deja_fait')


def _setup_kbak(b: SetupRestoreIn) -> str:
    if b.source == 'destination':
        return sauvegarde.rapatrier(b.nom, sauvegarde.destination(b.destination or {}, b.password))
    appbackup.nom_valide(b.nom)
    p = os.path.join(sauvegarde.IMPORT, b.nom)
    if not os.path.isfile(p):
        raise HTTPException(404, 'fichier de sauvegarde inconnu')
    return p


@api.post('/api/v1/setup/restore/upload')
async def setup_restore_upload(request: Request, session: str = Query(max_length=64), name: str = Query(max_length=220)):
    _setup_session(session)
    return await _recevoir(request, name)


@api.post('/api/v1/setup/restore/list')
def setup_restore_list(b: SetupRestoreIn):
    _setup_session(b.session)
    d = sauvegarde.destination(b.destination or {}, b.password)
    return {'destination': d.decrire(), 'files': d.lister()}


@api.post('/api/v1/setup/restore/preview')
def setup_restore_preview(b: SetupRestoreIn):
    _setup_session(b.session)
    return sauvegarde.apercu(_setup_kbak(b), b.phrase)


@api.post('/api/v1/setup/restore/run')
def setup_restore_run(b: SetupRestoreIn):
    _setup_session(b.session)
    r = sauvegarde.restaurer(_setup_kbak(b), b.phrase, 'assistant')
    db.set_setting(sauvegarde.K_PREMIER, True)
    _inv_cache.clear()
    sauvegarde.apres_restauration()
    a = administration.en_service().compte() or {}
    return {'ok': True, 'username': a.get('utilisateur'), 'totp': a.get('totp_etat') == 'on', **r}


@api.post('/api/v1/appbackup/premier')
def appbackup_premier(_: Identite = USER):
    """Proposition du premier démarrage (restaurer / planifier) traitée ou écartée : plus affichée."""
    db.set_setting(sauvegarde.K_PREMIER, True)
    return {'ok': True}


# ============================================================================================== outils invités
def _virtio_info() -> dict:
    p = os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe')
    if not os.path.exists(p):
        return {'present': False}
    try:
        sha = open(p + '.sha256').read().strip()
    except OSError:
        sha = None
    return {'present': True, 'size': os.path.getsize(p), 'sha256': sha}


VIRTIO_MIN, VIRTIO_MAX = 1_000_000, 512 << 20        # octets
_virtio_accords: dict[str, dict] = {}                 # ticket → envoi accordé (en mémoire, un seul usage, 10 min)
_virtio_verrou = threading.Lock()                    # un envoi à la fois


class VirtioAccordIn(BaseModel):
    sha256: str = Field(pattern=r'^[0-9a-fA-F]{64}$')
    confirmation: str | None = Field(None, max_length=1024)


def _tracer_virtio(u: Identite, objet: str, ip: str, ok: bool = True) -> None:
    administration.en_service().audit.ecrire(u.utilisateur, u.methode, 'outils.virtio', objet, None, 'ok' if ok else 'echec', ip)


@api.post('/api/v1/tools/virtio/accord')
def tools_virtio_accord(b: VirtioAccordIn, request: Request, u: Identite = USER):
    """Identité redemandée avant l'envoi : ce fichier est exécuté en administrateur dans les VM Windows. Le ticket ne vaut que
    pour le fichier de cette empreinte."""
    administration.en_service().acces.reauth(u, b.confirmation, request.cookies, ip_of(request))
    t = time.monotonic()
    for k in [k for k, a in _virtio_accords.items() if a['fin'] < t]:
        _virtio_accords.pop(k, None)
    ticket = secrets.token_urlsafe(32)
    _virtio_accords[ticket] = {'sha256': b.sha256.lower(), 'qui': u.utilisateur, 'fin': t + 600}
    return {'ticket': ticket, 'taille_max': VIRTIO_MAX}


@api.post('/api/v1/tools/virtio')
async def tools_virtio(request: Request, ticket: str = Query('', max_length=64), u: Identite = USER):
    """Dépôt de virtio-win-guest-tools.exe (corps brut, 512 Mio au plus) : pilotes et agent installés dans les invités Windows.
    L'ancien fichier reste en place tant que le nouveau n'est pas reçu en entier avec l'empreinte annoncée."""
    a = _virtio_accords.pop(ticket, None)
    if not a or a['fin'] < time.monotonic() or a['qui'] != u.utilisateur:
        raise HTTPException(403, 'envoi non confirmé, ou confirmation expirée : recommencer')
    p, ip = os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe'), ip_of(request)
    if not _virtio_verrou.acquire(blocking=False):
        raise HTTPException(409, 'un envoi des outils invités est déjà en cours')
    try:
        os.makedirs(config.OUTILS, exist_ok=True)
        n, h = await _ecrire_flux(request, p + '.part', VIRTIO_MAX)
        try:
            with open(p + '.part', 'rb') as f:
                if n < VIRTIO_MIN or f.read(2) != b'MZ':
                    raise HTTPException(400, 'exécutable Windows attendu (virtio-win-guest-tools.exe)')
            if h != a['sha256']:
                raise HTTPException(400, 'le fichier reçu n\'a pas l\'empreinte annoncée')
            os.replace(p + '.part', p)
        except BaseException:
            os.unlink(p + '.part')
            raise
        with open(p + '.sha256', 'w') as f:
            f.write(h + '\n')
    except ClientDisconnect:
        _tracer_virtio(u, 'envoi coupé, fichier partiel effacé', ip, ok=False)
        raise HTTPException(400, 'envoi coupé') from None
    except HTTPException as e:
        _tracer_virtio(u, f'refusé : {e.detail}', ip, ok=False)
        raise
    finally:
        _virtio_verrou.release()
    _tracer_virtio(u, f'sha256={h} octets={n}', ip)
    return {'sha256': h, 'size': n}


@api.get('/api/v1/appliance')
def appliance(_: Identite = USER):
    """Clé SSH publique de l'appliance (nœuds Proxmox) et outils invités Windows déposés."""
    try:
        pub = sshnode.public_key()
    except (OSError, sshnode.SshError):
        pub = None
    return {'ssh_public_key': pub, 'virtio_tools': _virtio_info()}


# ============================================================================================== suivi des opérations
@api.get('/api/v1/sessions/{sid}')
def session_get(sid: str, _: Identite = USER):
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    if not s:
        raise HTTPException(404, 'session inconnue')
    s['params'] = {k: v for k, v in json.loads(s['params']).items() if 'password' not in k}
    s['result'] = json.loads(s['result'] or '{}')
    return s


@api.post('/api/v1/sessions/{sid}/cancel')
def session_cancel(sid: str, _: Identite = USER):
    ok = jobs.cancel(sid)
    return {'ok': ok}


# ============================================================================================== à propos
PKG = os.path.dirname(os.path.abspath(__file__))


def _license_path() -> str | None:
    for p in (os.path.join(PKG, 'LICENSE'), os.path.join(PKG, '..', '..', 'LICENSE')):
        if os.path.isfile(p):
            return p
    return None


@api.get('/LICENSE')
def license_text():
    p = _license_path()
    if not p:
        raise HTTPException(404, 'texte de la licence absent')
    return FileResponse(p, media_type='text/plain; charset=utf-8')


@api.get('/api/v1/about/source')
def about_source(_: Identite = USER):
    """Code source correspondant (AGPL-3.0 §13) : archive tar.gz du contrôleur installé (Python, interface, docs)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        tar.add(PKG, arcname=f'kigrate-{__version__}', filter=lambda ti: None if '__pycache__' in ti.name else ti)
    return Response(buf.getvalue(), media_type='application/gzip',
                    headers={'content-disposition': f'attachment; filename="kigrate-{__version__}-source.tar.gz"'})


# ============================================================================================== interface
@api.get('/', response_class=HTMLResponse)
def index():
    p = os.path.join(STATIC, 'index.html')
    if not os.path.exists(p):
        raise HTTPException(404, 'interface absente')
    return FileResponse(p, headers={'Cache-Control': 'no-cache'})


class Fichiers(StaticFiles):
    """Fichiers de l'interface de kigrate, puis ceux de l'interface commune (ksocle.chemin_web, copie figée)."""

    def __init__(self):
        super().__init__(directory=STATIC)
        self.all_directories = [STATIC, ksocle.chemin_web()]


def _erreurs(app: FastAPI) -> None:
    @app.exception_handler(RuntimeError)
    async def runtime_error(_: Request, e: RuntimeError):
        return JSONResponse({'detail': str(e)}, status_code=400)

    @app.exception_handler(ValueError)
    async def value_error(_: Request, e: ValueError):
        return JSONResponse({'detail': str(e)}, status_code=400)

    @app.exception_handler(appbackup.ErreurSauvegarde)
    async def appbackup_error(_: Request, e: appbackup.ErreurSauvegarde):
        return JSONResponse({'detail': e.message('fr'), 'detail_en': e.message('en'), 'code': e.code}, status_code=400)


def creer() -> FastAPI:
    """Appli du service : accès vérifiés et administration commune d'abord, puis les routes de kigrate."""
    socle = administration.Administration()

    @asynccontextmanager
    async def vie(_app):
        startup()
        taches = app.state.taches = [] if os.environ.get('KIGRATE_NO_WORKERS') == '1' else [asyncio.create_task(t) for t in (
            sante.relancee(socle.alertes.boucle), sante.relancee(socle.securite.boucle), sante.relancee(socle.coupure.boucle))]
        yield
        for t in taches:
            t.cancel()
    app = FastAPI(title='kigrate', version=__version__, docs_url='/api/docs', redoc_url=None,
                  openapi_url='/api/openapi.json', swagger_ui_oauth2_redirect_url=None, lifespan=vie)
    app.state.socle = socle
    installer_cache(app, prefixes=('/static/',), pages=('/',))   # revalidation des fichiers après une mise à jour
    _erreurs(app)
    socle.installer(app)
    installer_immuable(app, socle, 'kigrate')         # page Système immuable : relais du moteur root de l'appliance
    # administration du système de l'appliance : réservée à une personne
    socle.humains.append((('POST', 'PUT', 'PATCH', 'DELETE'), '/api/v1/immuable', False))
    administration.alleger(app)

    @app.middleware('http')
    async def entetes(request: Request, suite):
        r = await suite(request)
        r.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        if request.url.path.startswith('/api/'):
            r.headers.setdefault('Cache-Control', 'no-store')     # mot de passe de maintenance… jamais en cache
        return r
    app.include_router(api)
    app.mount('/static', Fichiers(), name='static')
    return app
