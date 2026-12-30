"""Sessions (réplication, préparation, test, bascule, retour, confirmation, plans) : file d'attente persistante,
exécutée par un petit groupe de fils ; journal horodaté, progression, annulation. Une seule session active par
objet (migration ou plan)."""
from __future__ import annotations

import contextlib
import json
import logging
import sqlite3
import threading
import time
import traceback

from ksocle.admin import Refus
from ksocle.appliance import travaux

from . import db

log = logging.getLogger('kigrate.sessions')
KINDS = {}            # nom → fonction(session, ctx)
_cancel: dict[str, threading.Event] = {}
_lock = threading.Lock()
_running: set[str] = set()
_stop = threading.Event()
WORKERS = 6
# type de session → travail annoncé avant la mise en service d'une mise à jour (appliance/kigrate_socle)
TRAVAUX = {'mig-sync': 'replication', 'mig-prepare': 'preparation', 'mig-test': 'test', 'mig-test-cancel': 'test',
           'mig-cutover': 'bascule', 'mig-recover': 'bascule', 'mig-rollback': 'retour', 'mig-confirm-return': 'confirmation',
           'mig-confirm': 'confirmation', 'mig-vmotion': 'vmotion', 'plan': 'plan', 'appbackup': 'sauvegarde'}
fils: list[threading.Thread] = []
_fins: dict[str, tuple] = {}         # fins de session que la base a refusées : écrites plus tard par _worker


MESSAGE = 4096                       # caractères gardés d'un message


def propre(msg: str) -> str:
    """Message affiché et enregistré : il peut reprendre un texte écrit par une VM ou un nœud. Longueur bornée, caractères de
    commande et d'inversion du sens d'écriture retirés, lignes suivantes en retrait (jamais prises pour une entrée du journal)."""
    msg = str(msg)
    if len(msg) > MESSAGE:
        msg = msg[:MESSAGE] + ' … (message coupé)'
    lignes = (''.join(c if c.isprintable() else ' ' if c.isspace() else '' for c in l) for l in msg.splitlines())
    return '\n    '.join(l.rstrip() for l in lignes)


def propre_tout(o):
    """propre() sur tous les textes d'un rapport ou d'un résultat."""
    if isinstance(o, dict):
        return {propre(k): propre_tout(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [propre_tout(v) for v in o]
    return o if o is None or isinstance(o, (bool, int, float)) else propre(o)


class Ctx:
    def __init__(self, s: dict, travail: travaux.Travail | None = None):
        self.travail = travail or travaux.Travail()
        self.id = s['id']
        self.session = s
        self.params = json.loads(s['params'] or '{}')
        self.cancel = _cancel.setdefault(s['id'], threading.Event())
        self._last = 0.0
        self._p = 0.0

    def log(self, msg: str):
        line = time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + propre(msg) + '\n'
        db.x("UPDATE session SET log = log || ? WHERE id=?", (line, self.id))
        self.travail.avance()                                # étape franchie

    def avance(self, *_):
        """Octets copiés, sans progression affichée."""
        self.travail.avance()

    def progress(self, p: float):
        if p != self._p:                                     # une tâche figée au même pourcentage n'avance pas
            self._p = p
            self.travail.avance()
        now = time.time()
        if now - self._last >= 1 or p >= 1:
            self._last = now
            db.x('UPDATE session SET progress=? WHERE id=?', (round(max(0.0, min(1.0, p)), 4), self.id))

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()


class Cancelled(Exception):
    pass


def register(kind: str):
    def deco(fn):
        KINDS[kind] = fn
        return fn
    return deco


SESSIONS_MAX = 2000        # opérations terminées gardées ; les plus anciennes sont retirées à chaque nouvelle opération


def submit(kind: str, target: str, target_name: str, actor: str, params: dict | None = None) -> str:
    if kind not in KINDS:
        raise ValueError(f'type de session inconnu : {kind}')
    sid = db.new_id('s')
    db.x('INSERT INTO session(id, kind, target, target_name, actor, state, created, params) VALUES(?,?,?,?,?,?,?,?)',
         (sid, kind, target, target_name, actor, 'en attente', int(time.time()), json.dumps(params or {})))
    db.x("DELETE FROM session WHERE state NOT IN ('en attente','en cours') AND id NOT IN "
         '(SELECT id FROM session ORDER BY created DESC, rowid DESC LIMIT ?)', (SESSIONS_MAX,))
    return sid


def active_for(target: str) -> dict | None:
    return db.one("SELECT * FROM session WHERE target=? AND state IN ('en attente','en cours') ORDER BY created "
                  "LIMIT 1", (target,))


def cancel(sid: str) -> bool:
    s = db.one('SELECT state FROM session WHERE id=?', (sid,))
    if not s:
        return False
    if s['state'] == 'en attente':
        db.x("UPDATE session SET state='annulée', ended=? WHERE id=?", (int(time.time()), sid))
        return True
    if s['state'] == 'en cours':
        _cancel.setdefault(sid, threading.Event()).set()
        return True
    return False


def _pick() -> tuple[dict, travaux.Travail] | None:
    pause = travaux.en_pause()                   # mise en service ou redémarrage accordé : la file attend
    with _lock:
        busy = {db.one('SELECT target FROM session WHERE id=?', (i,))['target'] for i in _running}
        for s in db.q("SELECT * FROM session WHERE state='en attente' ORDER BY created"):
            if s['target'] in busy:
                continue
            # opération d'un plan en cours : partie d'un travail déjà accepté, elle va au bout
            suite = json.loads(s['params'] or '{}').get('plan_session') in _running
            if pause and not suite:              # sans rien annoncer : un essai toutes les deux secondes prolongerait l'attente
                continue
            try:
                t = travaux.ouvrir(TRAVAUX.get(s['kind'], 'replication'), suite, annonce_exigee=True)
            except Refus:                        # mise en service ou redémarrage : la file attend, rien n'est perdu
                continue
            try:
                db.x("UPDATE session SET state='en cours', started=? WHERE id=? AND state='en attente'",
                     (int(time.time()), s['id']))
            except BaseException:
                t.fermer()
                raise
            _running.add(s['id'])
            return s, t
    return None


def _run(s: dict, travail: travaux.Travail | None = None):
    travail = travail or travaux.Travail()
    try:
        _executer(s, Ctx(s, travail))
    finally:                                     # quoi qu'il arrive : plus annoncée, et l'objet est libre
        with _lock:
            _running.discard(s['id'])
        _cancel.pop(s['id'], None)
        travail.fermer()


def _executer(s: dict, ctx: Ctx):
    def dire(msg: str):
        with contextlib.suppress(sqlite3.Error):             # base occupée : la fin de la session s'écrit quand même
            ctx.log(msg)
    try:
        result = KINDS[s['kind']](ctx) or {}
        fin = ('réussie', None, json.dumps(propre_tout(result)))
    except Cancelled:
        dire('session annulée')
        fin = ('annulée', None, None)
    except Exception as e:  # noqa: BLE001 - toute erreur termine la session en échec, avec son message
        dire(f'ERREUR : {e}')
        if not isinstance(e, RuntimeError):
            dire(traceback.format_exc()[-2000:])
        fin = ('échec', propre(e), None)
    _fins[s['id']] = (*fin, int(time.time()))
    _clore()


def _clore() -> None:
    """Écrit la fin des sessions finies. Une base occupée ou un disque plein ne la perd pas : _worker réessaie."""
    for sid, (etat, erreur, resultat, quand) in list(_fins.items()):
        try:
            db.x("UPDATE session SET state=?, error=COALESCE(?, error), result=COALESCE(?, result), ended=?, "
                 "progress=CASE WHEN ?='réussie' THEN 1 ELSE progress END WHERE id=? AND state='en cours'",
                 (etat, erreur, resultat, quand, etat, sid))
        except sqlite3.Error as e:
            log.error('fin de la session %s non enregistrée, nouvel essai : %s', sid, e)
            return
        _fins.pop(sid, None)


def _orphelines() -> None:
    """Sessions « en cours » que plus aucun fil n'exécute : closes, sinon elles retiendraient les redémarrages pour toujours."""
    with _lock:                                  # _pick inscrit la session et son exécution sous le même verrou
        for r in db.q("SELECT id FROM session WHERE state='en cours'"):
            if r['id'] not in _running and r['id'] not in _fins:
                db.x("UPDATE session SET state='échec', error='opération arrêtée sans fin enregistrée', ended=? "
                     "WHERE id=? AND state='en cours'", (int(time.time()), r['id']))


def _worker():
    while not _stop.is_set():
        try:
            _clore()
            _orphelines()
            pris = _pick()
            if pris:
                _run(*pris)
                continue
        except Exception as e:  # noqa: BLE001 - base occupée, disque plein… : la file ne s'arrête pas
            log.error('file des opérations : %s : %s', type(e).__name__, e)
        _stop.wait(2)


def start():
    # sessions interrompues par un redémarrage du service
    db.x("UPDATE session SET state='échec', error='service redémarré pendant la session', ended=? "
         "WHERE state='en cours'", (int(time.time()),))
    fils[:] = [threading.Thread(target=_worker, daemon=True, name='kigrate-session') for _ in range(WORKERS)]
    for f in fils:
        f.start()


def stop():
    _stop.set()


def run_inline(kind: str, target: str, name: str, actor: str, params: dict | None = None) -> dict:
    """Exécution synchrone (tests, outils) : même chemin que la file."""
    sid = submit(kind, target, name, actor, params)
    s = db.one('SELECT * FROM session WHERE id=?', (sid,))
    with _lock:
        db.x("UPDATE session SET state='en cours', started=? WHERE id=?", (int(time.time()), sid))
        _running.add(sid)
    _run(s, travaux.ouvrir(TRAVAUX.get(kind, 'replication')))
    return db.one('SELECT * FROM session WHERE id=?', (sid,))
