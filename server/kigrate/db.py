"""Base locale de l'appliance kigrate (SQLite, WAL) : réglages, secrets chiffrés, plateformes (vCenter, Proxmox),
correspondances, plans, migrations, sessions (opérations du moteur), rapports.

Les secrets (mot de passe de l'administrateur haché, mots de passe vCenter, jetons d'API Proxmox, comptes invités) sont chiffrés en AES-256-GCM
avec la clé locale de l'appliance (config.SECRET_KEY, 0600, créée au premier démarrage)."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS setting(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secret(k TEXT PRIMARY KEY, v BLOB NOT NULL);
-- plateformes : vsphere (vCenter) ou proxmox (nœud / cluster) ; secret : endpoint-<id>
CREATE TABLE IF NOT EXISTS endpoint(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL UNIQUE, host TEXT NOT NULL, username TEXT NOT NULL,
  thumbprint TEXT NOT NULL, options TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL);
-- correspondances source → cible (réseaux, dossiers, pools de ressources, stockages) d'un couple de plateformes
CREATE TABLE IF NOT EXISTS mapping(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, src_ref TEXT NOT NULL,
  src_label TEXT NOT NULL, dst_ref TEXT, dst_label TEXT, action TEXT NOT NULL DEFAULT 'map',
  spec TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL DEFAULT 'à faire', created INTEGER NOT NULL,
  UNIQUE(kind, src, dst, src_ref));
-- plans de migration (groupe de VM, paliers, délais, scripts, contrôles, politique de la source)
CREATE TABLE IF NOT EXISTS plan(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, src TEXT NOT NULL, dst TEXT NOT NULL, method TEXT NOT NULL,
  options TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL DEFAULT 'brouillon', created INTEGER NOT NULL,
  updated INTEGER NOT NULL);
-- une VM d'un plan et son état dans le cycle (Inventoriée … Migrée)
CREATE TABLE IF NOT EXISTS migration(
  id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plan(id) ON DELETE CASCADE, src_ref TEXT NOT NULL,
  src_uuid TEXT, name TEXT NOT NULL, tier INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL,
  options TEXT NOT NULL DEFAULT '{}', target TEXT NOT NULL DEFAULT '{}', repl TEXT NOT NULL DEFAULT '{}',
  metrics TEXT NOT NULL DEFAULT '{}', last_sync INTEGER, error TEXT, created INTEGER NOT NULL,
  updated INTEGER NOT NULL, UNIQUE(plan_id, src_ref));
CREATE TABLE IF NOT EXISTS session(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, target_name TEXT NOT NULL, actor TEXT NOT NULL,
  state TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0, created INTEGER NOT NULL, started INTEGER, ended INTEGER,
  params TEXT NOT NULL DEFAULT '{}', result TEXT NOT NULL DEFAULT '{}', error TEXT, log TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS session_created ON session(created);
-- rapport de chaque opération (test, bascule, annulation, confirmation) : étapes, contrôles, durées d'arrêt
CREATE TABLE IF NOT EXISTS report(
  id TEXT PRIMARY KEY, migration_id TEXT, plan_id TEXT, op TEXT NOT NULL, created INTEGER NOT NULL,
  ok INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS report_mig ON report(migration_id, created);
"""

_local = threading.local()
_wlock = threading.RLock()


def conn() -> sqlite3.Connection:
    c = getattr(_local, 'c', None)
    if c is None or getattr(_local, 'path', None) != config.DB:
        os.makedirs(os.path.dirname(config.DB), exist_ok=True)
        c = sqlite3.connect(config.DB, timeout=30, isolation_level=None, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('PRAGMA busy_timeout=30000')
        _local.c, _local.path = c, config.DB
    return c


def init():
    with _wlock:
        conn().executescript(SCHEMA)
        # comptes du contrôle RDP (versions jusqu'à 0.5.2) : ce contrôle n'en utilise plus, rien n'est gardé
        conn().execute("DELETE FROM secret WHERE k LIKE 'rdp-%'")
        # comptes de préparation d'un plan ou d'une VM qui n'existe plus
        conn().execute("DELETE FROM secret WHERE k LIKE 'guest-%' AND k NOT IN (SELECT 'guest-plan-' || id FROM plan) "
                       "AND k NOT IN (SELECT 'guest-' || id FROM migration)")


def q(sql: str, args=()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql: str, args=()) -> dict | None:
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def x(sql: str, args=()) -> int:
    with _wlock:
        cur = conn().execute(sql, args)
        return cur.rowcount


def many(sql: str, rows) -> None:
    with _wlock:
        c = conn()
        c.execute('BEGIN')
        try:
            c.executemany(sql, rows)
            c.execute('COMMIT')
        except BaseException:
            c.execute('ROLLBACK')
            raise


def new_id(prefix: str = '') -> str:
    return prefix + secrets.token_hex(8)


# ---------------------------------------------------------------------------------------------- réglages
def get_setting(k: str, default=None):
    r = one('SELECT v FROM setting WHERE k=?', (k,))
    return json.loads(r['v']) if r else default


def set_setting(k: str, v) -> None:
    x('INSERT INTO setting(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, json.dumps(v)))


# ---------------------------------------------------------------------------------------------- secrets
def _key() -> bytes:
    p = config.SECRET_KEY
    if not os.path.exists(p):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(32))
    with open(p, 'rb') as f:
        k = f.read()
    if len(k) != 32:
        raise RuntimeError(f'clé locale {p} invalide')
    return k


def write_secret(k: str, v: str) -> None:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_key()).encrypt(nonce, v.encode(), k.encode())
    x('INSERT INTO secret(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, nonce + ct))


def read_secret(k: str) -> str | None:
    r = one('SELECT v FROM secret WHERE k=?', (k,))
    if not r:
        return None
    b = bytes(r['v'])
    return AESGCM(_key()).decrypt(b[:12], b[12:], k.encode()).decode()


def delete_secret(k: str) -> None:
    x('DELETE FROM secret WHERE k=?', (k,))
