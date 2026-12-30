"""Accès SSH aux nœuds Proxmox VE (client OpenSSH du système, clé de l'appliance, empreinte d'hôte épinglée).

La clé de l'appliance (ed25519) est créée au premier usage dans config.SSH_DIR. À l'enregistrement d'un nœud, le
mot de passe root sert une seule fois à déposer cette clé (SSH_ASKPASS, jamais écrit sur disque) ; l'empreinte de la
clé d'hôte du nœud est épinglée dans known_hosts. Une connexion maîtresse (ControlMaster) est réutilisée par les
commandes suivantes."""
from __future__ import annotations

import base64
import hashlib
import os
import selectors
import shlex
import stat
import subprocess
import threading
import tempfile
import time

from . import config

AGENT_PATH = '/usr/local/lib/kigrate/node_agent.py'


class SshError(RuntimeError):
    pass


def key_path() -> str:
    os.makedirs(config.SSH_DIR, mode=0o700, exist_ok=True)
    k = os.path.join(config.SSH_DIR, 'id_ed25519')
    if not os.path.exists(k):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'kigrate-appliance', '-f', k],
                       check=True)
    return k


def public_key() -> str:
    with open(key_path() + '.pub') as f:
        return f.read().strip()


def known_hosts() -> str:
    os.makedirs(config.SSH_DIR, mode=0o700, exist_ok=True)
    return os.path.join(config.SSH_DIR, 'known_hosts')


def scan_host_key(host: str) -> tuple[str, str]:
    """Clé d'hôte ed25519 du nœud et son empreinte SHA256 (format OpenSSH)."""
    p = subprocess.run(['ssh-keyscan', '-T', '8', '-t', 'ed25519', host], capture_output=True, text=True, timeout=20)
    line = next((l for l in p.stdout.splitlines() if l and not l.startswith('#')), None)
    if not line:
        raise SshError(f'{host} : aucune clé d\'hôte SSH ed25519 ({p.stderr.strip()[:200]})')
    blob = base64.b64decode(line.split()[2])
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return line, fp


def pin_host(host: str, expected_fp: str | None = None) -> str:
    line, fp = scan_host_key(host)
    if expected_fp and fp != expected_fp:
        raise SshError(f'{host} : clé d\'hôte {fp} différente de l\'empreinte attendue {expected_fp}')
    kh = known_hosts()
    lines = []
    if os.path.exists(kh):
        lines = [l for l in open(kh).read().splitlines() if l.split(' ', 1)[0] != host]
    lines.append(line)
    with open(kh, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.chmod(kh, 0o600)
    return fp


def pinned_fingerprint(host: str) -> str | None:
    """Empreinte SHA256 de la clé d'hôte épinglée pour host (None si absente)."""
    kh = known_hosts()
    if not os.path.exists(kh):
        return None
    for l in open(kh).read().splitlines():
        f = l.split()
        if len(f) >= 3 and f[0] == host:
            return 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(f[2])).digest()).decode().rstrip('=')
    return None


def _base(host: str, user: str = 'root') -> list[str]:
    ctl = os.path.join(config.SSH_DIR, 'cm-%r@%h')
    return ['ssh', '-i', key_path(), '-o', f'UserKnownHostsFile={known_hosts()}', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15',
            '-o', 'ControlMaster=auto', '-o', f'ControlPath={ctl}', '-o', 'ControlPersist=120',
            '-o', 'Ciphers=aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com',
            f'{user}@{host}']


ASKPASS_IMAGE = '/usr/lib/kigrate/askpass'


def install_key(host: str, password: str, user: str = 'root'):
    """Dépose la clé publique de l'appliance (mot de passe root utilisé une seule fois, par SSH_ASKPASS)."""
    pub = public_key()
    # système immuable : config.SSH_DIR est sur le disque de données, monté noexec ; le script est alors celui de
    # l'image vérifiée (ASKPASS_IMAGE) et rien d'exécutable n'est écrit sur le disque. Hors appliance : fichier
    # temporaire, comme avant.
    temporaire = not os.access(ASKPASS_IMAGE, os.X_OK)
    if temporaire:
        fd, askpass = tempfile.mkstemp(prefix='kigrate-askpass-', dir=config.SSH_DIR)
        with os.fdopen(fd, 'w') as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$KIGRATE_ASKPASS_SECRET"\n')
        os.chmod(askpass, stat.S_IRWXU)
    else:
        askpass = ASKPASS_IMAGE
    try:
        env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE='force', DISPLAY=':0',
                   KIGRATE_ASKPASS_SECRET=password)
        script = ('set -e; d=$(getent passwd root | cut -d: -f6)/.ssh; mkdir -p "$d"; chmod 700 "$d"; '
                  f'grep -qxF {shlex.quote(pub)} "$d/authorized_keys" 2>/dev/null || '
                  f'echo {shlex.quote(pub)} >> "$d/authorized_keys"')
        p = subprocess.run(['ssh', '-o', f'UserKnownHostsFile={known_hosts()}', '-o', 'StrictHostKeyChecking=yes',
                            '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive',
                            '-o', 'ConnectTimeout=10', f'{user}@{host}', script],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise SshError(f'{host} : dépôt de la clé refusé ({p.stderr.strip()[:300]})')
    finally:
        if temporaire:
            os.unlink(askpass)


SORTIE_MAX = 4 << 20             # octets : réponse d'une commande du nœud
LISTE_MAX = 32 << 20             # réponse de l'agent de nœud (liste de plus d'un million de zones modifiées)
ERREURS_MAX = 64 << 10


def executer(argv: list[str], input: bytes | None, timeout: float, limite: int = SORTIE_MAX) -> tuple[int, bytes, bytes]:
    """(code, sortie, début des erreurs). Le nœud choisit la taille de sa réponse : lecture arrêtée à limite."""
    p = subprocess.Popen(argv, stdin=None if input is None else subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    sortie, erreurs, fin = bytearray(), bytearray(), time.monotonic() + timeout

    def nourrir():
        try:
            with p.stdin:
                p.stdin.write(input)
        except OSError:                              # commande finie sans tout lire : son code le dira
            pass
    try:
        if input is not None:
            threading.Thread(target=nourrir, daemon=True, name='kigrate-ssh').start()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ)
            sel.register(p.stderr, selectors.EVENT_READ)
            while sel.get_map():
                reste = fin - time.monotonic()
                if reste <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for k, _ in sel.select(reste):
                    d = os.read(k.fd, 1 << 16)
                    if not d:
                        sel.unregister(k.fileobj)
                    elif k.fileobj is p.stderr:
                        erreurs += d[:ERREURS_MAX - len(erreurs)]
                    else:
                        sortie += d
                        if len(sortie) > limite:
                            raise SshError(f'réponse du nœud trop grosse (plus de {limite} octets)')
        return p.wait(timeout=max(1.0, fin - time.monotonic())), bytes(sortie), bytes(erreurs)
    except BaseException:
        p.kill()
        p.wait()
        raise
    finally:
        p.stdout.close()
        p.stderr.close()


def run(host: str, cmd: str, input: bytes | str | None = None, timeout: int = 600, check: bool = True,
        limite: int = SORTIE_MAX) -> str:
    rc, sortie, erreurs = executer(_base(host) + [cmd], input.encode() if isinstance(input, str) else input, timeout,
                                   limite)
    if check and rc != 0:
        raise SshError(f'{host} : « {cmd[:120]} » a échoué ({rc}) : {erreurs.decode(errors="replace").strip()[:500]}')
    return sortie.decode(errors='replace')


def popen(host: str, cmd: str, **kw) -> subprocess.Popen:
    return subprocess.Popen(_base(host) + [cmd], **kw)


def agent_source() -> bytes:
    with open(os.path.join(os.path.dirname(__file__), 'node_agent.py'), 'rb') as f:
        return f.read()


_copie = threading.Lock()                # deux passes en même temps écriraient le même fichier provisoire


def ensure_agent(host: str) -> str:
    """Copie l'agent de nœud s'il est absent ou différent ; renvoie son empreinte."""
    src = agent_source()
    h = hashlib.sha256(src).hexdigest()
    a, t = shlex.quote(AGENT_PATH), shlex.quote(AGENT_PATH + '.tmp')
    with _copie:
        cur = run(host, f'sha256sum {a} 2>/dev/null | cut -d" " -f1', check=False).strip()
        if cur != h:
            run(host, f'mkdir -p {shlex.quote(os.path.dirname(AGENT_PATH))} && cat > {t} && '
                      f'chmod 755 {t} && mv {t} {a}', input=src)
    return h


def agent(host: str, args: str, input: bytes | str | None = None, timeout: int = 600) -> str:
    return run(host, f'python3 {shlex.quote(AGENT_PATH)} {args}', input=input, timeout=timeout, limite=LISTE_MAX)
