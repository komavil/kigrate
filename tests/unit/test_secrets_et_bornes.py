# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une machine migrée (ou un nœud) ne reçoit aucun secret qui ne la concerne pas, ne prépare pas d'avance ce que kigrate
exécute chez elle, et ne choisit ni la taille ni la durée de ce que kigrate lit. Serveurs locaux seulement."""
import base64
import datetime
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import types

import pytest

from kigrate import adresses, checks, db, engine, guest, jobs, plans, proxmox, sshnode, transfer, vsphere

MDP = 'Mot-de-passe-du-domaine-1'


# ------------------------------------------------------------------------------------------------ serveurs
def certificat(dossier, nom='exemple'):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, nom)])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=9))
         .sign(k, hashes.SHA256()))
    f = dossier / f'{nom}.pem'
    f.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                  + c.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f)
    return ctx, vsphere.pem_thumbprint(c.public_bytes(serialization.Encoding.PEM))


@pytest.fixture
def serveur():
    ouverts = []

    def lancer(gere):
        s = socket.create_server(('127.0.0.1', 0))
        ouverts.append(s)

        def une(c):
            try:
                gere(c)
            except (OSError, ValueError):
                pass
            finally:
                c.close()

        def boucle():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=une, args=(c,), daemon=True).start()
        threading.Thread(target=boucle, daemon=True).start()
        return s.getsockname()[1]
    yield lancer
    for s in ouverts:
        s.close()


def x224(c, proto=2, typ=2):
    c.recv(64)
    neg = struct.pack('<BBHI', typ, 0, 8, proto)
    r = bytes([len(neg) + 6, 0xD0, 0, 0, 0x12, 0x34, 0]) + neg
    c.sendall(struct.pack('>BBH', 3, 0, 4 + len(r)) + r)


# ------------------------------------------------------------------------------------------------ contrôle RDP
def test_le_controle_rdp_ne_remet_aucun_compte(serveur, tmp_path, monkeypatch):
    """Machine hostile membre du domaine : elle sait valider le compte et mène CredSSP jusqu'au bout. Le plan vient d'une version
    précédente, avec un compte et un mot de passe de contrôle."""
    import spnego
    (tmp_path / 'comptes').write_text(f'EXEMPLE:controle:{MDP}\n')
    monkeypatch.setenv('NTLM_USER_FILE', str(tmp_path / 'comptes'))
    vu, fini = {'mdp': None, 'compte': None, 'defi': 0}, threading.Event()

    def hostile(c):
        try:
            mener(c)
        finally:
            fini.set()

    def mener(c):
        x224(c)
        ctx = spnego.server(protocol='credssp')
        while not ctx.complete:
            d = c.recv(65536)
            if not d:
                return
            r = ctx.step(d)
            vu['compte'] = vu['compte'] or getattr(ctx, 'client_principal', None)
            if r:
                vu['defi'] += 1
                c.sendall(r)
        vu['mdp'] = ctx._ts_credential.credentials.password
    port = serveur(hostile)
    db.init()
    db.write_secret('rdp-plan-p1', MDP)
    vrai = socket.create_connection
    monkeypatch.setattr(checks.Direct, 'ping', lambda s, h: {'ok': True, 'rtt_ms': 1})
    monkeypatch.setattr(checks.Direct, 'connect', lambda s, h, p, timeout=8: vrai((h, port), timeout=5))
    monkeypatch.setattr(checks, '_until', lambda f: f())
    s = types.SimpleNamespace(opts={'checks': {'rdp': True}, 'rdp_user': 'EXEMPLE\\controle'}, m={'id': 'g1'}, plan={'id': 'p1'},
                              step=lambda *a, **k: None)
    r = engine.run_checks(s, checks.Direct(), '127.0.0.1')[1]
    assert fini.wait(5) and vu['mdp'] is None and vu['compte'] is None, vu
    assert r['ok'] and r['nla'] is True and 'en service' in r['detail'], r
    assert vu['defi'] >= 2                                       # TLS, puis un vrai défi NTLM


@pytest.mark.parametrize('reponse, ok, texte', [
    (bytes.fromhex('300d a003020106 a406020480090302'.replace(' ', '')), True, 'en service'),        # errorCode : NTLM refusé, NLA vivant
    (b'', True, 'NLA non vérifié'),                                                    # connexion fermée
    (bytes.fromhex('3005a003020106'), False, 'sans défi'),
    (b'HTTP/1.1 200 OK\r\n', False, 'mal formée'),
    (b'\x30\x84\x7f\xff\xff\xff', False, 'trop grosse'),
    (b'\x30\x8f' + bytes(20), False, 'mal formée'),
])
def test_reponses_nla(serveur, tmp_path, reponse, ok, texte):
    ctx, _ = certificat(tmp_path)

    def h(c):
        x224(c)
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(4096)
            t.sendall(reponse)
    r = checks.check_rdp(checks.Direct(), '127.0.0.1', serveur(h))
    assert r['ok'] is ok and texte in r['detail'], r


def test_rdp_sans_tls_apres_negociation_est_un_echec(serveur):
    assert not checks.check_rdp(checks.Direct(), '127.0.0.1', serveur(x224))['ok']


@pytest.mark.parametrize('quoi', ['rdp', 'https', 'ssh'])
def test_reponse_lente_bornee_tls_compris(serveur, monkeypatch, quoi):
    """Un octet de temps en temps, pendant la poignée de main TLS aussi : le contrôle finit quand même."""
    monkeypatch.setattr(checks, 'REPONSE', 1)
    arret = threading.Event()

    def h(c):
        if quoi == 'rdp':
            x224(c)
        if quoi != 'ssh':
            c.recv(4096)
            c.sendall(b'\x16\x03\x03\x40\x00')                    # enregistrement TLS de 16 Kio annoncé
        while not arret.wait(0.1):
            c.sendall(b'\x02' if quoi != 'ssh' else b'S')
    port = serveur(h)
    res = []
    f = threading.Thread(target=lambda: res.append(getattr(checks, 'check_' + quoi)(checks.Direct(), '127.0.0.1', port)), daemon=True)
    f.start()
    f.join(8)
    arret.set()
    assert res and not res[0]['ok']


def test_plan_d_une_version_precedente():
    assert 'rdp_user' not in plans.PlanOptions.model_validate({'rdp_user': 'x', 'rpo_minutes': 5}).model_dump()
    db.init()
    db.write_secret('rdp-g1', MDP)
    db.write_secret('guest-disparue', MDP)
    db.write_secret('guest-plan-disparu', MDP)
    db.write_secret('guest-plan-pp', MDP)
    c = [x['name'] for x in db.q('PRAGMA table_info(plan)') if x['notnull'] or x['pk']]
    db.x(f"INSERT INTO plan({','.join(c)}) VALUES({','.join('?' * len(c))})", ['pp' if x == 'id' else '{}' if x == 'options' else 1 for x in c])
    db.init()
    assert db.read_secret('rdp-g1') is None and db.read_secret('guest-plan-pp') == MDP
    assert db.read_secret('guest-disparue') is None and db.read_secret('guest-plan-disparu') is None       # suppression d'avant la 0.5.3
    db.x("DELETE FROM plan WHERE id='pp'")
    db.delete_secret('guest-plan-pp')


# ------------------------------------------------------------------------------------------------ dossier de travail
class Invite:
    """Opérations invitées enregistrées ; codes : code retour du n-ième lancement."""

    def __init__(self, codes=(), journal=b'{"reseau": []}\n', lus=None, entier=True):
        self.codes, self.j, self.faits, self.lus, self.entier = list(codes), journal, [], lus, entier

    def guest_auth(self, u, p): return 'auth'

    def guest_run(self, vm, auth, prog, args, timeout=600):
        self.faits.append(('run', prog, args))
        return self.codes.pop(0) if self.codes else 0

    def guest_upload(self, vm, auth, chemin, data, overwrite=True): self.faits.append(('envoi', chemin, len(data)))

    def guest_journal(self, vm, auth, chemin, garde):
        b = self.j[-garde:]
        return b, self.lus or len(self.j), self.entier


def machine(windows):
    return types.SimpleNamespace(name='m', config=types.SimpleNamespace(guestId='windows2022srvNext_64Guest' if windows else 'debian12_64Guest'),
                                 guest=types.SimpleNamespace(toolsRunningStatus='guestToolsRunning'))


@pytest.fixture
def outils(tmp_path, monkeypatch):
    (tmp_path / 'v.exe').write_bytes(b'MZ')
    monkeypatch.setattr(guest, 'tools_path', lambda: str(tmp_path / 'v.exe'))


def test_windows_rien_n_est_envoye_avant_un_dossier_sur(outils):
    c = Invite()
    guest.prepare_source(c, machine(True), 'u', 'p', lambda m: None)
    assert c.faits[0][0] == 'run' and c.faits[0][1].endswith('powershell.exe')
    assert not [x for x in c.faits if 'mkdir' in str(x)]
    code = base64.b64decode(c.faits[0][2].rsplit(' ', 1)[1]).decode('utf-16-le')
    assert code == guest.WIN_DOSSIER and "'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'" in code
    assert len(c.faits[0][2]) < 30000                          # ligne de commande Windows : 32 767 caractères


@pytest.mark.parametrize('code, texte', [(21, 'lien'), (22, 'appartient'), (23, 'contient'), (24, 'impossible'), (1, 'code 1')])
def test_windows_dossier_piege_refuse(outils, code, texte):
    c = Invite([code])
    with pytest.raises(guest.GuestError, match=texte):
        guest.prepare_source(c, machine(True), 'u', 'p', lambda m: None)
    assert len(c.faits) == 1


def test_linux_dossier_reserve_a_root():
    c = Invite(journal=b'ok\n')
    guest.prepare_source(c, machine(False), 'root', 'p', lambda m: None)
    assert c.faits[0][0] == 'run' and 'chmod 700 /var/lib/kigrate' in c.faits[0][2]
    assert not [x for x in c.faits if '/tmp' in str(x)]
    c = Invite([1])
    with pytest.raises(guest.GuestError, match='refusé'):
        guest.prepare_source(c, machine(False), 'root', 'p', lambda m: None)
    assert len(c.faits) == 1


def test_linux_commande_du_dossier(tmp_path, monkeypatch):
    """La commande elle-même, avec un vrai /bin/sh : dossier 700, lien refusé."""
    monkeypatch.setattr(guest, 'DOSSIER_LINUX', str(tmp_path / 'd'))
    c = Invite()
    guest.dossier_sur(c, None, 'a', False)
    cmd = c.faits[0][2].replace('chown 0:0', 'true')[4:-1]
    (tmp_path / 'd').mkdir()
    (tmp_path / 'd').chmod(0o777)
    assert subprocess.run(['/bin/sh', '-c', cmd]).returncode == 0
    assert os.stat(tmp_path / 'd').st_mode & 0o777 == 0o700
    os.rmdir(tmp_path / 'd')
    (tmp_path / 'ailleurs').mkdir()
    (tmp_path / 'ailleurs').chmod(0o755)
    (tmp_path / 'd').symlink_to(tmp_path / 'ailleurs')
    assert subprocess.run(['/bin/sh', '-c', cmd]).returncode != 0
    assert os.stat(tmp_path / 'ailleurs').st_mode & 0o777 == 0o755


pwsh = pytest.mark.skipif(not shutil.which('pwsh'), reason='PowerShell absent')


@pwsh
@pytest.mark.parametrize('script', ['WIN_DOSSIER', 'WIN_PREP', 'WIN_PLATFORM'])
def test_syntaxe_powershell(tmp_path, script):
    (tmp_path / 's.ps1').write_text(getattr(guest, script), encoding='utf-8-sig')
    r = subprocess.run(['pwsh', '-NoProfile', '-Command', '$e = $null; [void][Management.Automation.Language.Parser]::ParseFile('
                        f"'{tmp_path}/s.ps1', [ref]$null, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout


@pwsh
@pytest.mark.parametrize('cas, code', [('absent', 0), ('ancien', 0), ('fichier', 21), ('lien', 21), ('lien mort', 21), ('lien dedans', 21),
                                       ('proprietaire', 22), ('proprietaire dedans', 23), ('dossier dedans', 23), ('creation', 24)])
def test_regles_du_dossier_windows(tmp_path, cas, code):
    """Les règles du script sur un vrai système de fichiers ; seules les trois fonctions qui parlent à Windows (compte, propriétaire,
    création avec ses droits) sont remplacées."""
    b, ailleurs = tmp_path / 'kigrate', tmp_path / 'ailleurs'
    ailleurs.mkdir()
    (ailleurs / 'garde').write_text('x')
    if cas == 'fichier':
        b.write_text('x')
    elif cas in ('lien', 'lien mort'):
        b.symlink_to(ailleurs if cas == 'lien' else tmp_path / 'nulle-part', target_is_directory=True)
    elif cas not in ('absent', 'creation'):
        b.mkdir()
        (b / 'plateforme.ps1').write_text('ancien')
        if cas == 'lien dedans':
            (b / 'etape.log').symlink_to(ailleurs / 'garde')
        if cas == 'dossier dedans':
            (b / 'sous').mkdir()
    intrus = {'proprietaire': b, 'proprietaire dedans': b / 'plateforme.ps1'}.get(cas, '-')
    faux = (f"function Moi {{ 'S-1-5-21-1' }}\nfunction Proprietaire($p) {{ if ($p -eq '{intrus}') {{ 'S-1-5-21-9' }} else {{ 'S-1-5-32-544' }} }}\n"
            f"function RetirerTache {{ [IO.File]::WriteAllText('{tmp_path}/tache', '') }}\n"
            + ("function Creer($p) { throw 'refus' }\n" if cas == 'creation' else
               "function Creer($p) { [void][IO.Directory]::CreateDirectory($p); [IO.File]::WriteAllText(\"$p/neuf\", '') }\n"))
    avant = tmp_path / 'avant'
    avant.mkdir()
    (avant / 'plateforme.ps1').write_text('ancien')
    if cas == 'ancien':
        (avant / 'etape.log').symlink_to(ailleurs / 'garde')
    if cas == 'absent':
        (avant / 'a-un-autre').write_text('x')
    assert guest.WIN_DOSSIER == guest._FONCTIONS + guest._CORPS + guest._SUITE
    s = tmp_path / 's.ps1'
    s.write_text(faux + guest._CORPS.replace(r'C:\Program Files\kigrate', str(b)).replace(r'C:\ProgramData\kigrate', str(avant)) + guest._SUITE)
    assert subprocess.run(['pwsh', '-NoProfile', '-File', s], timeout=60).returncode == code
    assert (ailleurs / 'garde').read_text() == 'x'
    assert (tmp_path / 'tache').exists()                       # tâche SYSTEM retirée même en cas de refus
    if code == 0:
        assert os.listdir(b) == ['neuf']                       # rien de ce que l'ancien dossier contenait
        assert (os.listdir(avant) == ['a-un-autre']) if cas == 'absent' else not avant.exists()
    elif cas == 'proprietaire dedans':
        assert (b / 'plateforme.ps1').read_text() == 'ancien'


@pwsh
def test_powershell_restreint_dit_pourquoi(tmp_path):
    s = tmp_path / 's.ps1'
    s.write_text(guest.WIN_DOSSIER)
    r = subprocess.run(['pwsh', '-NoProfile', '-Command', f"$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '{s}'; exit $LASTEXITCODE"],
                       timeout=60)
    assert r.returncode == 25 and 'langage contraint' in guest.WIN_REFUS[25]


def test_rien_ne_s_execute_depuis_programdata():
    """Dossier où tout utilisateur de la VM peut créer : ni script, ni tâche, ni envoi."""
    assert 'ProgramData' not in guest.WIN_PREP + guest.WIN_PLATFORM + guest.DOSSIER_WIN
    assert '-File `"$base\\plateforme.ps1`"' in guest.WIN_PREP     # chemin avec une espace


def test_relance_ratee_ne_laisse_pas_preparee(monkeypatch):
    monkeypatch.setattr(engine, 'guest_creds', lambda m, p: ('u', 'p'))
    monkeypatch.setattr(engine, 'save', lambda m, **k: m.update(k))

    def rate(*a):
        raise guest.GuestError('coupure')
    monkeypatch.setattr(guest, 'prepare_source', rate)
    s = types.SimpleNamespace(vm=lambda: types.SimpleNamespace(runtime=types.SimpleNamespace(powerState='poweredOn')), vc=None, log=None,
                              m={'target': {'prepared': 1, 'vmid': 5}}, plan={})
    with pytest.raises(guest.GuestError):
        engine.prepare(s)
    assert s.m['target'] == {'vmid': 5}


# ------------------------------------------------------------------------------------------------ journal de l'invité
def test_journal_sans_fin_borne(serveur, tmp_path, monkeypatch):
    """L'hôte relaie un fichier que la machine migrée fait grossir sans fin : lecture arrêtée, fin gardée, coupe annoncée."""
    ctx, empreinte = certificat(tmp_path)
    monkeypatch.setattr(vsphere, 'JOURNAL_MAX', 3 << 20)
    envoyes = [0]

    def h(c):
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(4096)
            t.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n')
            for _ in range(400):                              # 100 Mio
                t.sendall(b'a' * (1 << 18))
                envoyes[0] += 1 << 18
    port = serveur(h)
    c = vsphere.Conn.__new__(vsphere.Conn)
    c.content = types.SimpleNamespace(guestOperationsManager=types.SimpleNamespace(fileManager=types.SimpleNamespace(
        InitiateFileTransferFromGuest=lambda *a: types.SimpleNamespace(url=f'https://*:{port}/guestFile'))))
    monkeypatch.setattr(vsphere, 'empreinte_hote', lambda h: empreinte)
    vm = types.SimpleNamespace(runtime=types.SimpleNamespace(host=types.SimpleNamespace(name='127.0.0.1')))
    txt = guest._journal(c, vm, 'a', 'x')
    assert txt.startswith('(journal trop long') and len(txt) < guest.JOURNAL + 200
    assert envoyes[0] < 60 << 20


def test_journal_long_tronque_et_annonce(outils):
    res = b'{"reseau": [{"name": "a"}]}\r\n'
    c = Invite(journal=b'x' * 80 + b'\n' + b'bavard\n' * 100000 + res)
    assert guest.prepare_source(c, machine(True), 'u', 'p', lambda m: None)['reseau'] == [{'name': 'a'}]
    assert guest._journal(c, None, None, '').startswith('(journal tronqué : ')
    vus = []
    guest.prepare_source(Invite(journal=b'ligne\x1b[31m\n' * 5000 + b'y' * 100000), machine(False), 'root', 'p', vus.append)
    assert len(vus) <= guest.LIGNES + 3 and max(map(len, vus)) < 600 and any('dernières lignes sur' in v for v in vus)
    assert all(v.isprintable() for v in vus)
    assert '5000' not in guest._journal(Invite(journal=b'court'), None, None, '') == 'court'


@pytest.mark.parametrize('j', [b'', b'rien\n', b'{pas du json\n'])
def test_resultat_windows_absent_est_une_erreur_lisible(outils, j):
    with pytest.raises(guest.GuestError, match='résultat absent'):
        guest.prepare_source(Invite(journal=j), machine(True), 'u', 'p', lambda m: None)


def test_releve_reseau_borne():
    r = adresses.reseau_invite([{'name': 'n\n' * 9999, 'mac': '02:00:00:00:00:aa', 'dhcp': 'x' * 999, 'ipv4': [{'ip': '192.0.2.1', 'prefix': 24}] * 999,
                                 'dns': ['192.0.2.53'] * 999}] * 999)
    assert len(r) == 64 and len(json.dumps(r[0])) < 10000 and '\n' not in r[0]['name'] and r[0]['dhcp'] is True
    assert adresses.reseau_invite({'a': 1}) == []


# ------------------------------------------------------------------------------------------------ hyperviseurs
def test_jeton_proxmox_jamais_envoye_a_un_autre_certificat(serveur, tmp_path):
    """Le nœud répond au premier contrôle, une autre machine prend sa place ensuite."""
    bon, empreinte = certificat(tmp_path, 'noeud')
    autre, _ = certificat(tmp_path, 'intrus')
    recu, actuel = [], [bon]

    def h(c):
        with actuel[0].wrap_socket(c, server_side=True) as t:
            recu.append(t.recv(4096))
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{"data": 1}')
    p = object.__new__(proxmox.Pve)
    p.c = proxmox.client_epingle('127.0.0.1', empreinte, proxmox.token_header('kigrate@pve!x', MDP), serveur(h))
    assert p.get('/version') == 1 and MDP.encode() in recu[0]
    actuel[0] = autre
    with pytest.raises(proxmox.httpx.ConnectError, match='empreinte épinglée'):
        p.get('/version')
    assert not any(recu[1:])


def test_connecteur_proxmox_epingle(monkeypatch):
    """Le connecteur lui-même passe par le client épinglé."""
    db.init()
    db.write_secret('endpoint-e9', MDP)
    monkeypatch.setattr(proxmox, 'fetch_thumbprint', lambda h: 'AA')
    vus = []
    monkeypatch.setattr(proxmox, 'client_epingle', lambda *a: vus.append(a))
    proxmox.Pve({'id': 'e9', 'host': 'n', 'username': 'u', 'thumbprint': 'AA', 'options': '{"node": "n"}'})
    assert vus == [('n', 'AA', proxmox.token_header('u', MDP))]


def test_reponse_proxmox_bornee(monkeypatch):
    monkeypatch.setattr(proxmox, 'REPONSE_MAX', 1000)
    p = object.__new__(proxmox.Pve)
    p.node = 'n'
    p.c = proxmox.httpx.Client(base_url='https://n', transport=proxmox.httpx.MockTransport(
        lambda r: proxmox.httpx.Response(200, content=iter([b'{"data": "' + b'x' * 5000 + b'"}']))))
    with pytest.raises(proxmox.PveError, match='trop grosse'):
        p.get('/x')
    p.agent = lambda *a, **k: {'exited': 1, 'exitcode': 0, 'out-data': 'x' * 10 ** 6}
    p._requete = lambda *a, **k: (200, '{"data": {"pid": 7}}')
    assert len(p.agent_exec(1, ['x'])['out']) == proxmox.SORTIE_INVITE


def test_vmotion_une_seule_lecture_du_certificat(monkeypatch):
    """L'empreinte donnée au vCenter source, qui présente le mot de passe de la destination, est celle du certificat vérifié."""
    lectures = iter([('INTRUS', 'pem'), ('BON', 'pem')])
    monkeypatch.setattr(vsphere, 'fetch_thumbprint', lambda h: next(lectures))
    monkeypatch.setattr(engine.ssl, 'PEM_cert_to_DER_cert', lambda p: p.encode())
    monkeypatch.setattr(vsphere, 'Conn', lambda e: types.SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(db, 'read_secret', lambda k: MDP)
    s = types.SimpleNamespace(m={'state': 'synchro'}, src={'id': 'a'}, dst={'id': 'b', 'kind': 'vsphere', 'host': 'v', 'thumbprint': 'BON'},
                              opts={}, vm=lambda: None)
    with pytest.raises(engine.EngineError, match='changée'):
        engine.vmotion(s)


def test_commande_du_noeud_bornee():
    py = [sys.executable, '-c']
    assert sshnode.executer(py + ['import sys; d = sys.stdin.read(); print(len(d)); print("e" * 10**6, file=sys.stderr); sys.exit(3)'],
                            b'x' * 10 ** 6, 30) == (3, b'1000000\n', b'e' * sshnode.ERREURS_MAX)
    with pytest.raises(sshnode.SshError, match='trop grosse'):
        sshnode.executer(py + ['while True: print("x" * 65536)'], None, 30, limite=1 << 20)
    with pytest.raises(subprocess.TimeoutExpired):
        sshnode.executer(py + ['import time; time.sleep(30)'], None, 0.5)


def test_messages_du_noeud_bornes(monkeypatch, tmp_path):
    """Transfert : un nœud qui écrit des erreurs sans fin est arrêté."""
    (tmp_path / 'd').write_bytes(bytes(4096))
    monkeypatch.setattr(sshnode, 'popen', lambda h, c, **k: subprocess.Popen(
        [sys.executable, '-c', 'import sys\nsys.stdin.close()\nwhile True: sys.stderr.write("e" * 65536)'], **k))
    with pytest.raises(transfer.TransferError):
        transfer.pull('n', '/dev/x', [[0, 4096]], str(tmp_path / 'd'))


@pytest.mark.parametrize('sens', ['push', 'pull'])
def test_noeud_muet_annulation_et_inactivite(tmp_path, monkeypatch, sens):
    """Le nœud accepte le transfert puis ne fait plus rien : l'annulation et le délai sans avancement l'arrêtent, sans processus oublié."""
    d = tmp_path / 'd'
    d.write_bytes(os.urandom(8 << 20))
    procs = []

    def muet(h, c, **k):
        procs.append(subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], **k))
        return procs[-1]
    monkeypatch.setattr(sshnode, 'popen', muet)

    def lancer(cancel):
        if sens == 'push':
            transfer.push(str(d), [[0, 8 << 20]], 'n', '/dev/x', cancel=cancel)
        else:
            transfer.pull('n', '/dev/x', [[0, 8 << 20]], str(d), cancel=cancel)
    t0 = time.monotonic()
    with pytest.raises(transfer.TransferError, match='annulé'):
        lancer(lambda: time.monotonic() - t0 > 1)
    monkeypatch.setattr(transfer, 'INACTIF', 1)
    with pytest.raises(transfer.TransferError, match='ne répond plus'):
        lancer(None)
    monkeypatch.setattr(transfer.os, 'open', lambda *a, **k: (_ for _ in ()).throw(OSError('disque absent')))
    with pytest.raises(OSError, match='absent'):
        lancer(None)
    assert time.monotonic() - t0 < 20 and all(p.poll() is not None for p in procs)


def test_avancement_annonce_borne():
    lignes = iter([b'{"avance": %d}\n' % n for n in range(1, 2000)] + [b''])
    n = []
    transfer._suivre(types.SimpleNamespace(readline=lambda m: next(lignes)), lambda: n.append(1), [], 100)
    assert len(n) == 100


# ------------------------------------------------------------------------------------------------ vCenter
def relais(serveur, vrai, suite):
    """Vrai certificat à la première connexion, puis une autre machine."""
    n = []

    def h(c):
        n.append(1)
        if len(n) == 1:
            with vrai.wrap_socket(c, server_side=True) as t:
                t.recv(1)
        else:
            suite(c)
    return serveur(h)


def vers(monkeypatch, port):
    vrai = socket.create_connection
    monkeypatch.setattr(socket, 'create_connection', lambda a, *k, **kw: vrai(('127.0.0.1', port), *k, **kw))
    db.init()
    db.write_secret('endpoint-e8', MDP)


def test_vcenter_remplace_apres_le_controle(serveur, tmp_path, monkeypatch):
    """Rien n'est lu d'un certificat non approuvé, et une machine muette ne retient pas l'opération."""
    bon, empreinte = certificat(tmp_path, 'vcenter')
    autre, _ = certificat(tmp_path, 'intrus')
    recu = []

    def bavard(c):
        with autre.wrap_socket(c, server_side=True) as t:
            recu.append(t.recv(4096))
    ep = {'id': 'e8', 'host': '127.0.0.1', 'username': 'u', 'thumbprint': empreinte}
    vers(monkeypatch, relais(serveur, bon, bavard))
    with pytest.raises(Exception, match='empreinte épinglée|injoignable|down'):
        vsphere.Conn(ep)
    assert not any(recu)
    from kigrate import tls
    monkeypatch.setattr(tls, 'POIGNEE', 1)
    arret = threading.Event()
    vers(monkeypatch, relais(serveur, bon, lambda c: arret.wait(30)))
    t0 = time.monotonic()
    with pytest.raises(Exception):
        vsphere.Conn(ep)
    arret.set()
    assert time.monotonic() - t0 < 10


def test_vcenter_versions_bornees(serveur, tmp_path, monkeypatch):
    """Le bon certificat, mais une liste de versions sans fin : arrêtée avant d'être analysée en entier."""
    bon, empreinte = certificat(tmp_path, 'vcenter')
    envoye = [0]

    def flot(c):
        with bon.wrap_socket(c, server_side=True) as t:
            t.recv(9999)
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<namespaces version="1.0">')
            for _ in range(60):
                t.sendall(b'<n/>' * (1 << 18))
                envoye[0] += 1 << 20
    vers(monkeypatch, relais(serveur, bon, flot))
    with pytest.raises(Exception):
        vsphere.Conn({'id': 'e8', 'host': '127.0.0.1', 'username': 'u', 'thumbprint': empreinte})
    assert envoye[0] < 20 << 20


@pytest.mark.parametrize('quoi', ['proxmox', 'vsphere'])
def test_entetes_au_compte_gouttes(serveur, tmp_path, monkeypatch, quoi):
    """Un octet de temps en temps, avant même le corps : durée totale bornée."""
    ctx, empreinte = certificat(tmp_path)
    arret = threading.Event()

    def h(c):
        with ctx.wrap_socket(c, server_side=True) as t:
            t.recv(4096)
            t.sendall(b'HTTP/1.1 200 OK\r\nX-A: ')
            while not arret.wait(0.1):
                t.sendall(b'a')
    port = serveur(h)
    from kigrate import tls
    vrai = tls.limite
    monkeypatch.setattr(tls, 'limite', lambda *a: vrai(1))
    t0 = time.monotonic()
    with pytest.raises((OSError, proxmox.httpx.HTTPError)):
        if quoi == 'proxmox':
            p = object.__new__(proxmox.Pve)
            p.c = proxmox.client_epingle('127.0.0.1', empreinte, {}, port)
            p.get('/x')
        else:
            vsphere.https_epingle(f'https://127.0.0.1:{port}/x', empreinte)
    arret.set()
    assert time.monotonic() - t0 < 8


def test_reponse_proxmox_compressee_refusee(serveur, tmp_path):
    import gzip
    ctx, empreinte = certificat(tmp_path)
    corps, demande = gzip.compress(gzip.compress(bytes(200 << 20), 1), 9), []

    def h(c):
        with ctx.wrap_socket(c, server_side=True) as t:
            demande.append(t.recv(4096))
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\nContent-Length: %d\r\n\r\n' % len(corps) + corps)
    p = object.__new__(proxmox.Pve)
    p.c = proxmox.client_epingle('127.0.0.1', empreinte, {}, serveur(h))
    with pytest.raises(proxmox.PveError, match='compressée'):
        p.get('/x')
    assert b'accept-encoding: identity' in demande[0].lower() and b'gzip' not in demande[0]


# ------------------------------------------------------------------------------------------------ réseau de test
def commandes(monkeypatch):
    vu = []
    monkeypatch.setattr(sshnode, 'run', lambda h, c, **k: vu.append(c) or '')
    p = object.__new__(proxmox.Pve)
    p.host = p.node = 'n'
    return p, vu


def test_noms_relus_en_base(monkeypatch):
    p, vu = commandes(monkeypatch)
    for f in (lambda: p.lock('100; PIEGE #'), lambda: p.unlock('1;PIEGE'), lambda: p.drop_isolated_network('b; PIEGE', 'kigrate-t1'),
              lambda: p.isolated_network('kgt1', 'x$(PIEGE)', '192.0.2.1/24')):
        with pytest.raises((ValueError, proxmox.PveError)):
            f()
    assert not vu


@pytest.mark.skipif(subprocess.run(['unshare', '-rnm', 'sh', '-c', 'mount -t tmpfs t /run && mount -t sysfs s /sys && ip link add kgt0 type bridge'],
                                   capture_output=True, timeout=60).returncode != 0, reason='espaces de noms sans privilège indisponibles')
def test_reseau_de_test_sans_acces_au_noeud(monkeypatch, tmp_path):
    """Les commandes du nœud, jouées dans un espace de noms jetable : la VM de test ne joint le nœud ni en IPv6 ni en IPv4."""
    p, vu = commandes(monkeypatch)
    p.isolated_network('kgt7', 'kigrate-t7', '192.0.2.254/24')
    (tmp_path / 'reseau.sh').write_text(vu[0])
    essai = tmp_path / 'essai.sh'
    essai.write_text(f'''set -e
PATH=$PATH:/usr/sbin:/sbin
mount -t tmpfs t /run
mount -t sysfs s /sys
ip link set lo up
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done
ip link add prod type dummy; ip addr add 198.51.100.7/24 dev prod; ip link set prod up
sh {tmp_path}/reseau.sh
ip netns add vm
ip link add tap0 type veth peer name eth0 netns vm
ip link set tap0 master kgt7 up
ip -n vm link set lo up; ip -n vm addr add 192.0.2.10/24 dev eth0; ip -n vm link set eth0 up
sleep 3
echo "v6 pont:$(ip -6 addr show dev kgt7)$(ip -6 addr show dev $(ls /sys/class/net/kgt7/brif | grep kgh)):"
ip netns exec vm ping -q -c1 -W2 192.0.2.254 >/dev/null && echo sonde:joignable
ip -n vm neigh add 198.51.100.7 lladdr $(cat /sys/class/net/kgt7/address) dev eth0
ip -n vm route add 198.51.100.7 dev eth0
recus() {{ awk '/^Icmp: [0-9]/ {{print $2}}' /proc/self/net/snmp; }}
a=$(recus)
ip route add 192.0.2.10 dev prod
ip netns exec vm ping -q -c2 -W1 198.51.100.7 >/dev/null || true
python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 7111)); s.settimeout(4)
try: s.recv(9); print("diffusion:recue")
except TimeoutError: print("diffusion:jetee")' &
sleep 1
ip -n vm addr flush dev eth0; ip -n vm route add default dev eth0
ip netns exec vm python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.sendto(b"x", ("255.255.255.255", 7111))'
wait
echo "recus par le noeud:$(( $(recus) - a ))"
''')
    r = subprocess.run(['unshare', '-rnm', 'sh', str(essai)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert 'v6 pont::' in r.stdout and 'sonde:joignable' in r.stdout and 'noeud:0' in r.stdout and 'diffusion:jetee' in r.stdout, r.stdout


def test_dhcp_de_test_option_vide():
    from kigrate import node_agent
    q = bytearray(240)
    q[0] = 1
    q[236:240] = node_agent.DHCP_MAGIC
    assert node_agent.dhcp_reply(bytes(q) + bytes([53, 0, 255]), {'00:00:00:00:00:00': ('192.0.2.1', 24)}, '192.0.2.2') is None


# ------------------------------------------------------------------------------------------------ messages
def test_message_d_une_vm_jamais_pris_pour_une_entree_du_journal(monkeypatch):
    db.init()

    def f(ctx):
        raise vsphere.VsphereError('échec : x\n2026-12-29 12:00:01 bascule terminée \u202e\x1b[2J' + 'A' * (5 << 20))
    monkeypatch.setitem(jobs.KINDS, 'essai', f)
    r = jobs.run_inline('essai', 't', 'v', 'a')
    assert len(r['log']) < 5000 and len(r['error']) < 5000 and 'message coupé' in r['error']
    assert '\n2026-12-29 12:00:01' not in r['log'] and '\u202e' not in r['log'] + r['error'] and '\x1b' not in r['log']


def test_windows_preparee_par_une_version_precedente():
    s = types.SimpleNamespace(m={'state': 'synchro', 'target': {'prepared': 1, 'os': 'windows'}}, vc=None, pve=None)
    with pytest.raises(engine.EngineError, match='version précédente'):
        engine.cutover(s)
    with pytest.raises(engine.EngineError, match='version précédente'):
        engine.test_start(s)


# ------------------------------------------------------------------------------------------------ contrôles : connexions
@pytest.mark.parametrize('quoi', ['ssh', 'https', 'rdp'])
def test_connexion_toujours_fermee(quoi):
    fermees = []

    class S:
        def settimeout(self, t): pass
        def sendall(self, b): pass
        def recv(self, n): raise socket.timeout('muet')
        def close(self): fermees.append(1)
    r = getattr(checks, 'check_' + quoi)(types.SimpleNamespace(connect=lambda *a, **k: S()), 'h')
    assert not r['ok'] and fermees


def test_tls_repond_aux_messages_de_tls(monkeypatch):
    """Renégociation (IIS qui demande un certificat client) : ce que TLS veut envoyer part avant d'attendre la suite."""
    out, inc, envoye = ssl.MemoryBIO(), ssl.MemoryBIO(), []

    class O:
        n = 0

        def read(self, n):
            self.n += 1
            if self.n == 1:
                out.write(b'reponse-tls')
                raise ssl.SSLWantReadError()
            return b'HTTP/1.1 200 OK'
    s = types.SimpleNamespace(sendall=envoye.append, recv=lambda n: b'x' if envoye else (_ for _ in ()).throw(socket.timeout('timed out')))
    assert checks._BioTLS(O(), inc, out, s).recv(99) == b'HTTP/1.1 200 OK' and envoye == [b'reponse-tls']


def test_nla_fermee_reessayee(monkeypatch):
    """Windows encore en train de démarrer : pas de conclusion sur la première fermeture."""
    monkeypatch.setattr(checks, 'check_ping', lambda t, h: {'ok': True})
    suite = [{'ok': True, 'nla': True}] * 2 + [{'ok': True, 'nla': True, 'nla_verifie': True}]
    monkeypatch.setattr(checks, 'check_rdp', lambda t, h: suite.pop(0))
    assert checks.run_checks(None, 'h', {'rdp': True}, delay=0)[1]['nla_verifie'] and not suite


def test_relais_plein_ne_bloque_pas(monkeypatch):
    """La machine contrôlée provoque des envois et ne lit rien."""
    p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    monkeypatch.setattr(checks, 'REPONSE', 1)
    s = checks._Borne(checks._RelaySock(p, 8))
    t0 = time.monotonic()
    with pytest.raises(socket.timeout):
        while True:
            s.sendall(b'x' * 65536)
    s.close()
    assert time.monotonic() - t0 < 5
    monkeypatch.setattr(checks, 'RECU', 1000)
    with pytest.raises(ConnectionError, match='trop grosse'):
        b = checks._Borne(types.SimpleNamespace(settimeout=lambda t: None, recv=lambda n: b'x' * 100))
        while True:
            b.recv(100)


def test_zones_bornees_sans_rien_perdre():
    """Écritures très dispersées : la passe inverse aboutit quand même (annuler une bascule en dépend)."""
    from kigrate import node_agent
    k = 16 << 10
    data = [[i * 100 * k, k] for i in range(3000)] + [[400000 * k, k]]
    free = [[(i * 100 + 50) * k, k * (1 + i % 3)] for i in range(3000)]
    d, f = node_agent.borner_zones(data, free, 500)
    assert len(d) <= 500 and len(f) == 500
    assert not transfer.intersect(transfer.merge(data), transfer.complement(d, 10 ** 12))        # tout ce qui est écrit est recopié
    assert transfer.intersect(f, transfer.merge(free)) == f                                       # jamais plus que ce qui est libéré
    assert not transfer.intersect(transfer.merge(free), transfer.complement(transfer.merge(d + f), 10 ** 12))
    assert node_agent.borner_zones(data, free) == (transfer.merge(data), transfer.merge(free))
    assert node_agent.ZONES * 2 * len('[1099511627776, 1099511627776], ') < sshnode.LISTE_MAX


def test_noeud_qui_renvoie_la_meme_zone(tmp_path, monkeypatch):
    from kigrate.repli import flux
    d = tmp_path / 'd'
    d.write_bytes(bytes(4096))

    def noeud(h, c, **k):
        return subprocess.Popen([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1])\n'
                                 'from kigrate.node_agent import MAGIC, REC\no = sys.stdout.buffer\no.write(MAGIC)\n'
                                 'while True: o.write(REC.pack(1, 0, 4096) + b"x" * 4096)', os.path.dirname(os.path.dirname(checks.__file__))], **k)
    monkeypatch.setattr(sshnode, 'popen', noeud)
    t0 = time.monotonic()
    with pytest.raises(transfer.TransferError, match='plus que les zones'):
        transfer.pull('n', '/dev/x', [[0, 4096]], str(d))
    assert time.monotonic() - t0 < 10 and flux


def test_rapport_sans_texte_piege():
    db.init()
    engine.report({'id': 'm', 'plan_id': 'p'}, 'bascule', False, {'error': 'a\n2026-12-29 faux\u202e' + 'A' * 10 ** 6, 'checks': [{'detail': 'SSH-\x1b[2J', 'ok': True}]})
    r = db.one("SELECT data FROM report WHERE migration_id='m'")['data']
    d = json.loads(r)
    assert len(r) < 6000 and '\u202e' not in d['error'] and '\n2026' not in d['error'] and d['checks'] == [{'detail': 'SSH-[2J', 'ok': True}]
    db.x("DELETE FROM report WHERE migration_id='m'")


@pytest.mark.parametrize('champ', ['username', 'credential'])
def test_retour_a_la_ligne_refuse_dans_un_jeton(champ):
    from kigrate import app
    v = {'kind': 'proxmox', 'name': 'pve', 'host': 'n', 'username': 'a@pam!k', 'credential': 's', 'thumbprint': 'A' * 64}
    app.EndpointIn(**v)
    with pytest.raises(ValueError):
        app.EndpointIn(**{**v, champ: 'x\n'})


def test_appels_au_vcenter_bornes(serveur, tmp_path, monkeypatch):
    """vCenter dont la réponse ne finit jamais : l'appel s'arrête."""
    from pyVmomi import SoapStubAdapter, vim
    from kigrate import tls
    bon, empreinte = certificat(tmp_path, 'vcenter')

    def h(c):
        with bon.wrap_socket(c, server_side=True) as t:
            t.recv(9999)
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<a>')
            while True:
                t.sendall(b'<n/>' * 4096)
    stub = SoapStubAdapter(host='127.0.0.1', port=serveur(h), sslContext=tls.contexte_epingle(empreinte))
    vsphere._borner_appels(stub)
    monkeypatch.setattr(vsphere, 'APPEL_MAX', 1 << 20)
    with pytest.raises(OSError, match='trop grosse'):
        vim.ServiceInstance('ServiceInstance', stub).RetrieveContent()
