"""Agent de nœud : lecture des différences ZFS / LVM-thin, flux de blocs aller-retour."""
import hashlib
import json
import os
import subprocess
import sys

from kigrate import node_agent

AGENT = node_agent.__file__


def test_parse_zstream():
    lignes = [
        'BEGIN record\n',
        'WRITE object = 1 type = 0 checksum type = 7 compression type = 0 flags = 0 offset = 131072 '
        'logical_size = 65536 compressed_size = 0 payload_size = 65536 props = 0 salt = 0 iv = 0 mac = 0\n',
        'WRITE object = 1 type = 0 checksum type = 7 compression type = 0 flags = 0 offset = 196608 '
        'logical_size = 65536 compressed_size = 0 payload_size = 65536 props = 0 salt = 0 iv = 0 mac = 0\n',
        'WRITE object = 2 type = 0 checksum type = 7 compression type = 0 flags = 0 offset = 0 '
        'logical_size = 512 compressed_size = 0 payload_size = 512 props = 0 salt = 0 iv = 0 mac = 0\n',
        'FREE object = 1 offset = 1048576 length = 262144\n',
        'FREE object = 1 offset = 4194304 length = -1\n',
        'END checksum = 0\n',
    ]
    r = node_agent.parse_zstream(lignes, 8 << 20)
    assert r['data'] == [[131072, 131072]]
    assert r['free'] == [[1048576, 262144], [4194304, 4 << 20]]


def test_parse_thin_delta():
    xml = '''<superblock uuid="" time="1" transaction="2" data_block_size="128" nr_data_blocks="1000">
  <diff left="1" right="2">
    <different begin="10" length="2"/>
    <right_only begin="20" length="1"/>
    <left_only begin="30" length="4"/>
  </diff>
</superblock>'''
    r = node_agent.parse_thin_delta(xml)
    bs = 128 * 512
    assert r['granularity'] == bs
    assert r['data'] == [[10 * bs, 2 * bs], [20 * bs, bs]]
    assert r['free'] == [[30 * bs, 4 * bs]]


def _agent(*args, stdin: bytes) -> bytes:
    return subprocess.run([sys.executable, AGENT, *args], input=stdin, capture_output=True, check=True).stdout


def test_flux_aller_retour_et_parcimonie(tmp_path):
    src, dst = tmp_path / 'src.img', tmp_path / 'dst.img'
    taille = 24 << 20
    data = os.urandom(5 << 20)
    with open(src, 'wb') as f:
        f.truncate(taille)
        f.seek(1 << 20)
        f.write(data)
    with open(dst, 'wb') as f:
        f.truncate(taille)
        f.seek(16 << 20)
        f.write(b'\xff' * (4 << 20))          # contenu ancien à remettre à zéro
    zones = [[0, 8 << 20], [16 << 20, 4 << 20]]
    for comp in ([], ['zlib']):
        flux = _agent('read', str(src), *comp, stdin=(json.dumps(zones) + '\n').encode())
        assert flux[:4] == node_agent.MAGIC
        rep = json.loads(_agent('write', str(dst), stdin=flux))
        # blocs de 4 Mio : [0, 4) et [4, 8) contiennent des données, [16, 20) n'a que des zéros
        assert (rep['written'], rep['zeroed']) == (8 << 20, 4 << 20)
        assert rep['described'] == 12 << 20
    assert hashlib.sha256(src.read_bytes()).digest() == hashlib.sha256(dst.read_bytes()).digest()
    # les zones de zéros sont désallouées sur la destination (trou), pas écrites
    assert os.stat(dst).st_blocks * 512 < 9 << 20


def test_flux_refuse_zone_hors_volume(tmp_path):
    dst = tmp_path / 'petit.img'
    dst.write_bytes(bytes(1 << 20))
    flux = node_agent.MAGIC + node_agent.REC.pack(3, 2 << 20, 4096)
    p = subprocess.run([sys.executable, AGENT, 'write', str(dst)], input=flux, capture_output=True)
    assert p.returncode != 0 and b'hors du volume' in p.stderr


def test_flux_refuse_entete_invalide(tmp_path):
    dst = tmp_path / 'x.img'
    dst.write_bytes(bytes(4096))
    p = subprocess.run([sys.executable, AGENT, 'write', str(dst)], input=b'ABCD', capture_output=True)
    assert p.returncode != 0


def _requete(kind, mac=b'\x00\x50\x56\x92\x01\x02', demandee=None):
    p = bytearray(240)
    p[0:4] = bytes([1, 1, 6, 0])
    p[4:8] = b'\xde\xad\xbe\xef'
    p[10:12] = b'\x80\x00'
    p[28:34] = mac
    p[236:240] = node_agent.DHCP_MAGIC
    o = bytes([53, 1, kind])
    if demandee:
        import socket
        o += bytes([50, 4]) + socket.inet_aton(demandee)
    return bytes(p) + o + b'\xff'


def test_dhcp_offre_et_accord_pour_la_mac_connue():
    import socket
    leases = {'00:50:56:92:01:02': ('192.0.2.10', 24)}
    off = node_agent.dhcp_reply(_requete(1), leases, '192.0.2.254')
    assert off[0] == 2 and off[4:8] == b'\xde\xad\xbe\xef' and socket.inet_ntoa(off[16:20]) == '192.0.2.10'
    o = node_agent._dhcp_options(off[240:])
    assert o[53] == b'\x02' and socket.inet_ntoa(o[3]) == '192.0.2.254' and o[1] == b'\xff\xff\xff\x00'
    ack = node_agent.dhcp_reply(_requete(3, demandee='192.0.2.10'), leases, '192.0.2.254')
    assert node_agent._dhcp_options(ack[240:])[53] == b'\x05'
    nak = node_agent.dhcp_reply(_requete(3, demandee='192.0.2.99'), leases, '192.0.2.254')
    assert node_agent._dhcp_options(nak[240:])[53] == b'\x06' and nak[16:20] == b'\x00' * 4


def test_dhcp_muet_pour_une_mac_inconnue_ou_un_paquet_invalide():
    leases = {'00:50:56:92:01:02': ('192.0.2.10', 24)}
    assert node_agent.dhcp_reply(_requete(1, mac=b'\x00\x50\x56\x92\x09\x09'), leases, '192.0.2.254') is None
    assert node_agent.dhcp_reply(b'\x01' * 100, leases, '192.0.2.254') is None
