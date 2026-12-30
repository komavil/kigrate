# SPDX-License-Identifier: AGPL-3.0-or-later
"""Instance locale de kigrate pour les captures : vraie API sur 127.0.0.1, mode simulation, dossier temporaire, données
inventées (noms génériques, adresses de documentation), compte de démonstration ; et navigateur sans affichage qui contrôle
chaque écran. Aucune plateforme, aucun réseau. Une seule instance à la fois dans un processus."""
import glob
import json
import os
import sys
import tempfile
import threading
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIER = tempfile.mkdtemp(prefix='kigrate-captures-')
os.environ.update(KIGRATE_DONNEES=os.path.join(DOSSIER, 'var'), KIGRATE_ETC=os.path.join(DOSSIER, 'etc'), KIGRATE_NO_WORKERS='1', KIGRATE_SIMULATION='1')
sys.path[:0] = [os.path.join(RACINE, 'server'), os.path.join(RACINE, 'server', 'kigrate', '_vendor'), os.path.join(RACINE, 'tests', 'unit')]
sys.path.insert(0, os.path.join(RACINE, 'tools', 'i18n'))
import ecran  # noqa: E402
import uvicorn  # noqa: E402
import outils_admin as adm  # noqa: E402 - après les chemins de la démonstration
from kigrate import administration, app as appmod, db, sauvegarde  # noqa: E402

MDP = 'Demonstration-locale-1'
UTILISATEUR = 'kigrate-admin'
SAISIES = ('exemple <b>x</b>', 'kigrate_*.appli.raw')      # titre de faille simulé, noms de fichiers
MANQUES = ('cnx.', 'wiz.', 'adm.', 'kg.', 'undefined', 'NaN', '[object')
CONTROLES = """() => {
  const r = {deborde: document.documentElement.scrollWidth - innerWidth, petits: [], pales: []};
  const lum = c => { const f = c.map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]; };
  const rgb = s => { const m = (s.match(/[\\d.]+/g) || []).map(Number); return m.length < 4 ? [...m.slice(0, 3), 1] : m; };
  const fond = e => { const couches = []; for (let x = e; x; x = x.parentElement) { const s = getComputedStyle(x);
      if (s.backgroundImage !== 'none') return null; const c = rgb(s.backgroundColor); if (c[3]) couches.push(c); if (c[3] === 1) break; }
    let b = [255, 255, 255]; for (const c of couches.reverse()) b = b.map((v, i) => v * (1 - c[3]) + c[i] * c[3]); return b; };
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const e = w.currentNode.parentElement, txt = w.currentNode.textContent.trim();
    if (!txt || !e.checkVisibility({opacityProperty: true}) || e.closest('svg, script, style, option, :disabled, .sr-only')) continue;
    const s = getComputedStyle(e);
    if (parseFloat(s.fontSize) < 12) r.petits.push(txt.slice(0, 40));
    const b = fond(e), a = rgb(s.color);
    if (!b || a[3] < 1) continue;
    const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p), k = (x + .05) / (y + .05);
    if (k < 4.5) r.pales.push(txt.slice(0, 40) + ' ' + k.toFixed(2)); }
  return r; }"""
echecs, images = [], set()


def verifie(cond, msg):
    if not cond:
        echecs.append(msg)
        print('ÉCHEC', msg, flush=True)


def donnees():
    """Deux vCenter et un nœud Proxmox VE, deux plans, des migrations à chaque état, un rapport."""
    t = int(time.time())
    for i, (genre, nom, hote, compte) in enumerate((('vsphere', 'vcenter-paris', 'vcenter-paris.exemple.lan', 'svc-kigrate@vsphere.local'),
                                                   ('vsphere', 'vcenter-lyon', 'vcenter-lyon.exemple.lan', 'svc-kigrate@vsphere.local'),
                                                   ('proxmox', 'pve-lyon', 'pve-lyon.exemple.lan', 'root@pam!kigrate'))):
        db.x('INSERT INTO endpoint VALUES (?,?,?,?,?,?,?,?)', (f'e{i}', genre, nom, hote, compte, ':'.join(['A1', 'B2', 'C3', 'D4'] * 8),
                                                              json.dumps({'node': 'pve-lyon'} if genre == 'proxmox' else {}), t - 86400))
    options = {'method': 'kigrate', 'rpo_minutes': 15, 'reverse': True, 'tier_delay_s': 60, 'checks': {'rdp': True, 'https': True, 'tcp': []},
               'guest_user': 'administrateur'}
    db.x('INSERT INTO plan VALUES (?,?,?,?,?,?,?,?,?)', ('p1', 'applications métier', 'e0', 'e2', 'kigrate', json.dumps(options), 'prêt', t - 80000, t))
    db.x('INSERT INTO plan VALUES (?,?,?,?,?,?,?,?,?)', ('p2', 'serveurs web', 'e0', 'e1', 'vmotion', json.dumps({**options, 'method': 'vmotion'}), 'prêt', t - 70000, t))
    cible = {'vmid': 120, 'name': 'compta-01', 'node': 'pve-lyon', 'os': 'Windows Server 2022', 'bus': 'scsi', 'prepared': t - 7000,
             'disks': [{'label': 'Disque 1', 'capacity': 80 * 2**30, 'volid': 'local-zfs:vm-120-disk-0'}],
             'network': [{'mac': '00:50:56:00:00:01', 'ipv4': [{'ip': '192.0.2.21', 'prefix': 24}], 'gateway': '192.0.2.254'}]}
    repl = {'passes': 12, 'last': {'bytes': 412 * 2**20, 'seconds': 9.4}, 'reverse': {'gen': 3, 'last': {'bytes': 38 * 2**20, 'seconds': 2.1}}}
    mesures = {'bascules': [{'quand': t - 5400, 'arret_s': 41, 'service_s': 63, 'passe_finale_s': 8, 'passe_finale_octets': 96 * 2**20, 'demarrage_ping_s': 27}]}
    for i, (plan, nom, palier, etat) in enumerate((('p1', 'compta-01', 1, 'basculee'), ('p1', 'annuaire-01', 1, 'synchro'), ('p1', 'fichiers-01', 2, 'test'),
                                                  ('p1', 'intranet-01', 2, 'inventoriee'), ('p2', 'web-01', 1, 'migree'), ('p2', 'web-02', 1, 'inventoriee'))):
        db.x('INSERT INTO migration VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
            f'm{i}', plan, f'vm-{100 + i}', None, nom, palier, etat, '{}', json.dumps(cible if i == 0 else {}), json.dumps(repl if i < 3 else {}),
            json.dumps(mesures if i == 0 else {}), t - 600 if i < 3 else None, None, t - 80000, t))
    rapport = {'checks': [{'kind': 'ping', 'target': '192.0.2.21', 'ok': True, 'detail': '4/4'}, {'kind': 'rdp', 'target': '192.0.2.21:3389', 'ok': True, 'detail': 'port ouvert'}],
               'downtime': {'arret_s': 41}, 'steps': [{'t': 0, 'step': 'arrêt de la source'}, {'t': 12, 'step': 'passe finale'}, {'t': 41, 'step': 'service rendu'}]}
    db.x('INSERT INTO report VALUES (?,?,?,?,?,?,?)', ('r0', 'm0', 'p1', 'bascule', t - 5400, 1, json.dumps(rapport)))


class Instance:
    """Service local ; `enrolee` faux : assistant de premier démarrage."""

    def __init__(self, port, enrolee=True, premier=False):
        adm.vider()
        db.x('DELETE FROM report'), db.x('DELETE FROM migration'), db.x('DELETE FROM plan'), db.x('DELETE FROM endpoint')
        self.app = appmod.creer()
        self.url = f'http://localhost:{port}'
        if enrolee:
            adm.poser(UTILISATEUR, MDP)
            donnees()
        administration.en_service().appli.hote = 'kigrate-01'      # nom de démonstration, pas celui du poste
        db.set_setting(sauvegarde.K_PREMIER, not premier)
        self.srv = uvicorn.Server(uvicorn.Config(self.app, host='127.0.0.1', port=port, log_level='warning'))
        self.fil = threading.Thread(target=self.srv.run, daemon=True)
        self.fil.start()
        while not self.srv.started:
            time.sleep(0.05)

    def fermer(self):
        self.srv.should_exit = True
        self.fil.join(15)


def chromium(pw):
    exe = (glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell')) or [None])[0]
    return pw.chromium.launch(executable_path=exe, args=['--no-sandbox'])


class Nav:
    """Navigateur d'une langue, d'un thème et d'une largeur ; toute erreur JavaScript ou réponse 404 / 5xx est un écart."""

    def __init__(self, b, url, sortie, langue, theme, large=1440):
        self.n, self.url, self.sortie = f'{langue}-{theme}' + ('-telephone' if large < 600 else ''), url, sortie
        self.ctx = b.new_context(viewport={'width': large, 'height': 900}, locale='fr-FR' if langue == 'fr' else 'en-GB',
                                 timezone_id='Europe/Paris', color_scheme='dark' if theme == 'sombre' else 'light', reduced_motion='reduce')
        self.p = self.ctx.new_page()
        self.p.on('pageerror', lambda e: verifie(False, f'{self.n} {self.p.url} : JavaScript : {e}'))
        self.p.on('console', lambda m: verifie(m.type != 'error' or '401' in m.text, f'{self.n} {self.p.url} : console : {m.text}'))
        self.p.on('response', lambda r: verifie(r.status < 500 and r.status != 404, f'{self.n} : {r.status} {r.url}'))

    def controle(self, nom):
        r = self.p.evaluate(CONTROLES)
        verifie(r['deborde'] <= 1, f'{self.n} {nom} : débordement de {r["deborde"]} px')
        verifie(not r['petits'], f'{self.n} {nom} : texte < 12 px : {r["petits"][:4]}')
        verifie(not r['pales'], f'{self.n} {nom} : contraste < 4,5 : {r["pales"][:6]}')
        t = self.p.inner_text('body')
        for x in MANQUES:
            verifie(x not in t, f'{self.n} {nom} : « {x} » affiché : {t[max(0, t.find(x) - 40):t.find(x) + 40]!r}')
        for d in ecran.defauts(self.p, self.n[:2], SAISIES):
            verifie(False, f'{self.n} {nom} : {d}')
        return t

    def image(self, nom, entiere=True):
        t = self.controle(nom)
        images.add(f'{nom}-{self.n}.png')
        if entiere:                                # page défilée : la barre du haut, fixe, serait au milieu de l'image
            self.p.evaluate('window.scrollTo(0, 0)')
        self.p.screenshot(path=os.path.join(self.sortie, f'{nom}-{self.n}.png'), full_page=entiere)
        return t

    def connexion(self, capture=True):
        self.p.goto(self.url + '/')
        self.p.wait_for_selector('#f-cnx')
        if capture:
            self.image('connexion')
        self.p.fill('#cx-u', UTILISATEUR)
        self.p.fill('#cx-p', MDP)
        self.p.click('#f-cnx button[type="submit"]')
        self.p.wait_for_selector('#main .page h1')

    def ouvrir(self, route):
        self.p.goto(f'{self.url}/#/{route}')
        self.p.wait_for_selector('#main .page h1')
        self.p.wait_for_selector('#main .chargement, #main .loading', state='detached')
        self.p.wait_for_load_state('networkidle')
        verifie(not self.p.locator('#main .erreur-carte').count(), f'{self.n} {route} : erreur affichée')
