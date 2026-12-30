# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kigrate sur le socle commun (ksocle.admin), profil léger : un seul compte, l'administrateur, avec double
authentification facultative ; page Sécurité et coupure automatique, assistant de premier démarrage, alertes par e-mail
(la coupure prévient deux administrateurs : elle exige un serveur d'envoi). Ni OIDC, ni Active Directory, ni jeton d'API, ni
autre compte : leurs routes sont retirées (`alleger`).

Le socle est la seule source : ses tables (socle_*) sont dans la base de kigrate, ses secrets dans <données>/secrets.
Restent à kigrate : la sauvegarde .kbak et la restauration.
"""
from __future__ import annotations

import contextlib
import logging
import os
import sqlite3
import threading
from pathlib import Path

from fastapi import Request

from ksocle import sceau
from ksocle.admin import Appli, Identite, Refus, Socle, assainir_au_demarrage
from ksocle.admin.acces import verifier_mdp
from ksocle.admin.scelles import exiger
from ksocle.admin.stockage import SCHEMA
from ksocle.assistant import Assistant

from . import __version__, config, db

log = logging.getLogger('kigrate.administration')
# pages prises au socle ; sauvegarde de l'application, système immuable (nom, réseau, mises à jour) : pages de kigrate ;
# configuration exportable, syslog et journal d'audit : non proposés dans le profil léger
PAGES = ('access', 'setup', 'security', 'alerts', 'about', 'ports')
DEPOT = os.environ.get('KIGRATE_DEPOT_MAJ', 'komavil/kigrate')
COMPTE_DEFAUT = 'kigrate-admin'
# routes du socle sans objet avec un compte unique : préfixes retirés de l'appli (jamais seulement cachés)
RETIREES = ('/auth/oidc', '/auth/callback', '/api/v1/auth/reauth/oidc', '/api/v1/setup/access', '/api/v1/access/oidc',
            '/api/v1/access/ad', '/api/v1/access/local', '/api/v1/access/tokens', '/api/acces/', '/api/moi', '/api/a-propos',
            '/api/maj')
TITRES = {'sauvegarde': ('Sauvegarde de l\'application en échec : {erreur}', 'Application backup failed: {erreur}')}
_instance = None


# ---------------------------------------------------------------------------------------------- appli et socle
def appli() -> Appli:
    ap = Appli.depuis_env('kigrate', __version__, base=Path(config.DB))
    ap.donnees, ap.pages, ap.depot_maj = Path(config.VAR), PAGES, DEPOT
    ap.compte_unique, ap.acces = True, ('comptes', 'totp')
    ap.confirmer_acces = True
    ap.reglages_scelles = ('alertes',)               # serveur d'e-mail et destinataires : jamais changés machine éteinte
    ap.admin_user = ap.admin_user or COMPTE_DEFAUT
    # rien de ce que kigrate n'a jamais proposé : passerelle SSO, accès sans compte
    ap.cle_passerelle, ap.sans_cle, ap.reauth_passerelle = '', False, False
    if not os.environ.get('KIGRATE_LANGUE'):
        ap.langue_defaut = 'fr'
    ap.etapes_installation = ('sauvegarde',)
    return ap


def assainir_base() -> None:
    """Appliance, avant la première ouverture de la base du disque de données : déclencheurs, vues et fausses tables retirés,
    tables des réglages et des secrets de kigrate comprises."""
    if not config.appliance():
        return
    assainir_au_demarrage('kigrate', config.DB)

    def creation(nom):
        return next(s for s in db.SCHEMA.split(';\n') if f' {nom}(' in s)
    with contextlib.closing(sqlite3.connect(config.DB, isolation_level=None, timeout=10)) as c:
        sceau.assainir(c, [sceau.Table(n, 'k', ('v',), creation(n), retenir=lambda k: False) for n in ('setting', 'secret')])


class Administration(Socle):
    """Socle commun branché sur kigrate."""

    def __init__(self):
        global _instance
        assainir_base()
        db.init()
        super().__init__(appli(), TITRES)
        self.audit.ecouteurs.append(_au_journal)
        self.alertes.verifier = self.problemes
        self.publiques |= {'/api/v1/health', '/api/v1/setup/restore/run', '/api/docs', '/api/openapi.json'}
        self.regles += [(None, '/api/v1/setup/progress', 'admin')]
        # réseau et heure : configuration signée de l'appliance (console, fichier de setup), donc aucune étape
        etapes = Assistant.communes(
            'acces', 'sauvegarde', 'alertes', routes={'acces': '#/access', 'sauvegarde': '#/sauvegarde', 'alertes': '#/alerts'},
            verifier={'sauvegarde': _sauvegarde_reglee, 'alertes': lambda: bool(self.alertes.cfg().get('actif'))})
        etapes[0].aide = {'fr': 'Mot de passe et double authentification (TOTP) du compte administrateur.',
                          'en': 'Password and two-factor authentication (TOTP) of the administrator account.'}
        self.etapes_assistant(etapes)
        _instance = self

    # ------------------------------------------------------------------------------------------ compte unique
    def compte(self) -> dict | None:
        r = self.stock.lire("SELECT * FROM socle_comptes WHERE role='admin' ORDER BY cree LIMIT 1")
        return dict(r[0]) if r else None

    def confirmer_restauration(self, ident: Identite, mdp, code, ip: str) -> None:
        """Restauration : code à 6 chiffres frais si la double authentification est active, sinon mot de passe."""
        a = self.acces
        c = a._local(ident)
        a.freiner(ip)
        if c['totp_etat'] != 'on':
            if not isinstance(mdp, str) or not verifier_mdp(mdp, c['hash']):
                a.echec(ip, ident.utilisateur, motif='confirmation')
                raise Refus(403, 'compte.mdp_actuel')
        exiger(self.garde, 'comptes', ident.utilisateur)
        if c['totp_etat'] == 'on' and not a._totp_ok(c['totp_secret'], str(code or ''), c['utilisateur']):
            a.echec(ip, c['utilisateur'], motif='totp')
            raise Refus(403, 'auth.totp_faux')

    # ------------------------------------------------------------------------------------------ restauration .kbak
    def apres_restauration(self, generation: int) -> str | None:
        """Base d'une sauvegarde remise (kigrate/sauvegarde.py) : tables du socle créées, sessions fermées, compte scellé. Rend le
        motif si celui de la machine a dû être gardé."""
        with self.stock.verrou:
            self.stock._ecr.executescript(SCHEMA)
        if self.acces.generation() < generation:        # aucune session d'avant la restauration ne redevient valable
            self.stock.poser('session_gen', generation)
        self.acces.fermer_sessions()
        with self.acces._verrou:
            self.acces._setup.clear()                   # session d'enrôlement de l'assistant comprise
        if self.acces.besoin_enrolement():
            self.acces.code_enrolement()
        else:
            self.acces.effacer_secret('enroll-code')
        return self._sceller_restauration()

    def _sceller_restauration(self) -> str | None:
        """Sauvegarde restaurée sur ordre de l'administrateur : son compte est maintenant celui que la machine garde. En échec,
        celui d'avant la restauration est remis au redémarrage : l'accès n'est jamais perdu."""
        if self.garde is None:
            return None
        try:
            self.garde.adopter()
            return None
        except Exception as e:  # noqa: BLE001 - rapporté à l'administrateur
            with contextlib.suppress(Exception):
                self.garde.alerter('acces-restauration', 'danger', f'celui d\'avant la restauration est gardé ({e}).',
                                   f'the one from before the restore is kept ({e}).')
            return str(e)

    # ------------------------------------------------------------------------------------------ alertes
    def problemes(self) -> list[dict]:
        from . import sauvegarde
        r = sauvegarde.resume()
        if not r['en_echec']:
            return []
        return [{'cle': f'sauvegarde:{r["dernier_echec"]["t"]}', 'niveau': 'crit', 'code': 'sauvegarde',
                 'params': {'erreur': str(r['dernier_echec'].get('erreur') or '')[:300]}}]


def en_service() -> Administration:
    """Administration du processus en cours, ouverte au premier usage."""
    return _instance or Administration()


def fermer() -> None:
    global _instance
    if _instance is not None:
        _instance.stock.fermer()
    _instance = None


def utilisateur(request: Request) -> Identite:
    """Administrateur reconnu par le socle (cookie de session) ; toute route de l'API en dépend."""
    i = getattr(request.state, 'identite', None)
    if i is None:
        raise Refus(401, 'auth.requis')
    return i


def alleger(app) -> None:
    """Profil léger : les routes du socle sans objet pour un compte unique n'existent pas dans kigrate."""
    app.router.routes[:] = [r for r in app.router.routes if not getattr(r, 'path', '').startswith(RETIREES)]


# ---------------------------------------------------------------------------------------------- crochets
def _sauvegarde_reglee() -> bool:
    from . import sauvegarde
    return bool(sauvegarde.reglages().get('actif'))


def _au_journal(r: dict) -> None:
    """Connexions, compte et réglages d'administration : aussi dans le journal du système (syslog distant de l'appliance)."""
    from . import sauvegarde
    threading.Thread(target=sauvegarde._syslog, daemon=True,
                     args=(f'admin {r["action"]} acteur={r["acteur"]} {r["objet"]} {r["resultat"]} {r["adresse"]}'.strip()[:900],
                           'user.info' if r['resultat'] == 'ok' else 'user.warning')).start()
