# SPDX-License-Identifier: AGPL-3.0-or-later
"""Service de l'appliance : `uvicorn kigrate.main:app` (unité commune de ksocle.appliance)."""
from ksocle.admin import Refus  # noqa: F401

from .app import creer

app = creer()
socle = app.state.socle
