"""
rexdr_core
__init__.py - REXDR core shared library entry point

Author  : Rayyan Umair
Date    : 2026-06-12
Updated : 2026-12-13 - Applies the setup wizard's site settings on import.
Purpose : Exposes the public API of the rexdr_core package.
          All engines import from here. Nothing outside this package
          should import from submodules directly.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The foundation everything else is built on."

--- Part of the REXDR platform. ---
"""

# -- Internal ----------------------------------------------------------------
# Site settings from the setup wizard reach os.environ before any engine
# builds its settings object, so they take precedence over .env.
from rexdr_core import site_settings as _site_settings

_site_settings.bootstrap()

from rexdr_core.identity import METADATA, VERSION, EngineID  # noqa: E402
from rexdr_core.schemas import (
    NormalizedTelemetryPayload,
    Alert,
    AlertSeverity,
    Entity,
    EntityType,
    AttackChain,
    ChainSeverity,
    Detection,
    NetworkZone,
    EngineObservation,
    CaseFile,
)
from rexdr_core.database import BaseDatabase
from rexdr_core.settings import BaseEngineSettings
from rexdr_core.formula import calculate_entity_risk_score
from rexdr_core.entity_store_client import EntityStoreClient
from rexdr_core.ai_client import AIClient


__all__ = [
    "METADATA", "VERSION", "EngineID",
    "NormalizedTelemetryPayload", "Alert", "AlertSeverity",
    "Entity", "EntityType", "AttackChain", "ChainSeverity",
    "Detection", "NetworkZone", "EngineObservation", "CaseFile",
    "BaseDatabase", "BaseEngineSettings",
    "calculate_entity_risk_score", "EntityStoreClient",
    "AIClient"
]