"""Disponibilidad de los ejecutores de controles de red (Fase 7G.1).

Un control gestionado solo puede ofrecerse si existe AHORA un ejecutor compatible, sano y
habilitado. Esta comprobación es de lectura y se repite al crear, al previsualizar, al aprobar
y justo antes de enviar: nunca se confía en una evaluación anterior.

- `manual`: siempre disponible (son instrucciones para el operador).
- `endpoint_agent`: el agente del activo debe estar activo y anunciar la capacidad
  `netcontrol_apply`, que solo anuncia si su helper sentra-netcontrol está instalado, con su
  política local habilitada y sano (Fase 7G.3). Un agente anterior nunca la anuncia.
- `perimeter_adapter`: un adaptador aprobado del site (Fase 7G.4).
- `dns_adapter`: no hay ninguno con contrato oficial verificado (unsupported).
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.asset import Asset
from app.models.site import Site
from app.services.asset_lifecycle_service import credential_active

ENDPOINT_CAPABILITY = "netcontrol_apply"

# Decisión de Jesus (2026-12-03): los ejecutores gestionados son de laboratorio hasta superar la
# QA física (aplicación, verificación y reversión reales). En ENVIRONMENT=production no están
# disponibles. No hay ajuste para saltárselo a propósito: levantarlo exige cambiar este valor en
# el código, con la QA documentada, y revisarlo antes de publicar.
PHYSICAL_QA_PASSED: dict[str, bool] = {
    "endpoint_agent": False,
    "perimeter_adapter": False,
}


@dataclass(frozen=True)
class Availability:
    executor: str
    available: bool
    reason: str | None
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "executor": self.executor,
            "available": self.available,
            "reason": self.reason,
            "detail": self.detail,
        }


def _no(executor: str, reason: str, detail: str) -> Availability:
    return Availability(executor, False, reason, detail)


def lab_only(settings: Settings, executor: str) -> Availability | None:
    """No disponible si estamos en producción y el ejecutor no superó la QA física."""
    if not settings.is_production or PHYSICAL_QA_PASSED.get(executor, False):
        return None
    if executor == "endpoint_agent":
        return _no(
            executor,
            "pending_physical_qa",
            "El helper sentra-netcontrol está limitado a laboratorio hasta superar la QA"
            " física. En producción solo hay planes manuales.",
        )
    return _no(
        executor,
        "lab_only",
        "Los adaptadores perimetrales (OPNsense experimental) están limitados a laboratorio."
        " En producción solo hay planes manuales.",
    )


def endpoint_availability(settings: Settings, asset: Asset | None) -> Availability:
    if asset is None:
        return _no("endpoint_agent", "asset_required", "El control necesita un activo.")
    if asset.agent_id is None:
        return _no("endpoint_agent", "no_agent", "El activo no tiene agente de Sentra.")
    if asset.is_archived:
        return _no("endpoint_agent", "asset_archived", "El activo está archivado.")
    if not credential_active(asset):
        return _no("endpoint_agent", "agent_revoked", "La credencial del agente no está activa.")
    if ENDPOINT_CAPABILITY not in set(asset.agent_capabilities or []):
        return _no(
            "endpoint_agent",
            "capability_missing",
            "El agente no anuncia el ejecutor sentra-netcontrol (no instalado, desactivado"
            " por su política local o agente anterior a 0.8.0).",
        )
    return Availability("endpoint_agent", True, None, "Helper sentra-netcontrol anunciado.")


def perimeter_availability(session: Session, settings: Settings, site: Site | None) -> Availability:
    from app.netresponse import perimeter

    if site is None:
        return _no("perimeter_adapter", "site_required", "El control perimetral necesita un site.")
    adapter = perimeter.site_adapter(session, site)
    if adapter is None:
        return _no(
            "perimeter_adapter",
            "no_adapter",
            "No hay ningún adaptador perimetral habilitado para este site.",
        )
    ok, reason, detail = perimeter.usable(settings, adapter)
    if not ok:
        return _no("perimeter_adapter", reason or "adapter_unusable", detail)
    return Availability("perimeter_adapter", True, None, f"{adapter.name}: {detail}")


def availability(
    session: Session,
    settings: Settings,
    executor: str,
    *,
    asset: Asset | None,
    site: Site | None,
    now: datetime,
) -> Availability:
    """Disponibilidad de un ejecutor para este alcance (sin efectos)."""
    del now
    if executor == "manual":
        return Availability("manual", True, None, "Instrucciones para el operador.")
    if not settings.network_response_enabled:
        return _no(
            executor,
            "network_response_disabled",
            "La respuesta de red gestionada está desactivada en el servidor"
            " (NETWORK_RESPONSE_ENABLED=false). Solo hay planes manuales.",
        )
    blocked = lab_only(settings, executor)
    if blocked is not None:
        return blocked
    if executor == "endpoint_agent":
        return endpoint_availability(settings, asset)
    if executor == "perimeter_adapter":
        return perimeter_availability(session, settings, site)
    return _no(
        executor,
        "unsupported",
        "No existe un adaptador con contrato oficial verificado para este ejecutor.",
    )
