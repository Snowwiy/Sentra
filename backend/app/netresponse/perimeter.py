"""Ejecutor `perimeter_adapter` de controles de red (Fase 7G.4).

El servidor habla directamente con el firewall perimetral del site mediante su adaptador.
Las llamadas no se hacen dentro de la petición del usuario: despachar deja el control en
`queued` y el barrido `response-engine` (process) lo envía. Así una API lenta no bloquea la
consola y un reinicio del servidor no deja nada a medias sin rastro:

- `queued` -> `applying` se guarda ANTES de llamar al firewall. Si el proceso muere en medio,
  el siguiente barrido encuentra `applying` antiguo y lo pasa a `unknown` (no se sabe si la
  dirección entró).
- Caducidad (TTL): un control aplicado o en duda cuyo `active_until` pasó se revierte solo.
- Reversión: se pide al firewall que quite la dirección. Si el contrato del adaptador no
  permite leer la tabla (OPNsense), el control queda `unknown` con la reversión pedida: una
  persona confirma en el firewall y lo cierra con `manual-report` (outcome removed).
- Nunca se borra nada que Sentra no añadió: el adaptador solo quita la dirección exacta del
  control, de la tabla propia de Sentra.
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.secret_box import SecretBox, SecretDecryptError, SecretStoreError, open_secret_box
from app.models.case_operations import NetworkControlRequest
from app.models.network_response import NetworkAdapter
from app.models.site import Site
from app.netresponse import dispatch
from app.netresponse.adapters import (
    IMPLEMENTED,
    AdapterError,
    AdapterResult,
    PerimeterAdapter,
    kind_info,
)
from app.netresponse.adapters.http import Allowlist, HttpsJsonClient, check_base_url
from app.netresponse.adapters.opnsense import OpnsenseAdapter
from app.services.audit_service import Actor

logger = logging.getLogger("sentra.netresponse.perimeter")

SYSTEM = Actor("system")
# Una llamada a un firewall nunca dura tanto: si sigue en applying, el proceso murió.
STALE_APPLYING = timedelta(minutes=5)
BATCH = 20


class AdapterUnavailableError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def secret_context(adapter: NetworkAdapter, site: Site) -> str:
    # AAD: el blob solo descifra para ESTE adaptador de ESTE site (no se puede copiar a otro).
    return f"network-adapter:{adapter.public_id}:{site.public_id}"


def adapter_box(settings: Settings) -> SecretBox:
    try:
        return open_secret_box(settings.network_adapter_key_file, settings.snmp_key_readers)
    except (OSError, SecretStoreError) as exc:
        raise AdapterUnavailableError(
            "key_unavailable", f"Adapter key file unusable: {exc}"
        ) from exc


def allowlist(settings: Settings) -> Allowlist:
    try:
        return Allowlist.parse(settings.network_adapter_allowed_hosts)
    except ValueError as exc:
        raise AdapterUnavailableError("allowlist_invalid", str(exc)) from exc


def build_adapter(
    session: Session, settings: Settings, adapter: NetworkAdapter
) -> PerimeterAdapter:
    """Adaptador listo para usar o AdapterUnavailableError (nunca uno a medias)."""
    if adapter.kind not in IMPLEMENTED:
        raise AdapterUnavailableError("unsupported", "Adapter kind is not supported")
    if not adapter.secret_blob:
        raise AdapterUnavailableError("credential_missing", "The adapter has no credential")
    site = session.get(Site, adapter.site_id)
    if site is None:  # pragma: no cover - CASCADE
        raise AdapterUnavailableError("site_missing", "The adapter site no longer exists")
    box = adapter_box(settings)
    try:
        values = box.decrypt(adapter.secret_blob, secret_context(adapter, site))
    except SecretDecryptError as exc:
        raise AdapterUnavailableError("credential_unreadable", str(exc)) from exc
    try:
        client = HttpsJsonClient(
            adapter.base_url,
            allowlist(settings),
            username=values.get("key", ""),
            password=values.get("secret", ""),
            ca_pem=adapter.ca_pem,
            timeout=float(settings.network_adapter_timeout_seconds),
        )
    except AdapterError as exc:
        raise AdapterUnavailableError(exc.code, exc.message) from exc
    return OpnsenseAdapter(client, adapter.table_name)


def site_adapter(session: Session, site: Site | None) -> NetworkAdapter | None:
    if site is None:
        return None
    return session.scalar(
        select(NetworkAdapter).where(NetworkAdapter.site_id == site.id, NetworkAdapter.enabled)
    )


def usable(settings: Settings, adapter: NetworkAdapter) -> tuple[bool, str | None, str]:
    """Comprobación sin red: ¿se podría usar ahora este adaptador?"""
    from app.netresponse.executors import lab_only

    # Decisión de Jesus: OPNsense es experimental y de laboratorio. En producción no se
    # habilita ni se usa (habilitar y despachar pasan por aquí).
    blocked = lab_only(settings, "perimeter_adapter")
    if blocked is not None:
        return False, blocked.reason, blocked.detail
    info = kind_info(adapter.kind)
    if info is None or info.support == "unsupported":
        return False, "unsupported", "El tipo de adaptador no está soportado."
    if not adapter.secret_blob:
        return False, "credential_missing", "El adaptador no tiene credencial."
    if adapter.health != "healthy":
        return False, "adapter_unhealthy", "La última prueba de conexión del adaptador falló."
    try:
        check_base_url(adapter.base_url, allowlist(settings))
    except AdapterError as exc:
        return False, exc.code, "El destino del adaptador ya no está permitido."
    except AdapterUnavailableError as exc:
        return False, exc.code, "NETWORK_ADAPTER_ALLOWED_HOSTS no es válido."
    if not settings.network_adapter_key_file:
        return False, "key_unavailable", "Falta NETWORK_ADAPTER_KEY_FILE en el servidor."
    return True, None, f"Adaptador {info.name} ({info.support})."


# --- Manejador del despacho ----------------------------------------------------------------


def _move(
    session: Session,
    control: NetworkControlRequest,
    target: str,
    kind: str,
    summary: str,
    now: datetime,
    details: dict[str, Any] | None = None,
) -> None:
    from app.services.network_response_service import move

    move(session, control, target, kind, summary, actor=SYSTEM, details=details, now=now)


def _event(
    session: Session, control: NetworkControlRequest, kind: str, summary: str, now: datetime
) -> None:
    from app.services.network_response_service import record_event

    record_event(session, control, kind, summary, actor=SYSTEM, now=now)


class PerimeterHandler:
    """Despachar solo encola: el barrido hace la llamada (ver docstring del módulo)."""

    def send(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        del settings, actor
        _event(session, control, "dispatched", "En cola para el adaptador perimetral", now)

    def revert(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        del settings, actor
        _event(session, control, "revert_dispatched", "Reversión en cola para el adaptador", now)


def register() -> None:
    dispatch.register("perimeter_adapter", PerimeterHandler())


# --- Barrido -------------------------------------------------------------------------------


def _adapter_for(session: Session, control: NetworkControlRequest) -> NetworkAdapter | None:
    return session.get(NetworkAdapter, control.adapter_id) if control.adapter_id else None


def _address(control: NetworkControlRequest) -> str:
    return str((control.target or {}).get("address", ""))


def _apply(
    session: Session, settings: Settings, control: NetworkControlRequest, now: datetime
) -> None:
    from app.netresponse.executors import lab_only

    if lab_only(settings, "perimeter_adapter") is not None:
        # Un control en cola de antes del paso a producción no llega al firewall.
        control.result = {"outcome": "failed", "applied": False, "error_code": "lab_only"}
        _move(
            session, control, "failed", "failed", "No enviado: adaptador solo de laboratorio", now
        )
        return
    adapter_row = _adapter_for(session, control)
    if adapter_row is None or not adapter_row.enabled:
        control.result = {"outcome": "failed", "applied": False, "error_code": "adapter_missing"}
        _move(
            session,
            control,
            "failed",
            "failed",
            "No enviado: el adaptador ya no está habilitado",
            now,
        )
        return
    try:
        adapter = build_adapter(session, settings, adapter_row)
    except AdapterUnavailableError as exc:
        control.result = {"outcome": "failed", "applied": False, "error_code": exc.code}
        _move(
            session,
            control,
            "failed",
            "failed",
            f"No enviado: adaptador no utilizable ({exc.code})",
            now,
        )
        return
    dry_run = control.execution_mode == "dry_run"
    _move(session, control, "applying", "applying", "Llamando al adaptador perimetral", now)
    # Se guarda ANTES de la llamada: si el proceso muere aquí, la recuperación lo verá.
    session.commit()
    try:
        if dry_run:
            # Simulación: conexión y credencial reales, sin escribir nada en el firewall.
            adapter.test()
            result = AdapterResult("added", "simulated")
        else:
            result = adapter.add(_address(control))
    except AdapterError as exc:
        _after_error(session, control, exc, now, applying=True)
        return
    if dry_run:
        control.result = {"outcome": "simulated", "applied": False}
        _move(
            session,
            control,
            "simulated",
            "simulated",
            "Simulación correcta: conexión y credencial válidas, nada escrito en el firewall",
            now,
        )
        return
    if result.outcome in ("rejected", "failed"):
        control.result = {"outcome": "failed", "applied": False, "error_code": result.code}
        _move(
            session,
            control,
            "failed",
            "failed",
            f"El firewall rechazó la dirección ({result.code})",
            now,
            details={"code": result.code},
        )
        return
    if control.duration_minutes:
        control.active_until = now + timedelta(minutes=control.duration_minutes)
    if result.outcome == "added":
        verified = adapter.contains(_address(control))
        if verified is True:
            control.verified_at = now
            control.verification = {
                "verified": True,
                "method": adapter.kind,
                "checked_at": now.isoformat(),
            }
            control.result = {"outcome": "applied", "applied": True}
            _move(session, control, "verifying", "verifying", "Dirección añadida; verificando", now)
            _move(
                session,
                control,
                "applied",
                "applied",
                "Dirección leída de vuelta en la tabla del firewall",
                now,
            )
            return
        control.verification = {
            "verified": False,
            "method": adapter.kind,
            "checked_at": now.isoformat(),
        }
        control.result = {
            "outcome": "applied_unverified",
            "applied": None,
            "adapter_status": result.code,
        }
        _move(
            session,
            control,
            "unknown",
            "unverified",
            "El firewall aceptó la dirección, pero Sentra no puede leer la tabla para"
            " confirmarlo: compruébalo en el firewall",
            now,
            details={"code": "verification_unavailable"},
        )
        return
    control.result = {"outcome": "unknown", "applied": None, "error_code": result.code}
    _move(
        session,
        control,
        "unknown",
        "unknown",
        "Respuesta inesperada del firewall",
        now,
        details={"code": result.code},
    )


def _after_error(
    session: Session,
    control: NetworkControlRequest,
    exc: AdapterError,
    now: datetime,
    *,
    applying: bool,
) -> None:
    # Sin respuesta (timeout, conexión cortada) no se sabe si el firewall aplicó el cambio.
    clean = exc.code in (
        "auth_failed",
        "tls_error",
        "host_not_allowed",
        "redirect_refused",
    ) or exc.code.startswith("http_4")
    control.result = {**(control.result or {}), "error_code": exc.code}
    if applying:
        if clean:
            control.result = {"outcome": "failed", "applied": False, "error_code": exc.code}
            _move(
                session,
                control,
                "failed",
                "failed",
                f"El firewall no aceptó la petición ({exc.code})",
                now,
            )
        else:
            _move(
                session,
                control,
                "unknown",
                "unknown",
                f"Sin respuesta fiable del firewall ({exc.code})",
                now,
            )
        return
    _move(
        session,
        control,
        "revert_failed",
        "revert_failed",
        f"La reversión falló ({exc.code})",
        now,
        details={"code": exc.code},
    )


def _revert(
    session: Session, settings: Settings, control: NetworkControlRequest, now: datetime
) -> None:
    adapter_row = _adapter_for(session, control)
    try:
        if adapter_row is None:
            raise AdapterUnavailableError("adapter_missing", "The adapter no longer exists")
        adapter = build_adapter(session, settings, adapter_row)
        result = adapter.remove(_address(control))
    except AdapterUnavailableError as exc:
        control.result = {**(control.result or {}), "error_code": exc.code}
        _move(
            session,
            control,
            "revert_failed",
            "revert_failed",
            f"Reversión no enviada ({exc.code})",
            now,
        )
        return
    except AdapterError as exc:
        _after_error(session, control, exc, now, applying=False)
        return
    if result.outcome == "removed" and adapter.contains(_address(control)) is False:
        control.reverted_at = now
        control.result = {"outcome": "reverted", "applied": False}
        _move(
            session,
            control,
            "reverted",
            "reverted",
            "Dirección retirada y comprobada su ausencia",
            now,
        )
        return
    control.result = {
        "outcome": "revert_unverified",
        "applied": None,
        "adapter_status": result.code,
    }
    _move(
        session,
        control,
        "unknown",
        "revert_unverified",
        "Se pidió al firewall retirar la dirección, pero Sentra no puede confirmarlo:"
        " compruébalo en el firewall y ciérralo con el informe manual",
        now,
        details={"code": "verification_unavailable"},
    )


def process(session: Session, settings: Settings, now: datetime | None = None) -> dict[str, int]:
    """Un paso del ejecutor perimetral: recuperación, caducidad, envíos y reversiones."""
    now = now or datetime.now(UTC)
    counts = {"recovered": 0, "expired": 0, "applied": 0, "reverted": 0}
    base = (
        NetworkControlRequest.contract_version == 2,
        NetworkControlRequest.executor_kind == "perimeter_adapter",
    )
    # 1. Recuperación tras un reinicio: una llamada que quedó a medias.
    stale = session.scalars(
        select(NetworkControlRequest)
        .where(
            *base,
            NetworkControlRequest.state == "applying",
            NetworkControlRequest.updated_at < now - STALE_APPLYING,
        )
        .with_for_update(skip_locked=True)
        .limit(BATCH)
    ).all()
    for control in stale:
        control.result = {**(control.result or {}), "error_code": "interrupted"}
        _move(
            session,
            control,
            "unknown",
            "interrupted",
            "El servidor se detuvo durante la llamada al firewall: compruébalo en el firewall",
            now,
        )
        counts["recovered"] += 1
    session.commit()
    # 2. Caducidad: se pide la reversión de lo aplicado o en duda que ya venció.
    due = session.scalars(
        select(NetworkControlRequest)
        .where(
            *base,
            NetworkControlRequest.execution_mode == "managed",
            or_(
                NetworkControlRequest.state == "applied",
                (NetworkControlRequest.state == "unknown")
                & NetworkControlRequest.revert_requested_at.is_(None),
            ),
            NetworkControlRequest.active_until.is_not(None),
            NetworkControlRequest.active_until <= now,
        )
        .with_for_update(skip_locked=True)
        .limit(BATCH)
    ).all()
    for control in due:
        control.revert_requested_at = now
        control.reverted_by = "system"
        control.revert_reason = "expired"
        _move(session, control, "reverting", "expiring", "Caducado: se retira del firewall", now)
        counts["expired"] += 1
    session.commit()
    # 3. Envíos pendientes y 4. reversiones pedidas (por una persona o por caducidad). Cada
    # control se bloquea y se procesa por separado: _apply confirma a mitad de camino.
    for state, step, key in (("queued", _apply, "applied"), ("reverting", _revert, "reverted")):
        ids = session.scalars(
            select(NetworkControlRequest.id)
            .where(*base, NetworkControlRequest.state == state)
            .order_by(NetworkControlRequest.id)
            .limit(BATCH)
        ).all()
        for control_id in ids:
            row = session.scalar(
                select(NetworkControlRequest)
                .where(NetworkControlRequest.id == control_id, NetworkControlRequest.state == state)
                .with_for_update(skip_locked=True)
            )
            if row is None:
                continue
            step(session, settings, row, now)
            session.commit()
            counts[key] += 1
    return counts
