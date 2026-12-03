"""Ejecutor de controles de red en el equipo (Fase 7G.3, docs/fase-7g-endpoint-controls.md).

Reutiliza el Response Engine: el control aprobado se convierte en una ejecución de las
acciones `netcontrol_apply` / `netcontrol_revert`, que encolan un comando de agente con TTL,
lease y entrega única. Esas acciones solo se pueden lanzar desde aquí (su precheck exige el
control de origen), nunca como una ejecución suelta de Response.

El comando lleva un sobre firmado (app/netresponse/signing.py). El agente no lo interpreta:
se lo pasa al helper privilegiado `sentra-netcontrol`, que comprueba firma, caducidad,
anti-replay, su política local y sus propias direcciones protegidas antes de tocar nada, y
verifica leyendo la regla de vuelta.

Reglas al recibir resultados y heartbeats:
- `applied` solo si el helper confirma la regla leída de vuelta para ESTE control y ESTE sobre;
- un resultado que no corresponde al sobre enviado (otro nonce, otra regla) se ignora;
- sin resultado (comando caducado tras entregarse, plazo vencido) o con verificación dudosa:
  `unknown` y alerta, nunca `applied` ni `reverted`;
- una regla que desaparece antes de su caducidad: `unknown` y alerta; tras su caducidad:
  `reverted` (la retiró el propio equipo, que es lo esperado);
- las reglas que el equipo informa y no corresponden a un control vivo se avisan, y nunca se
  borra nada que no se pueda demostrar que es de Sentra (el helper solo gestiona las suyas).
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import permissions_for
from app.models.asset import Asset
from app.models.case_operations import NetworkControlRequest
from app.models.incident import Incident
from app.models.response import TERMINAL_EXECUTION_STATUSES, AgentCommand, ResponseExecution
from app.models.user import User
from app.netresponse import dispatch, signing
from app.response.results import clean_text
from app.services.audit_service import Actor

logger = logging.getLogger(__name__)

NETCONTROL_COMMANDS = frozenset({"netcontrol_apply", "netcontrol_revert"})
SYSTEM = Actor("system")
# El helper revierte con su propio reloj: un heartbeat justo en la caducidad no es discrepancia.
EXPIRY_GRACE = timedelta(minutes=2)
# 7G.5: tras la caducidad, el heartbeat debería confirmar que la regla ya no está. Si pasa este
# margen sin confirmación (agente apagado, helper parado), el control deja de mostrarse como
# aplicado: unknown y alerta, nunca "retirado" por suposición.
EXPIRY_UNCONFIRMED = timedelta(minutes=30)
_METHODS = frozenset({"windows_firewall", "nftables"})
# Errores que garantizan que el helper no llegó a tocar nada (el agente o el helper lo
# rechazaron antes de aplicar). Cualquier otro error deja la duda: unknown.
_CLEAN_FAILURES = frozenset(
    {
        "helper_absent",
        "helper_disabled",
        "helper_busy",
        "invalid_params",
        "invalid_envelope",
        "bad_signature",
        "unknown_key",
        "envelope_expired",
        "replayed",
        "agent_mismatch",
        "protected_address",
        "duration_exceeds_policy",
        "too_many_rules",
        "not_supported",
        "policy_invalid",
        "firewall_disabled",
        "nftables_unavailable",
        "unknown_command",
    }
)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _code(value: Any) -> str | None:
    return clean_text(value, 64) if isinstance(value, str) and value else None


def _alert(
    session: Session, asset: Asset | None, message: str, now: datetime, **details: Any
) -> None:
    if asset is None:
        return
    from app.core.config import get_settings
    from app.models.alert import AlertRule, AlertSeverity
    from app.services.alert_service import AlertService, AlertThresholds

    AlertService(session, AlertThresholds.from_settings(get_settings())).raise_alert(
        asset, AlertRule.NETWORK_CONTROL_STATE, AlertSeverity.CRITICAL, message, now, details
    )


def _move(
    session: Session,
    control: NetworkControlRequest,
    target: str,
    kind: str,
    summary: str,
    now: datetime,
    *,
    actor: Actor = SYSTEM,
    details: dict[str, Any] | None = None,
    execution_id: int | None = None,
) -> None:
    from app.services.network_response_service import move

    move(
        session,
        control,
        target,
        kind,
        summary,
        actor=actor,
        details=details,
        execution_id=execution_id,
        now=now,
    )


def _event(
    session: Session,
    control: NetworkControlRequest,
    kind: str,
    summary: str,
    now: datetime,
    details: dict[str, Any] | None = None,
    execution_id: int | None = None,
) -> None:
    from app.services.network_response_service import record_event

    record_event(
        session,
        control,
        kind,
        summary,
        actor=SYSTEM,
        details=details,
        execution_id=execution_id,
        now=now,
    )


def to_unknown(
    session: Session,
    control: NetworkControlRequest,
    asset: Asset | None,
    now: datetime,
    code: str,
    summary: str,
    execution_id: int | None = None,
) -> None:
    """Servidor y equipo no coinciden o falta la confirmación: unknown y alerta crítica."""
    if control.state == "unknown":
        return
    control.result = {**(control.result or {}), "error_code": code}
    _move(
        session,
        control,
        "unknown",
        "unknown",
        summary,
        now,
        details={"code": code},
        execution_id=execution_id,
    )
    _alert(
        session,
        asset,
        "Un control de red del equipo no coincide con Sentra: revisa el equipo",
        now,
        control_id=str(control.public_id),
        error_code=code,
    )


# --- Despacho ------------------------------------------------------------------------------


class EndpointAgentHandler:
    """Manejador del ejecutor `endpoint_agent` (registrado en app.netresponse.dispatch)."""

    def send(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        self._execute(session, settings, control, actor, now, "block")

    def revert(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
    ) -> None:
        self._execute(session, settings, control, actor, now, "unblock")

    def _execute(
        self,
        session: Session,
        settings: Settings,
        control: NetworkControlRequest,
        actor: Actor,
        now: datetime,
        op: str,
    ) -> None:
        from app.core.exceptions import SentraError
        from app.schemas.response import ExecutionRequest
        from app.services.response_service import Operator, ResponseService

        asset = session.get(Asset, control.asset_id) if control.asset_id else None
        if asset is None or asset.agent_id is None:
            self._fail(
                session, control, now, op, "asset_unavailable", "El activo ya no tiene agente"
            )
            return
        if control.executor_agent_id is not None and asset.agent_id != control.executor_agent_id:
            # El activo cambió de agente desde la aprobación: lo aprobado ya no aplica.
            self._fail(session, control, now, op, "agent_changed", "El agente del equipo cambió")
            return
        user = session.get(User, actor.user_id) if actor.user_id else None
        if user is None:
            self._fail(session, control, now, op, "operator_missing", "Sin usuario que despache")
            return
        try:
            keyring = signing.load_signing_keyring(settings)
        except signing.SigningUnavailableError as exc:
            logger.error("netcontrol signing unavailable", extra={"error": str(exc)})
            self._fail(
                session,
                control,
                now,
                op,
                "signing_unavailable",
                "No hay clave de firma de controles de red en el servidor",
            )
            return
        expires: datetime | None
        if op == "block":
            expires = now + timedelta(minutes=control.duration_minutes or 1)
            control.active_until = expires
        else:
            expires = control.active_until
        ttl = settings.response_command_ttl_minutes * 60 + settings.response_command_lease_seconds
        envelope = signing.build_envelope(
            op=op,
            rule_id=control.public_id,
            agent_id=asset.agent_id,
            asset_id=asset.public_id,
            control_type=control.control_type,
            target=control.target or {},
            direction=control.direction,
            expires_at=expires,
            dry_run=control.execution_mode == "dry_run",
            now=now,
            ttl_seconds=ttl,
            kid=keyring.active_kid,
        )
        signed = signing.sign_for_agent(keyring, envelope)
        incident = session.get(Incident, control.incident_id)
        request = ExecutionRequest(
            action_id="netcontrol_apply" if op == "block" else "netcontrol_revert",
            target_type="asset",
            target_id=asset.public_id,
            parameters=signed.as_params(),
            incident_id=incident.public_id if incident is not None else None,
            confirm=True,
            reason=f"Control de red {control.public_id}",
        )
        operator = Operator(user, actor, permissions_for(user.role))
        control_id = control.id
        try:
            out = ResponseService(session, settings).execute(operator, request, netcontrol=control)
        except SentraError as exc:
            # La política de Response bloqueó la ejecución (agente sin conexión, capacidad
            # retirada, Response desactivado...). Nada llegó al equipo: fallo limpio.
            session.rollback()
            reloaded = session.get(NetworkControlRequest, control_id, populate_existing=True)
            if reloaded is None:  # pragma: no cover - nunca se borran
                raise
            blockers = [d.get("code") for d in (exc.details or []) if isinstance(d, dict)]
            code = next((str(b) for b in blockers if b), exc.code)
            self._fail(session, reloaded, now, op, code, "La política de Response lo bloqueó")
            return
        execution = session.scalar(
            select(ResponseExecution).where(ResponseExecution.public_id == out.execution_id)
        )
        control = session.get(NetworkControlRequest, control_id, populate_existing=True) or control
        if execution is not None:
            if op == "block":
                control.apply_execution_id = execution.id
            else:
                control.revert_execution_id = execution.id
        _event(
            session,
            control,
            "dispatched" if op == "block" else "revert_dispatched",
            "Orden firmada encolada para el agente del equipo",
            now,
            details={"nonce": signed.nonce, "kid": keyring.active_kid, "op": op},
            execution_id=execution.id if execution is not None else None,
        )

    @staticmethod
    def _fail(
        session: Session,
        control: NetworkControlRequest,
        now: datetime,
        op: str,
        code: str,
        summary: str,
    ) -> None:
        control.result = {**(control.result or {}), "error_code": code}
        if op == "block":
            _move(
                session,
                control,
                "failed",
                "failed",
                f"No enviado: {summary}",
                now,
                details={"code": code},
            )
        else:
            asset = session.get(Asset, control.asset_id) if control.asset_id else None
            _move(
                session,
                control,
                "revert_failed",
                "revert_failed",
                f"Reversión no enviada: {summary}",
                now,
                details={"code": code},
            )
            _alert(
                session,
                asset,
                "No se pudo pedir la reversión de un control de red",
                now,
                control_id=str(control.public_id),
                error_code=code,
            )


def register() -> None:
    dispatch.register("endpoint_agent", EndpointAgentHandler())


# --- Resultado del comando -----------------------------------------------------------------


def _info(body: Any) -> dict[str, Any]:
    data = body.data if isinstance(body.data, dict) else {}
    raw = data.get("netcontrol")
    return raw if isinstance(raw, dict) else {}


def _verification(info: dict[str, Any], now: datetime) -> dict[str, Any]:
    rules = info.get("rules")
    method = info.get("method")
    return {
        "verified": info.get("verified") is True,
        "method": method if method in _METHODS else None,
        "rules": [clean_text(r, 96) for r in rules[:8] if isinstance(r, str)]
        if isinstance(rules, list)
        else [],
        "helper_expires_at": info.get("expires_at")
        if isinstance(info.get("expires_at"), str)
        else None,
        "checked_at": now.isoformat(),
    }


def apply_netcontrol_result(
    session: Session, execution: ResponseExecution, command: AgentCommand, body: Any, now: datetime
) -> None:
    """Resultado de netcontrol_apply / netcontrol_revert devuelto por el agente."""
    control = session.scalar(
        select(NetworkControlRequest)
        .where(
            or_(
                NetworkControlRequest.apply_execution_id == execution.id,
                NetworkControlRequest.revert_execution_id == execution.id,
            )
        )
        .with_for_update()
    )
    if control is None:
        return
    asset = session.get(Asset, control.asset_id) if control.asset_id else None
    info = _info(body)
    envelope = (command.params or {}).get("envelope") or {}
    # El resultado debe corresponder exactamente a lo enviado: misma regla y mismo sobre.
    if info.get("rule_id") != str(control.public_id) or info.get("nonce") != envelope.get("nonce"):
        if body.status == "succeeded":
            to_unknown(
                session,
                control,
                asset,
                now,
                "result_mismatch",
                "El equipo respondió con datos de otra orden",
                execution.id,
            )
        else:
            _settle_failure(
                session,
                control,
                asset,
                now,
                _code(body.error_code) or "agent_failed",
                execution.id,
                command.command_type,
            )
        return
    outcome = info.get("outcome")
    code = _code(body.error_code) or _code(info.get("error_code"))
    succeeded = body.status == "succeeded"
    if command.command_type == "netcontrol_apply":
        if control.state not in ("queued", "applying", "verifying", "unknown"):
            # Ya se pidió revertir o el control terminó: el resultado tardío queda en el
            # historial, pero no reabre nada.
            _event(
                session,
                control,
                "late_result",
                "Resultado tardío del equipo (sin efecto)",
                now,
                details={"outcome": str(outcome)[:24]},
                execution_id=execution.id,
            )
            return
        if control.state == "queued":
            _move(
                session,
                control,
                "applying",
                "applying",
                "El equipo procesó la orden",
                now,
                execution_id=execution.id,
            )
        if envelope.get("dry_run") is True:
            if succeeded and outcome == "simulated":
                control.verification = _verification(info, now)
                control.result = {"outcome": "simulated", "applied": False}
                _move(
                    session,
                    control,
                    "simulated",
                    "simulated",
                    "Simulación correcta: el equipo validó todo y no cambió nada",
                    now,
                    execution_id=execution.id,
                )
                return
            if succeeded or outcome == "applied":
                # Una simulación nunca puede acabar "aplicada": si el equipo dice otra cosa,
                # no se sabe qué hizo y se trata como discrepancia.
                to_unknown(
                    session,
                    control,
                    asset,
                    now,
                    "dry_run_mismatch",
                    "El equipo respondió a una simulación como si hubiera aplicado algo",
                    execution.id,
                )
                return
        if succeeded and outcome == "applied" and info.get("verified") is True:
            control.verification = _verification(info, now)
            control.verified_at = now
            helper_expiry = _parse_time(info.get("expires_at"))
            if helper_expiry is not None:
                control.active_until = helper_expiry
            control.result = {"outcome": "applied", "applied": True}
            if control.state == "applying":
                _move(
                    session,
                    control,
                    "verifying",
                    "verifying",
                    "Regla aplicada; verificando lectura de vuelta",
                    now,
                    execution_id=execution.id,
                )
            _move(
                session,
                control,
                "applied",
                "applied",
                "Regla verificada en el equipo (leída de vuelta por el helper)",
                now,
                execution_id=execution.id,
            )
            return
        if succeeded or outcome == "applied":
            # Aplicado sin verificación positiva: ni aplicado ni limpio.
            control.verification = _verification(info, now)
            to_unknown(
                session,
                control,
                asset,
                now,
                code or "verification_failed",
                "La regla no se pudo verificar en el equipo",
                execution.id,
            )
            return
        _settle_failure(
            session,
            control,
            asset,
            now,
            code or "agent_failed",
            execution.id,
            command.command_type,
            residual=info.get("residual_possible") is True,
        )
        return
    # netcontrol_revert
    if control.state not in ("reverting", "unknown", "revert_failed"):
        _event(
            session,
            control,
            "late_result",
            "Resultado tardío de reversión (sin efecto)",
            now,
            execution_id=execution.id,
        )
        return
    if succeeded and outcome in ("removed", "absent"):
        if control.state == "unknown":
            _move(
                session,
                control,
                "reverting",
                "reverting",
                "Reversión confirmada",
                now,
                execution_id=execution.id,
            )
        control.reverted_at = now
        control.result = {"outcome": "reverted", "applied": False}
        _move(
            session,
            control,
            "reverted",
            "reverted",
            "Regla retirada y comprobada su ausencia en el equipo",
            now,
            execution_id=execution.id,
        )
        _resolve_if_clean(session, asset, now)
        return
    _settle_failure(
        session, control, asset, now, code or "revert_failed", execution.id, command.command_type
    )


def _settle_failure(
    session: Session,
    control: NetworkControlRequest,
    asset: Asset | None,
    now: datetime,
    code: str,
    execution_id: int | None,
    command_type: str,
    residual: bool = False,
) -> None:
    if command_type == "netcontrol_revert":
        if control.state in ("reverting", "unknown"):
            if control.state == "unknown":
                _move(
                    session,
                    control,
                    "reverting",
                    "reverting",
                    "Reversión intentada",
                    now,
                    execution_id=execution_id,
                )
            control.result = {**(control.result or {}), "error_code": code}
            _move(
                session,
                control,
                "revert_failed",
                "revert_failed",
                f"La reversión falló en el equipo ({code})",
                now,
                details={"code": code},
                execution_id=execution_id,
            )
            _alert(
                session,
                asset,
                "La reversión de un control de red falló",
                now,
                control_id=str(control.public_id),
                error_code=code,
            )
        return
    if control.state not in ("queued", "applying", "verifying"):
        return
    if code in _CLEAN_FAILURES and not residual:
        control.result = {"outcome": "failed", "applied": False, "error_code": code}
        _move(
            session,
            control,
            "failed",
            "failed",
            f"El equipo rechazó o no pudo aplicar la orden ({code})",
            now,
            details={"code": code},
            execution_id=execution_id,
        )
        return
    to_unknown(
        session, control, asset, now, code, f"Resultado dudoso del equipo ({code})", execution_id
    )


def _resolve_if_clean(session: Session, asset: Asset | None, now: datetime) -> None:
    """Cierra la alerta del activo cuando ya no quedan controles en duda."""
    if asset is None:
        return
    doubtful = session.scalar(
        select(NetworkControlRequest.id).where(
            NetworkControlRequest.asset_id == asset.id,
            NetworkControlRequest.contract_version == 2,
            NetworkControlRequest.executor_kind == "endpoint_agent",
            NetworkControlRequest.state.in_(("unknown", "revert_failed")),
        )
    )
    if doubtful is not None:
        return
    from app.core.config import get_settings
    from app.models.alert import AlertRule
    from app.services.alert_service import AlertService, AlertThresholds

    AlertService(session, AlertThresholds.from_settings(get_settings())).resolve_rule(
        asset, AlertRule.NETWORK_CONTROL_STATE, now
    )


# --- Heartbeat: conciliación con lo que hay de verdad en el equipo -------------------------------


def reconcile_report(session: Session, asset: Asset, report: dict[str, Any], now: datetime) -> None:
    """Concilia las reglas que el helper informa con los controles vivos del activo."""
    asset.netcontrol_status = report
    asset.netcontrol_status_at = now
    if report.get("helper") not in ("ready", "disabled"):
        # Sin helper legible no hay estado fiable: no se mueve nada por suposición.
        return
    raw_rules = report.get("rules")
    rules = {
        str(r.get("rule_id")): r
        for r in (raw_rules if isinstance(raw_rules, list) else [])
        if isinstance(r, dict) and r.get("rule_id")
    }
    controls = session.scalars(
        select(NetworkControlRequest)
        .where(
            NetworkControlRequest.asset_id == asset.id,
            NetworkControlRequest.contract_version == 2,
            NetworkControlRequest.executor_kind == "endpoint_agent",
            NetworkControlRequest.execution_mode == "managed",
            NetworkControlRequest.state.in_(("applied", "unknown", "reverting", "revert_failed")),
        )
        .with_for_update(skip_locked=True)
    ).all()
    known = {str(c.public_id) for c in controls}
    for control in controls:
        rule = rules.get(str(control.public_id))
        active = rule is not None and rule.get("state") == "active"
        expired = control.active_until is not None and now >= control.active_until - EXPIRY_GRACE
        if active and rule is not None and rule.get("verified") is True:
            if control.state == "unknown" and control.revert_requested_at is None:
                control.verified_at = now
                _move(
                    session,
                    control,
                    "applied",
                    "reconciled",
                    "Conciliado: el equipo confirma la regla leída de vuelta",
                    now,
                )
                _resolve_if_clean(session, asset, now)
            continue
        if active:
            continue
        # La regla ya no está en el equipo.
        if control.state in ("reverting", "revert_failed") or (
            control.state == "unknown" and control.revert_requested_at is not None
        ):
            if control.state in ("unknown", "revert_failed"):
                _move(session, control, "reverting", "reverting", "Conciliado tras reversión", now)
            control.reverted_at = control.reverted_at or now
            _move(
                session,
                control,
                "reverted",
                "reverted",
                "Conciliado: la regla ya no está en el equipo",
                now,
            )
        elif expired:
            control.reverted_at = control.reverted_at or now
            control.reverted_by = control.reverted_by or "system"
            control.revert_reason = control.revert_reason or "expired"
            _move(session, control, "reverting", "expiring", "Caducada en el equipo", now)
            summary = (
                "Caducada y retirada por el propio equipo"
                if control.verified_at is not None
                else "Caducada: el equipo no tiene la regla (nunca se confirmó aplicada)"
            )
            _move(session, control, "reverted", "expired_on_device", summary, now)
        elif control.state == "applied":
            reason = str(rule.get("state")) if rule is not None else "missing"
            to_unknown(
                session,
                control,
                asset,
                now,
                "rule_missing",
                f"La regla desapareció del equipo antes de caducar ({reason[:24]})",
            )
    orphans = [
        rid for rid, rule in rules.items() if rid not in known and rule.get("state") == "active"
    ]
    if orphans:
        # Reglas del helper que no corresponden a ningún control vivo (base restaurada,
        # control cerrado a mano...). Nunca se borran desde aquí: el helper las retira al
        # caducar; se avisa para que una persona lo revise.
        orphan_ids = {_uuid(o) for o in orphans[:32]} - {None}
        closed = session.scalars(
            select(NetworkControlRequest).where(NetworkControlRequest.public_id.in_(orphan_ids))
        ).all()
        for control in closed:
            _event(
                session,
                control,
                "orphan_rule",
                "El equipo aún tiene una regla de este control ya cerrado",
                now,
            )
        _alert(
            session,
            asset,
            "El equipo tiene reglas de red de Sentra sin control vivo",
            now,
            orphans=",".join(orphans[:8]),
        )
    elif not controls:
        _resolve_if_clean(session, asset, now)


def _uuid(value: str) -> UUID | None:
    try:
        return UUID(value)
    except ValueError:
        return None


# --- Barrido: comandos que terminaron sin resultado ------------------------------------------


def sweep(session: Session, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(UTC)
    counts = {"failed": 0, "unknown": 0}
    rows = session.scalars(
        select(NetworkControlRequest)
        .where(
            NetworkControlRequest.contract_version == 2,
            NetworkControlRequest.executor_kind == "endpoint_agent",
            NetworkControlRequest.state.in_(("queued", "applying", "verifying", "reverting")),
        )
        .with_for_update(skip_locked=True)
        .limit(200)
    ).all()
    for control in rows:
        reverting = control.state == "reverting"
        execution_id = control.revert_execution_id if reverting else control.apply_execution_id
        execution = session.get(ResponseExecution, execution_id) if execution_id else None
        if execution is None:
            continue
        if execution.status not in TERMINAL_EXECUTION_STATUSES or execution.status == "succeeded":
            continue
        asset = session.get(Asset, control.asset_id) if control.asset_id else None
        delivered = bool(
            session.scalar(
                select(AgentCommand.id).where(
                    AgentCommand.execution_id == execution.id, AgentCommand.delivery_count > 0
                )
            )
        )
        if not delivered and not reverting:
            # Nunca llegó al equipo: no se aplicó nada.
            control.result = {"outcome": "failed", "applied": False, "error_code": "not_delivered"}
            _move(
                session,
                control,
                "failed",
                "failed",
                "La orden caducó sin llegar al equipo",
                now,
                execution_id=execution.id,
            )
            counts["failed"] += 1
        elif not delivered:
            control.result = {**(control.result or {}), "error_code": "revert_not_delivered"}
            _move(
                session,
                control,
                "revert_failed",
                "revert_failed",
                "La reversión caducó sin llegar al equipo (el helper la retira al caducar)",
                now,
                execution_id=execution.id,
            )
            _alert(
                session,
                asset,
                "La reversión de un control de red no llegó al equipo",
                now,
                control_id=str(control.public_id),
            )
            counts["failed"] += 1
        else:
            to_unknown(
                session,
                control,
                asset,
                now,
                "no_result",
                "El equipo recibió la orden pero no informó del resultado",
                execution.id,
            )
            counts["unknown"] += 1
    overdue = session.scalars(
        select(NetworkControlRequest)
        .where(
            NetworkControlRequest.contract_version == 2,
            NetworkControlRequest.executor_kind == "endpoint_agent",
            NetworkControlRequest.state == "applied",
            NetworkControlRequest.active_until.is_not(None),
            NetworkControlRequest.active_until < now - EXPIRY_UNCONFIRMED,
        )
        .with_for_update(skip_locked=True)
        .limit(200)
    ).all()
    for control in overdue:
        asset = session.get(Asset, control.asset_id) if control.asset_id else None
        to_unknown(
            session,
            control,
            asset,
            now,
            "expiry_unconfirmed",
            "Caducado sin que el equipo confirme la retirada de la regla",
        )
        counts["unknown"] += 1
    session.commit()
    return counts
