"""Adaptadores perimetrales: alta, credencial, prueba y habilitación (Fase 7G.4).

Todo exige `network_adapters:manage` (admin) y queda auditado. Reglas:

- Ningún adaptador nace habilitado. Para habilitarlo hace falta credencial, una prueba de
  conexión correcta y que el site no tenga ya otro habilitado.
- La credencial se cifra en el acto con NETWORK_ADAPTER_KEY_FILE (AES-256-GCM, AAD ligado al
  adaptador y su site) y nunca se devuelve, ni en la API ni en la auditoría ni en los logs.
  Cambiarla (rotación) deja el adaptador sin probar hasta la siguiente prueba correcta.
- El destino (URL y tabla) no se puede cambiar mientras haya controles vivos que lo usan: lo
  aprobado se refería a ESE firewall y ESA tabla.
- La URL se comprueba contra NETWORK_ADAPTER_ALLOWED_HOSTS al guardar y en cada conexión.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    SecretStoreUnavailableError,
    SentraError,
)
from app.core.permissions import Permission
from app.models.case_operations import NetworkControlRequest
from app.models.network_response import NetworkAdapter
from app.models.site import Site
from app.netresponse import adapters, perimeter
from app.netresponse.adapters import AdapterError
from app.netresponse.adapters.http import check_base_url, check_ca_pem
from app.netresponse.states import TERMINAL_STATES
from app.response.results import clean_text
from app.schemas.network_response import (
    AdapterAction,
    AdapterCreate,
    AdapterCredential,
    AdapterKindRead,
    AdapterList,
    AdapterRead,
    AdapterUpdate,
)
from app.services import audit_service
from app.services.network_response_service import NetOperator


class AdapterValidationError(SentraError):
    status_code = 422
    code = "network_adapter_invalid"


class AdapterConflictError(ConflictError):
    code = "network_adapter_conflict"


class AdapterInUseError(ConflictError):
    code = "network_adapter_in_use"


class AdapterNotReadyError(ConflictError):
    code = "network_adapter_not_ready"


class AdapterKeyUnavailableError(SecretStoreUnavailableError):
    code = "network_adapter_key_unavailable"


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class NetworkAdapterService:
    session: Session
    settings: Settings
    op: NetOperator

    def _require(self) -> None:
        if not self.op.has(Permission.NETWORK_ADAPTERS_MANAGE):
            from app.core.exceptions import PermissionDeniedError

            raise PermissionDeniedError("network_adapters:manage is required")

    def _audit(self, action: str, adapter: NetworkAdapter, **details: object) -> None:
        audit_service.record(
            self.session,
            self.op.actor,
            action,
            audit_service.SUCCESS,
            "network_adapter",
            adapter.public_id,
            details={k: v for k, v in details.items() if v is not None} or None,
            commit=False,
        )

    def _get(self, public_id: UUID, version: int | None = None) -> NetworkAdapter:
        adapter = self.session.scalar(
            select(NetworkAdapter).where(NetworkAdapter.public_id == public_id).with_for_update()
        )
        if adapter is None:
            raise NotFoundError("Network adapter not found")
        if version is not None and adapter.version != version:
            raise AdapterConflictError(
                "The adapter changed; reload it", details=[{"version": adapter.version}]
            )
        return adapter

    def _check_destination(self, base_url: str, ca_pem: str | None) -> None:
        try:
            check_base_url(base_url, perimeter.allowlist(self.settings))
            if ca_pem:
                check_ca_pem(ca_pem)
        except AdapterError as exc:
            raise AdapterValidationError(
                exc.message, details=[{"code": exc.code, "message": exc.message}]
            ) from None
        except perimeter.AdapterUnavailableError as exc:
            raise AdapterValidationError(
                "NETWORK_ADAPTER_ALLOWED_HOSTS is invalid", details=[{"code": exc.code}]
            ) from None

    def _live_controls(self, adapter: NetworkAdapter) -> int:
        return int(
            self.session.scalar(
                select(func.count(NetworkControlRequest.id)).where(
                    NetworkControlRequest.adapter_id == adapter.id,
                    NetworkControlRequest.state.not_in(tuple(TERMINAL_STATES)),
                )
            )
            or 0
        )

    def _touch(self, adapter: NetworkAdapter, now: datetime) -> None:
        adapter.updated_at = now
        adapter.version += 1

    # --- Lectura -------------------------------------------------------------------------

    def read(self, adapter: NetworkAdapter) -> AdapterRead:
        site = self.session.get(Site, adapter.site_id)
        info = adapters.kind_info(adapter.kind)
        return AdapterRead(
            id=adapter.public_id,
            site_id=site.public_id if site else UUID(int=0),
            site_name=site.name if site else "",
            kind=adapter.kind,
            support=info.support if info else "unsupported",
            name=adapter.name,
            base_url=adapter.base_url,
            table_name=adapter.table_name,
            has_ca=bool(adapter.ca_pem),
            has_credential=bool(adapter.secret_blob),
            credential_key_id=adapter.secret_key_id,
            credential_set_at=adapter.secret_set_at,
            enabled=adapter.enabled,
            health=adapter.health,
            health_code=adapter.health_code,
            health_checked_at=adapter.health_checked_at,
            enabled_by=adapter.enabled_by,
            enabled_at=adapter.enabled_at,
            created_by=adapter.created_by,
            created_at=adapter.created_at,
            updated_at=adapter.updated_at,
            version=adapter.version,
            live_controls=self._live_controls(adapter),
        )

    def list(self) -> AdapterList:
        self._require()
        rows = self.session.scalars(select(NetworkAdapter).order_by(NetworkAdapter.id)).all()
        return AdapterList(
            items=[self.read(r) for r in rows],
            kinds=[
                AdapterKindRead(
                    kind=k.kind,
                    name=k.name,
                    support=k.support,
                    detail=k.detail,
                    can_verify=k.can_verify,
                )
                for k in adapters.KINDS
            ],
        )

    def get(self, public_id: UUID) -> AdapterRead:
        self._require()
        return self.read(self._get(public_id))

    # --- Cambios -------------------------------------------------------------------------

    def create(self, body: AdapterCreate) -> NetworkAdapter:
        self._require()
        if body.kind not in adapters.IMPLEMENTED:
            raise AdapterValidationError("This adapter kind is not supported")
        site = self.session.scalar(select(Site).where(Site.public_id == body.site_id))
        if site is None:
            raise NotFoundError("Site not found")
        ca_pem = body.ca_pem.strip() if body.ca_pem else None
        self._check_destination(body.base_url, ca_pem)
        now = _now()
        adapter = NetworkAdapter(
            site_id=site.id,
            kind=body.kind,
            name=clean_text(body.name, 128),
            base_url=body.base_url.rstrip("/"),
            table_name=body.table_name,
            ca_pem=ca_pem,
            enabled=False,
            health="untested",
            created_by_user_id=self.op.user.id,
            created_by=self.op.actor.name[:64],
            created_at=now,
            updated_at=now,
            version=1,
        )
        self.session.add(adapter)
        self.session.flush()
        self._audit("network_adapter_created", adapter, kind=adapter.kind, site=str(site.public_id))
        self.session.commit()
        return adapter

    def update(self, public_id: UUID, body: AdapterUpdate) -> NetworkAdapter:
        self._require()
        adapter = self._get(public_id, body.version)
        destination = (
            (body.base_url is not None and body.base_url.rstrip("/") != adapter.base_url)
            or (body.table_name is not None and body.table_name != adapter.table_name)
            or body.ca_pem is not None
            or body.clear_ca
        )
        if destination and self._live_controls(adapter):
            raise AdapterInUseError(
                "Live network controls use this adapter; revert them before changing it"
            )
        base_url = body.base_url.rstrip("/") if body.base_url is not None else adapter.base_url
        ca_pem = None if body.clear_ca else (body.ca_pem.strip() if body.ca_pem else adapter.ca_pem)
        if destination:
            self._check_destination(base_url, ca_pem)
            adapter.base_url = base_url
            adapter.table_name = body.table_name or adapter.table_name
            adapter.ca_pem = ca_pem
            # Otro destino: hay que volver a probarlo y habilitarlo.
            adapter.enabled = False
            adapter.health = "untested"
            adapter.health_code = None
        if body.name is not None:
            adapter.name = clean_text(body.name, 128)
        self._touch(adapter, _now())
        self._audit("network_adapter_changed", adapter, destination_changed=destination)
        self.session.commit()
        return adapter

    def set_credential(self, public_id: UUID, body: AdapterCredential) -> NetworkAdapter:
        self._require()
        adapter = self._get(public_id, body.version)
        site = self.session.get(Site, adapter.site_id)
        if site is None:  # pragma: no cover - CASCADE
            raise NotFoundError("Site not found")
        try:
            box = perimeter.adapter_box(self.settings)
        except perimeter.AdapterUnavailableError:
            raise AdapterKeyUnavailableError(
                "NETWORK_ADAPTER_KEY_FILE is not configured or not usable"
            ) from None
        now = _now()
        rotated = adapter.secret_blob is not None
        adapter.secret_blob, adapter.secret_key_id = box.encrypt(
            {"key": body.key, "secret": body.secret}, perimeter.secret_context(adapter, site)
        )
        adapter.secret_set_at = now
        # Credencial nueva: sin probar hasta la siguiente prueba correcta.
        adapter.health = "untested"
        adapter.health_code = None
        self._touch(adapter, now)
        # Solo el hecho y la clave usada; nunca el valor.
        self._audit("network_adapter_credential_set", adapter, rotated=rotated)
        self.session.commit()
        return adapter

    def test(self, public_id: UUID, body: AdapterAction) -> NetworkAdapter:
        """Prueba de conexión REAL (solo lectura en el firewall)."""
        self._require()
        adapter = self._get(public_id, body.version)
        now = _now()
        code: str | None = None
        try:
            perimeter.build_adapter(self.session, self.settings, adapter).test()
        except perimeter.AdapterUnavailableError as exc:
            code = exc.code
        except AdapterError as exc:
            code = exc.code
        adapter.health = "healthy" if code is None else "error"
        adapter.health_code = code
        adapter.health_checked_at = now
        self._touch(adapter, now)
        self._audit("network_adapter_tested", adapter, health=adapter.health, code=code)
        self.session.commit()
        return adapter

    def enable(self, public_id: UUID, body: AdapterAction) -> NetworkAdapter:
        self._require()
        adapter = self._get(public_id, body.version)
        ok, reason, detail = perimeter.usable(self.settings, adapter)
        if not ok:
            raise AdapterNotReadyError(detail, details=[{"code": reason or "not_ready"}])
        now = _now()
        adapter.enabled = True
        adapter.enabled_by_user_id = self.op.user.id
        adapter.enabled_by = self.op.actor.name[:64]
        adapter.enabled_at = now
        self._touch(adapter, now)
        try:
            with self.session.begin_nested():
                self.session.flush()
        except IntegrityError:
            raise AdapterConflictError(
                "This site already has an enabled adapter; disable it first"
            ) from None
        self._audit("network_adapter_enabled", adapter)
        self.session.commit()
        return adapter

    def disable(self, public_id: UUID, body: AdapterAction) -> NetworkAdapter:
        """Deshabilitar no toca el firewall: lo ya añadido sigue ahí hasta revertirlo."""
        self._require()
        adapter = self._get(public_id, body.version)
        adapter.enabled = False
        self._touch(adapter, _now())
        self._audit("network_adapter_disabled", adapter, live_controls=self._live_controls(adapter))
        self.session.commit()
        return adapter


def rekey_all(session: Session, settings: Settings) -> dict[str, int]:
    """Re-cifra las credenciales con la clave activa (tras network-adapter-keygen --add)."""
    try:
        box = perimeter.adapter_box(settings)
    except perimeter.AdapterUnavailableError as exc:
        raise AdapterKeyUnavailableError(str(exc)) from None
    from app.core.secret_box import SecretDecryptError

    counts = {"rekeyed": 0, "already_current": 0, "unreadable": 0}
    rows = session.scalars(
        select(NetworkAdapter).where(NetworkAdapter.secret_blob.is_not(None)).with_for_update()
    ).all()
    for row in rows:
        site = session.get(Site, row.site_id)
        if site is None or row.secret_blob is None:  # pragma: no cover
            continue
        if row.secret_key_id == box.active_kid:
            counts["already_current"] += 1
            continue
        context = perimeter.secret_context(row, site)
        try:
            values = box.decrypt(row.secret_blob, context)
        except SecretDecryptError:
            counts["unreadable"] += 1
            continue
        blob, kid = box.encrypt(values, context)
        if box.decrypt(blob, context) != values:  # pragma: no cover - defensa
            counts["unreadable"] += 1
            continue
        row.secret_blob, row.secret_key_id = blob, kid
        counts["rekeyed"] += 1
    session.commit()
    return counts
