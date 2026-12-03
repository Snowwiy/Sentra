"""Cliente HTTPS de los adaptadores perimetrales (Fase 7G.4). Solo stdlib.

El destino lo escribe un administrador, pero se trata como si pudiera ser hostil (un
administrador engañado, una base de datos manipulada, un DNS envenenado):

1. URL: solo https, sin credenciales en la URL, sin query ni fragmento, longitud acotada;
2. allowlist: el host debe estar en NETWORK_ADAPTER_ALLOWED_HOSTS (nombre exacto o
   dirección/red). Vacía = ningún destino. Se comprueba al guardar Y en cada conexión, así
   retirar un host del ajuste corta el adaptador al momento;
3. destino real: el nombre se resuelve una vez, ninguna IP puede ser loopback, enlace local
   (incluye 169.254.169.254, metadatos de nube), multicast ni no especificada; si la entrada
   de la allowlist es una red, TODAS las IPs deben estar dentro. Se conecta a la IP validada
   y se comprueba la IP real del socket antes de enviar nada (DNS rebinding);
4. TLS estricto: verificación de certificado y nombre siempre activas. Con `ca_pem` se
   valida contra esa CA (firewall con certificado propio) en lugar de las del sistema; no
   existe forma de desactivar la verificación;
5. sin redirecciones: una respuesta 3xx es un error (`redirect_refused`), nunca se sigue;
6. tiempos y tamaño acotados; sin proxy del entorno; los errores no incluyen la URL, la
   credencial ni el cuerpo de la respuesta.
"""

import base64
import http.client
import ipaddress
import json
import socket
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

from app.netresponse.adapters import AdapterError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_RESPONSE_BYTES = 1024 * 1024
USER_AGENT = "Sentra-NetworkAdapter/1.0"


@dataclass(frozen=True)
class Allowlist:
    names: frozenset[str]
    networks: tuple[Network, ...]

    @classmethod
    def parse(cls, value: str) -> "Allowlist":
        names: set[str] = set()
        networks: list[Network] = []
        for raw in value.split(","):
            item = raw.strip().lower()
            if not item:
                continue
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                if not _valid_name(item):
                    raise ValueError(f"invalid allowed host: {item[:64]}") from None
                names.add(item.rstrip("."))
        return cls(frozenset(names), tuple(networks))

    @property
    def empty(self) -> bool:
        return not self.names and not self.networks


def _valid_name(name: str) -> bool:
    if len(name) > 253:
        return False
    labels = name.rstrip(".").split(".")
    return all(
        0 < len(label) <= 63
        and label[0] != "-"
        and label[-1] != "-"
        and all(c.isalnum() or c == "-" for c in label)
        for label in labels
    )


def _literal(host: str) -> IPAddress | None:
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def forbidden(address: IPAddress) -> str | None:
    """Direcciones que nunca son un firewall de gestión válido."""
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local_or_metadata"
    if address.is_multicast or address.is_unspecified:
        return "reserved"
    return None


def _in_networks(address: IPAddress, networks: Iterable[Network]) -> bool:
    return any(address.version == n.version and address in n for n in networks)


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    base_path: str


def check_base_url(url: str, allow: Allowlist) -> Endpoint:
    """Valida la URL base de un adaptador. AdapterError con código estable si no vale."""
    if not isinstance(url, str) or len(url) > 512 or any(c in url for c in " \r\n\t\x00\\"):
        raise AdapterError("invalid_url", "Invalid adapter URL")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise AdapterError("https_required", "Adapters only use https")
    if parts.username or parts.password:
        raise AdapterError("invalid_url", "Credentials in the URL are not allowed")
    if parts.query or parts.fragment:
        raise AdapterError("invalid_url", "The adapter URL cannot have a query or fragment")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise AdapterError("invalid_url", "The adapter URL has no host")
    try:
        port = parts.port or 443
    except ValueError:
        raise AdapterError("invalid_url", "Invalid port in the adapter URL") from None
    if allow.empty:
        raise AdapterError(
            "host_not_allowed", "NETWORK_ADAPTER_ALLOWED_HOSTS is empty: no adapter is allowed"
        )
    literal = _literal(host)
    if literal is not None:
        reason = forbidden(literal)
        if reason:
            raise AdapterError("host_not_allowed", f"Adapter address is not allowed ({reason})")
        if not _in_networks(literal, allow.networks):
            raise AdapterError("host_not_allowed", "Adapter address is not in the allowlist")
    elif host not in allow.names:
        raise AdapterError("host_not_allowed", "Adapter host is not in the allowlist")
    path = parts.path.rstrip("/")
    return Endpoint(host, port, path)


def resolve(endpoint: Endpoint, allow: Allowlist) -> list[IPAddress]:
    literal = _literal(endpoint.host)
    if literal is not None:
        return [literal]
    try:
        infos = socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise AdapterError("unreachable", "Adapter host could not be resolved") from None
    addresses: list[IPAddress] = []
    for info in infos:
        address = _literal(str(info[4][0]))
        if address is None:
            continue
        reason = forbidden(address)
        if reason:
            raise AdapterError(
                "host_not_allowed", f"Adapter host resolves to a forbidden address ({reason})"
            )
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise AdapterError("unreachable", "Adapter host could not be resolved")
    return addresses


def tls_context(ca_pem: str | None) -> ssl.SSLContext:
    """Contexto TLS estricto. Con CA propia valida SOLO contra ella."""
    context = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def check_ca_pem(ca_pem: str) -> None:
    try:
        tls_context(ca_pem)
    except (ssl.SSLError, ValueError):
        raise AdapterError("invalid_ca", "The CA certificate is not a valid PEM") from None


class HttpsJsonClient:
    """Peticiones JSON a un adaptador con todas las defensas del módulo."""

    def __init__(
        self,
        base_url: str,
        allow: Allowlist,
        *,
        username: str,
        password: str,
        ca_pem: str | None,
        timeout: float,
    ) -> None:
        self._endpoint = check_base_url(base_url, allow)
        self._allow = allow
        self._context = tls_context(ca_pem)
        self._timeout = timeout
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        self._auth = f"Basic {token}"

    @staticmethod
    def segment(value: str) -> str:
        """Un segmento de ruta seguro (nunca permite / ni ..)."""
        return quote(value, safe="")

    def _connect(self) -> http.client.HTTPSConnection:
        last: Exception | None = None
        for address in resolve(self._endpoint, self._allow):
            try:
                raw = socket.create_connection((str(address), self._endpoint.port), self._timeout)
            except OSError as exc:
                last = exc
                continue
            try:
                peer = _literal(str(raw.getpeername()[0]))
                if peer is None or forbidden(peer):
                    raise AdapterError("host_not_allowed", "Connected address is not allowed")
                if _literal(self._endpoint.host) is not None and not _in_networks(
                    peer, self._allow.networks
                ):
                    raise AdapterError("host_not_allowed", "Connected address is not allowed")
                sock = self._context.wrap_socket(raw, server_hostname=self._endpoint.host)
            except AdapterError:
                raw.close()
                raise
            except ssl.SSLCertVerificationError:
                raw.close()
                raise AdapterError("tls_error", "TLS certificate verification failed") from None
            except (ssl.SSLError, OSError) as exc:
                raw.close()
                last = exc
                continue
            conn = http.client.HTTPSConnection(self._endpoint.host, self._endpoint.port)
            conn.sock = sock
            return conn
        if isinstance(last, TimeoutError):
            raise AdapterError("timeout", "Connection to the adapter timed out")
        raise AdapterError("unreachable", "Adapter unreachable")

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        if method not in ("GET", "POST"):
            raise AdapterError("invalid_request", "Unsupported method")
        payload = json.dumps(body).encode() if body is not None else None
        headers = {
            "Authorization": self._auth,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": USER_AGENT,
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        conn = self._connect()
        try:
            if conn.sock is not None:
                conn.sock.settimeout(self._timeout)
            conn.request(method, self._endpoint.base_path + path, body=payload, headers=headers)
            response = conn.getresponse()
            if 300 <= response.status < 400:
                raise AdapterError("redirect_refused", "The adapter answered with a redirect")
            if response.status in (401, 403):
                raise AdapterError(
                    "auth_failed", f"The adapter refused the credential (HTTP {response.status})"
                )
            if response.status != 200:
                raise AdapterError(
                    f"http_{response.status}", f"The adapter answered HTTP {response.status}"
                )
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise AdapterError("response_too_large", "The adapter response is too large")
            try:
                return json.loads(data)
            except ValueError:
                raise AdapterError("invalid_response", "The adapter did not answer JSON") from None
        except TimeoutError:
            raise AdapterError("timeout", "The adapter did not answer in time") from None
        except ssl.SSLCertVerificationError:
            raise AdapterError("tls_error", "TLS certificate verification failed") from None
        except (OSError, http.client.HTTPException) as exc:
            raise AdapterError(
                "unreachable", f"Adapter unavailable ({type(exc).__name__})"
            ) from None
        finally:
            conn.close()
