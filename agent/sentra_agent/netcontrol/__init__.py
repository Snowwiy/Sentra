"""Control de red del equipo (Fase 7G.3): piezas del helper `sentra-netcontrol`.

Helper SEPARADO del de aislamiento (6E.7): el aislamiento no cambia ni se reutiliza como canal
genérico. Este helper solo sabe hacer una cosa: bloquear UNA dirección (o una dirección +
protocolo + puerto) en una dirección de tráfico, con caducidad, en su grupo/tabla propios, y
retirarla. Nada de lo que recibe es texto que acabe en un comando: las reglas se construyen
con plantillas fijas y valores validados por `ipaddress`.

- `envelope`: sobre firmado (HMAC-SHA256 con clave por equipo), claves exactas, anti-replay.
- `policy`: política local `netcontrol.toml`, desactivada por defecto.
- `protected`: direcciones que el helper nunca bloquea (las calcula él, no el servidor).
- `windows` / `nft`: backends del Firewall de Windows Defender y de nftables.
- `client`: lado del agente (entrega el sobre y espera el resultado).
"""

GROUP = "Sentra Network Control"
NFT_TABLE = "sentra_netcontrol"
RULE_PREFIX = "SentraNC-"

HELPER_ABSENT = "absent"
HELPER_DISABLED = "disabled"
HELPER_READY = "ready"
HELPER_ERROR = "error"

METHOD_WINDOWS = "windows_firewall"
METHOD_NFTABLES = "nftables"

# Estados de una regla propia (heartbeat.netcontrol.rules[].state).
RULE_APPLYING = "applying"
RULE_ACTIVE = "active"
RULE_REMOVING = "removing"
RULE_EXPIRED = "expired"
RULE_REMOVED_EXTERNALLY = "removed_externally"
RULE_FAILED = "failed"


class NetControlError(Exception):
    """Fallo con código estable (error_code del contrato)."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
