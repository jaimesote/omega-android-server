"""Declarative module registry for Omega Server core, panel, daemon, and external modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ModuleSpec:
    id: str
    name_en: str
    name_es: str
    desc_en: str
    desc_es: str
    icon: str
    category: str  # "core" | "panel" | "daemon" | "external" | "cron"
    milestone: str  # "M2" | "M3" | "M4"
    implemented: bool = False
    default_port: int | None = None
    proxy_path: str | None = None
    separate_origin: bool = False
    entrypoint: str | None = None
    requires_root: bool = False
    optional_root_features: bool = False
    profiles: tuple[str, ...] = ()
    termux_packages: tuple[str, ...] = ()
    tags: tuple[str, ...] = field(default_factory=tuple)

    def title(self, lang: str = "en") -> str:
        return self.name_es if lang.startswith("es") else self.name_en

    def description(self, lang: str = "en") -> str:
        return self.desc_es if lang.startswith("es") else self.desc_en


MODULES: tuple[ModuleSpec, ...] = (
    # --- M2: Core Operational Stack (Implemented) ---
    ModuleSpec(
        id="hub",
        name_en="Central Hub (HTTPS Proxy)",
        name_es="Hub Central (Proxy HTTPS)",
        desc_en="Single HTTPS entrypoint with Caddy/TLS proxy and Hub SSO v2",
        desc_es="Puerta de entrada HTTPS única con proxy Caddy/TLS y Hub SSO v2",
        icon="🛰️",
        category="core",
        milestone="M2",
        implemented=True,
        default_port=8443,
        proxy_path="/",
        entrypoint="omega_server.modules.hub.proxy",
        profiles=("minimal", "standard", "full"),
        termux_packages=("caddy", "openssl-tool"),
    ),
    ModuleSpec(
        id="services",
        name_en="Service & Port Manager",
        name_es="Gestor de Servicios y Puertos",
        desc_en="Start, stop, restart services and Hub SSO authentication",
        desc_es="Control de servicios, sockets activos y autenticación única del Hub",
        icon="📡",
        category="core",
        milestone="M2",
        implemented=True,
        default_port=8080,
        proxy_path="/services/",
        entrypoint="omega_server.modules.services",
        profiles=("minimal", "standard", "full"),
    ),
    ModuleSpec(
        id="monitor",
        name_en="System Monitor",
        name_es="Monitor del Sistema",
        desc_en="Real-time CPU, RAM, storage, battery and thermal telemetry",
        desc_es="Telemetría en tiempo real de CPU, RAM, almacenamiento, batería y temperatura",
        icon="📊",
        category="core",
        milestone="M2",
        implemented=True,
        default_port=8090,
        proxy_path="/monitor/",
        entrypoint="omega_server.modules.monitor",
        optional_root_features=True,
        profiles=("minimal", "standard", "full"),
    ),
    # --- M3: Network, Hosts & Diagnostics (Implemented) ---
    ModuleSpec(
        id="hosts",
        name_en="Hosts & Wake-on-LAN",
        name_es="Equipos y Wake-on-LAN",
        desc_en="Wake LAN devices (RFC1918) and check reachability without root",
        desc_es="Despierta equipos LAN (RFC1918) por Wake-on-LAN y comprueba estado sin root",
        icon="⚡",
        category="panel",
        milestone="M3",
        implemented=True,
        default_port=8085,
        proxy_path="/hosts/",
        entrypoint="omega_server.modules.hosts",
        profiles=("standard", "full"),
    ),
    ModuleSpec(
        id="netwatch",
        name_en="LAN Network Watch",
        name_es="Vigía de Red LAN",
        desc_en="Private RFC1918 subnet neighbor scanner and trusted device inventory",
        desc_es="Escáner de vecinos en subred privada RFC1918 e inventario confiable",
        icon="👁️",
        category="panel",
        milestone="M3",
        implemented=True,
        default_port=8097,
        proxy_path="/netwatch/",
        entrypoint="omega_server.modules.netwatch",
        optional_root_features=True,
        profiles=("standard", "full"),
    ),
    ModuleSpec(
        id="speedtest",
        name_en="Connection Speed Test",
        name_es="Test de Conexión",
        desc_en="Private LAN/VPN latency, download and upload test (offline-capable)",
        desc_es="Diagnóstico privado de latencia, bajada y subida LAN/VPN sin Internet",
        icon="📶",
        category="panel",
        milestone="M3",
        implemented=True,
        default_port=8099,
        proxy_path="/speedtest/",
        entrypoint="omega_server.modules.speedtest",
        profiles=("standard", "full"),
    ),
    # --- M4: Advanced Optional Integrations (Implemented) ---
    ModuleSpec(
        id="wireguard",
        name_en="WireGuard Manager",
        name_es="Gestor WireGuard",
        desc_en="Permanent/guest VPN peers, client configs and offline local SVG QR",
        desc_es="Peers VPN permanentes/invitados, .conf y códigos QR SVG locales sin CDN",
        icon="🔐",
        category="panel",
        milestone="M4",
        implemented=True,
        default_port=8086,
        proxy_path="/wireguard/",
        entrypoint="omega_server.modules.wireguard",
        optional_root_features=True,
        profiles=("full",),
    ),
    ModuleSpec(
        id="ambient",
        name_en="Ambient Audio Player",
        name_es="Audio Ambiental",
        desc_en="Local browser & server speaker ambient playback with sleep timer",
        desc_es="Reproducción ambiental local en navegador o altavoz del servidor con temporizador",
        icon="🌧️",
        category="panel",
        milestone="M4",
        implemented=True,
        default_port=8098,
        proxy_path="/ambient/",
        entrypoint="omega_server.modules.ambient",
        optional_root_features=True,
        profiles=("full",),
        termux_packages=("mpv",),
    ),
    ModuleSpec(
        id="adguard",
        name_en="AdGuard Home (DNS)",
        name_es="AdGuard Home (DNS)",
        desc_en="DNS blocker with configurable non-root port (never 5353) and isolated HTTPS origin",
        desc_es="Bloqueador DNS con puerto configurable sin root (nunca 5353) y origen HTTPS aislado",
        icon="🛡️",
        category="external",
        milestone="M4",
        implemented=True,
        default_port=8444,
        separate_origin=True,
        entrypoint="omega_server.modules.adguard",
        optional_root_features=True,
        profiles=("full",),
    ),
    ModuleSpec(
        id="telegram_bot",
        name_en="Telegram Control Bot",
        name_es="Bot de Control Telegram",
        desc_en="Optional stdlib Telegram control bot with strict user allowlist",
        desc_es="Bot opcional de Telegram en Python estándar con lista blanca estricta",
        icon="🤖",
        category="daemon",
        milestone="M4",
        implemented=True,
        entrypoint="omega_server.modules.telegram_bot",
        profiles=("full",),
    ),
)

MODULES_BY_ID: dict[str, ModuleSpec] = {m.id: m for m in MODULES}
PROFILES = ("minimal", "standard", "full")


def get_module(module_id: str) -> ModuleSpec | None:
    return MODULES_BY_ID.get(module_id)


def implemented_modules() -> list[ModuleSpec]:
    return [m for m in MODULES if m.implemented]


def enabled_modules(cfg: dict[str, Any], *, only_implemented: bool = True) -> list[ModuleSpec]:
    mod_cfg = cfg.get("modules") or {}
    return [
        m
        for m in MODULES
        if bool((mod_cfg.get(m.id) or {}).get("enabled", False))
        and (m.implemented or not only_implemented)
    ]


def module_port(cfg: dict[str, Any], module_id: str) -> int | None:
    spec = MODULES_BY_ID.get(module_id)
    if spec is None:
        return None
    mod_cfg = (cfg.get("modules") or {}).get(module_id) or {}
    if module_id == "hub":
        return int((cfg.get("network") or {}).get("hub_port") or spec.default_port or 8443)
    if module_id == "adguard":
        return int(mod_cfg.get("admin_https_port") or spec.default_port or 8444)
    raw = mod_cfg.get("port", spec.default_port)
    return int(raw) if raw is not None else None


def profile_module_ids(profile: str, *, only_implemented: bool = False) -> set[str]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile!r}")
    return {
        m.id
        for m in MODULES
        if profile in m.profiles and (m.implemented or not only_implemented)
    }
