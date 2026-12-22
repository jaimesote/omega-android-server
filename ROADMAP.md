# Roadmap de Desarrollo — Omega Server (`omega-android-server`)

> Plan completo por fases para construir **Omega Server** en un directorio independiente (`~/omega-server`), con historial Git limpio desde cero, priorizando seguridad, portabilidad (con y sin root), métricas honestas y facilidad de instalación.

---

## Estado Actual (Consolidación M8 Completada en Linux Aislado — Pendiente de 2.ª Auditoría de Hermes y Validación Física Android)

- [x] **Fase 1 — Auditoría exhaustiva** completada *(documentación privada de desarrollo en `docs/private/01-AUDIT-REPORT.md`, excluida en `.gitignore`)*
- [x] **Fase 2 — Arquitectura modular corregida (Rev. 2)** completada → [`docs/02-ARCHITECTURE.md`](docs/02-ARCHITECTURE.md)
- [x] **Licencias verificadas en fuentes oficiales** (licencia MIT provisional en [`LICENSE`](LICENSE) y detalle en [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md))
- [x] **Fase 3 — Hitos M1–M5** implementados y endurecidos en M8
- [x] **Fase 4 — Hitos M6–M7** documentación EN/ES, ejemplos saneados y CI individualizado
- [x] **Hito M8 — Consolidación y Resolución de los 13 Hallazgos de Auditoría** completado y verificado en Linux aislado (42/42 pruebas, incluyendo `Caddy 2.6.2` real + `python_tls`) → [`docs/M8-REVIEW-AND-FIXES.md`](docs/M8-REVIEW-AND-FIXES.md)
- [ ] **Segunda auditoría independiente por Hermes** *(detenido aquí antes de cualquier commit, push o despliegue)*
- [ ] **Validación física en Android real con Termux, SELinux enforcing, root opcional, binario ARM64 `AdGuardHome` e interfaz kernel `wg`** *(pendiente — simulaciones/dobles Linux NO sustituyen validación física)*
- [ ] **Autorización explícita del usuario para commit / publicación en GitHub**

---

## Resumen de Hitos Completados

### M1 — Core Compartido, Seguridad e Identidad Visual ✅
- Configuración JSON versionada (`schema_version = 1`), rutas XDG (`~/.config`, `~/.local/share`, `~/.local/state`), validación estricta de puertos (incluyendo rechazo de `5353`/mDNS y validación de aislamiento de hostname para AdGuard) y loader `.env` stdlib (`omega_server/core/config.py`).
- Detección de capacidades Android/Termux/Linux, root, `boot_id`, `/proc`, batería, sensores térmicos y binarios (`omega_server/core/capabilities.py`).
- Autenticación centralizada PBKDF2-SHA256 (200k), bloqueo persistente ante fuerza bruta, Hub SSO v2 (`__Host-omega_sess`, `X-Omega-Hub`, CSRF `Origin` + `Sec-Fetch-Site`) y **fallback seguro `session_epoch.json` (`0600` CSPRNG + `CLOCK_BOOTTIME`)** cuando SELinux bloquea `boot_id` (`omega_server/core/auth.py`).
- Servidor HTTP resistente a bucles al 100 % de CPU (`omega_server/core/server.py`), certificados X.509 v3 con SAN (`omega_server/core/tls.py`), registro modular completo (`omega_server/core/registry.py`), gestión segura de procesos aislados (`omega_server/core/process.py`) y generador puro Python de códigos QR SVG offline (`omega_server/core/qrcode_svg.py`).
- Identidad visual oscura de Omega responsive (móvil + escritorio), cero CDNs y soporte bilingüe EN/ES (`omega_server/web/`).

### M2 — Stack Base Operativo ✅
- Hub Central (`omega_server/modules/hub/`) con generador de `Caddyfile` (Caddy v2) y proxy HTTPS TLS 1.2/1.3 nativo (`proxy.py`).
- Gestor de Servicios y Puertos (`omega_server/modules/services/`) y Monitor del Sistema honesto (`omega_server/modules/monitor/`).
- CLI `bin/omega-ctl`, supervisor single-instance (`flock`), rotación de logs preservando inodo, diagnósticos `doctor` y backup local sin secretos (`omega_server/ops/`).

### M3 — Red, Equipos y Vigilantes ✅
- **Equipos y Wake-on-LAN (`omega_server/modules/hosts/`):** CRUD validado (RFC1918 únicamente), sondas TCP/ICMP sin root y Wake-on-LAN UDP en biblioteca estándar.
- **Vigía de Red LAN (`omega_server/modules/netwatch/`):** Tabla ARP/vecinos sin root (`ip neigh` / `/proc/net/arp`), etiquetado de dispositivos confiables y detección de MACs desconocidas.
- **Test de Conexión (`omega_server/modules/speedtest/`):** Diagnóstico privado LAN/VPN (ping, jitter, bajada y subida hasta 16 MiB) 100 % operativo sin Internet, historial persistente y gráfico SVG local.
- **6 Vigilantes (`omega_server/modules/watchers/`):** `connectivity`, `cpu`, `energy`, `network`, `public_ip` (opt-in) y `daily_report`, ejecutables vía `omega-ctl watch <nombre|all>`.

### M4 — Integraciones Opcionales Avanzadas ✅
- **Bot de Control Telegram (`omega_server/modules/telegram_bot/`):** 100 % Python stdlib HTTPS, lista blanca `allowed_user_ids` *fail-closed* y cero dependencias GPL.
- **AdGuard Home (`omega_server/modules/adguard/`):** Puerto DNS configurable sin root (por defecto `5335`, rechaza `5353`/mDNS), panel administrativo en `127.0.0.1` y origen HTTPS independiente en hostname propio (`adguard.omega.local:8444`) con aislamiento real de cookies (RFC 6265) y rechazo `421 Misdirected Request`.
- **Gestor WireGuard (`omega_server/modules/wireguard/`):** Peers permanentes e invitados temporales con caducidad (`omega-ctl wg-sweep`), generación de claves X25519 (`wg` u `openssl`), `.conf` + QR SVG offline y telemetría en vivo cuando `wg` está disponible.
- **Audio Ambiental (`omega_server/modules/ambient/`):** Streaming autenticado en navegador, control opcional en altavoz del servidor (`mpv`/`ffplay`/`termux-media-player`), temporizador y defensa estricta contra *path traversal*.

### M5 — Instalador Interactivo, Actualizador y Desinstalador ✅
- `install.sh` + `installer/wizard.py` + `installer/checks.py`: detección de entorno/IP/root/`boot_id`, perfiles (`minimal`/`standard`/`full`), asignación de puertos sin conflictos, generación de credenciales/certificados independientes, hooks Termux:Boot y Termux:Widget en `$HOME` y verificación `doctor` (sin abrir puertos ni tocar routers).
- `omega-ctl update`: copia previa de configuración, validación y regeneración segura conservando datos del usuario.
- `uninstall.sh`: detiene servicios y elimina hooks preservando datos/configuración por defecto (`--purge-data` explícito para borrado completo).

### Fase 4 (M6 y M7) — Calidad, Documentación y Preparación Portfolio ✅
- Documentación profesional bilingüe: [`README.md`](README.md), [`README.es.md`](README.es.md), [`docs/INSTALLATION.md`](docs/INSTALLATION.md), [`docs/MODULES.md`](docs/MODULES.md), [`docs/SECURITY.md`](docs/SECURITY.md) y [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Ejemplos de configuración saneados en `examples/` y flujo CI en `.github/workflows/ci.yml`.

### Hito M8 — Consolidación, Corrección de los 13 Hallazgos e Integración Real Caddy + `python_tls` ✅ *(en Linux aislado)*
- Corregido el fallo `403 Invalid Hub provenance header` en **Caddy 2.6.2 real** (`request_header -X-Omega-Hub` + `header_up X-Omega-Hub`, `admin off` y certificado SAN solo DNS para `adguard.crt`).
- Preservación no destructiva de `AdGuardHome.yaml` con respaldo/recuperación y diagnóstico independiente de proxy, binario y sonda UDP RFC 1035 DNS real.
- Reconciliación explícita de WireGuard (`profile_only` vs `local_interface`), eliminación de procesos huérfanos (incluyendo procesos zombi en `terminate_pids`), fin de falsos éxitos en `doctor`/`install.sh`/`update`, CPU watcher persistente entre invocaciones cron, Hosts con creación/edición separadas y slugs únicos, Ambient con streaming progresivo y `Range` (`206`/`416`) en backend y proxy, Telegram fail-closed unificado, validación canónica de PIN y CI con verificación individual por script + sintaxis JS.
- Suite ampliada a **42 / 42 pruebas** (incluyendo paridad real en **Caddy 2.6.2** y **`python_tls`**). Detalle completo en [`docs/M8-REVIEW-AND-FIXES.md`](docs/M8-REVIEW-AND-FIXES.md).
