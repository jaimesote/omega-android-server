# 🛰️ Omega Server (`omega-android-server`)

[![CI](https://github.com/jaimesote/omega-android-server/actions/workflows/ci.yml/badge.svg)](https://github.com/jaimesote/omega-android-server/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Zero pip deps](https://img.shields.io/badge/dependencies-0%20pip%20deps-10b981)
![Zero CDN](https://img.shields.io/badge/frontend-Zero%20CDN-10b981)
[![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6)](LICENSE)

> **Convierte cualquier móvil Android antiguo en un servidor doméstico HTTPS modular y seguro por defecto usando Termux — o ejecútalo en cualquier equipo Linux sin paquetes Python de terceros ni dependencias frontend externas (biblioteca estándar Python 3.11+ y JS/CSS nativo; solo requiere Python, Bash y OpenSSL).**

🇬🇧 [Read in English](README.md) · 📐 [Arquitectura](docs/ARCHITECTURE.md) · 🛠️ [Instalación](docs/INSTALLATION.md) · 🧩 [Módulos](docs/MODULES.md) · 🔒 [Seguridad](docs/SECURITY.md) · 🧪 [Pruebas y Métricas](docs/TESTING.md) · 📜 [Cambios](CHANGELOG.md) · 🗺️ [Hoja de Ruta](ROADMAP.md)

> **Origen y Estado de Validación:** Omega Server es la reescritura abierta desde cero de un servidor doméstico personal 24/7 que corría sobre un Xiaomi Redmi con Termux, rediseñada para ser portable, libre de paquetes Python o frontend de terceros y segura por defecto. La versión `v1.0.0` está verificada localmente en Linux (suite completa unitaria, de seguridad e integración TLS estricta con Caddy v2 real y `python_tls`) y en emulador Android 14 Termux (`T3_Pixel_8`); la ejecución remota de GitHub Actions (`Python 3.11–3.14` y `caddy-integration`) queda pendiente tras el primer push, y las pruebas prolongadas en hardware físico ARM64 siguen honestamente pendientes — consulta [Pruebas y Métricas](docs/TESTING.md).

---

## Capturas de Pantalla

| Hub Central (Escritorio) | Hub Central (Móvil) |
| :---: | :---: |
| ![Hub Central Escritorio](docs/assets/hub-desktop.png) | ![Hub Central Móvil](docs/assets/hub-mobile.png) |

| Monitor del Sistema (Escritorio) |
| :---: |
| ![Monitor del Sistema Escritorio](docs/assets/monitor-desktop.png) |

---

## Pruébalo en 30 Segundos en Linux (Sandbox Sin Contaminar tu `$HOME`)

Evalúa el panel HTTPS completo en tu equipo sin Android, sin `sudo` y sin tocar tus directorios personales ni tu configuración XDG:

```bash
DEMO_DIR="$(mktemp -d)" && \
  git clone --depth 1 https://github.com/jaimesote/omega-android-server.git "$DEMO_DIR/repo" && \
  HOME="$DEMO_DIR/sandbox" XDG_CONFIG_HOME="$DEMO_DIR/sandbox/.config" XDG_DATA_HOME="$DEMO_DIR/sandbox/.local/share" XDG_STATE_HOME="$DEMO_DIR/sandbox/.local/state" \
  "$DEMO_DIR/repo/install.sh" --non-interactive --lang es --profile standard \
  --engine python_tls --lan-ip 127.0.0.1 --hub-port 18443 --pin 739150 --start
# Abre https://127.0.0.1:18443/ en tu navegador (PIN: 739150)

# Limpieza total al terminar (0 procesos residuales; borra UNICAMENTE "$DEMO_DIR"):
HOME="$DEMO_DIR/sandbox" XDG_CONFIG_HOME="$DEMO_DIR/sandbox/.config" XDG_DATA_HOME="$DEMO_DIR/sandbox/.local/share" XDG_STATE_HOME="$DEMO_DIR/sandbox/.local/state" \
  "$DEMO_DIR/repo/bin/omega-ctl" stop --no-manual-mark --verify-clean && rm -rf -- "$DEMO_DIR"
```

---

## ¿Por qué Omega Server?

Un móvil Android antiguo consume entre 1 y 3 W, trae SAI integrado (su propia batería), Wi-Fi y procesador ARM multinúcleo. **Omega Server** convierte ese hardware en un plano de control doméstico fiable y seguro:

- **Punto de entrada HTTPS único y Hub SSO v2 (paridad Caddy v2 + `python_tls`):** Un único punto de entrada TLS 1.2/1.3 (`Caddy` v2.6.2+ con `admin off` o proxy nativo `python_tls`), cookie `__Host-omega_sess` (`HttpOnly`, `Secure`, `SameSite=Strict`), autenticación PIN PBKDF2-SHA256 (`200.000` iteraciones, validación canónica sin espacios exteriores y bloqueo exponencial persistente ante fuerza bruta), verificación CSRF (`Origin` + `Sec-Fetch-Site` en `POST`/`PUT`/`DELETE`), cabecera `Content-Security-Policy` estricta y cabeceras `X-Omega-Hub` anti-suplantación.
- **Diseño sin root y resistente a SELinux:** Funciona sin root en Android/Termux y Linux. Muestra **`No disponible`** con total honestidad cuando SELinux restringe `/proc/stat`, `/proc/loadavg`, `/proc/net/arp` o `NETLINK_ROUTE`, persiste deltas `/proc/stat` entre ejecuciones de cron y usa `session_epoch.json` (`0600` CSPRNG + `CLOCK_BOOTTIME`) si `boot_id` no es legible.
- **Integraciones externas honestas:**
  - **AdGuard Home *(opt-in)*:** Preserva ajustes propios en `AdGuardHome.yaml` con respaldo/restauración, comprueba el binario y sondea DNS UDP RFC 1035 de forma independiente, aísla el panel en un hostname HTTPS dedicado (`adguard.omega.local:8444`, certificado SAN solo DNS, `421` en `Host` erróneo y filtrado de cookies Hub en Caddy y `python_tls`) y bloquea el puerto `5353` (mDNS).
  - **WireGuard:** Diferencia el modo seguro sin privilegios `profile_only` (claves X25519 con `wg` u `openssl`, `.conf`, QR SVG local offline e invitados temporales) del modo opcional `local_interface` (`wg set` con estado por peer).
  - **Bot Telegram *(opt-in)*:** 100 % biblioteca estándar HTTPS con lista blanca *fail-closed*; cero dependencias Python GPL.
- **Ciclo de vida seguro y cero huérfanos:** Instalador idempotente, detección de PIDs duplicados en `doctor`, copias locales `0600` sin secretos (`omega-ctl backup` / `restore`), recarga automática del Hub en `rotate-hub-key` y parada verificada previa a cualquier purga en `uninstall.sh`.
- **Interfaz bilingüe y adaptable:** Estética oscura en **español e inglés**, sin CDNs externos, optimizada para móvil y escritorio.

---

## Métricas Medidas y Decisiones de Diseño

Medido en **Android 14 Termux (`T3_Pixel_8`, SELinux Enforcing, sin root)** — detalle completo en [`docs/TESTING.md`](docs/TESTING.md) y compromisos de ingeniería en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md):

| Perfil / Métrica | Resultado Medido |
| :--- | :--- |
| **RAM en reposo (`minimal` / `standard` / `full`)** | **`~108 MB`** (3 procs) · **`~188 MB`** (6 procs) · **`~247 MB`** (8 procs) |
| **Consumo de CPU en reposo** | **`0,0–0,1 %`** |
| **Ráfaga de 180 peticiones HTTPS concurrentes** (incl. 60 × 1 MB en `13,26 s`) | **`~249 MB`** RSS (`+2 MB` delta) · **`0,5–1,0 %`** CPU · **`0 / 180` errores** |
| **Dependencias en ejecución** | **`0` paquetes `pip`** · **`0` CDNs externos** (herramientas del sistema requeridas: `Python 3.11+`, `Bash` y `OpenSSL`; opcionales: `Caddy`, `AdGuardHome`, `wg`, `mpv`) |

Decisiones clave de ingeniería:
- **Aislamiento de cookies RFC 6265 para AdGuard:** Hostname HTTPS independiente + certificado SAN solo DNS + rechazo `421` impiden exposición cruzada de cookies entre aplicaciones.
- **Época de sesión `CLOCK_BOOTTIME` ante SELinux:** Mantiene la revocación automática de sesiones al reiniciar incluso si Android bloquea `/proc/sys/kernel/random/boot_id`.
- **Puerto DNS `5335` sin root (nunca `5353`):** Evita colisiones con mDNS / Android NSD por diseño.
- **Truncado de logs preservando inodo:** Protege la memoria flash eMMC de teléfonos reciclados sin romper descriptores abiertos de procesos.

---

## Resumen de Arquitectura

```text
  Cliente LAN / VPN (Navegador / Móvil)
            │
            ▼  HTTPS (TLS 1.2/1.3, cert SAN, cookie Hub SSO v2)
  ┌───────────────────────────────────────────────────────────┐
  │   Proxy del Hub Central (Caddy v2 o python_tls integrado) │
  │   • Elimina X-Omega-Hub cliente e inyecta procedencia     │
  │   • Hostname HTTPS separado para aislar cookies AdGuard   │
  └───────┬──────────┬──────────┬──────────┬──────────┬───────┘
          │ Solo loopback 127.0.0.1 (nunca expuesto en LAN)
          ▼          ▼          ▼          ▼          ▼
     /services/  /monitor/   /hosts/   /netwatch/ /speedtest/
     /wireguard/ /ambient/   + 6 Vigilantes y Supervisor
```

Los datos en ejecución quedan separados del código fuente mediante rutas XDG:
- **Código:** `~/omega-server/` (solo lectura tras instalar)
- **Configuración y Secretos (`0600`):** `~/.config/omega-server/` (`config.json`, `auth.json`, `hub.key`, `.env`, `Caddyfile`)
- **Datos:** `~/.local/share/omega-server/` (certificados TLS SAN, activos del Hub, backups, audio ambiental, historial)
- **Estado:** `~/.local/state/omega-server/` (logs preservando inodo, locks, `session_epoch.json`, marcadores de parada manual)

---

## Módulos y Compatibilidad Sin Root

| Módulo | Ruta / Modo | Sin Root | Mejora Opcional con Root |
| :--- | :--- | :--- | :--- |
| **Hub Central (Proxy HTTPS)** | `/` (puerto `8443`) | ✅ Completo (`1024–65535`) | — |
| **Gestor de Servicios y Puertos** | `/services/` | ✅ Completo | — |
| **Monitor del Sistema** | `/monitor/` | ✅ Métricas honestas | Lectura de `/proc/stat` si SELinux lo restringe |
| **Equipos y Wake-on-LAN** | `/hosts/` | ✅ Completo (WoL UDP stdlib) | — |
| **Vigía de Red LAN** | `/netwatch/` | ⚠️ Limitado en Android 11+ sin root (SELinux bloquea `NETLINK_ROUTE` y `/proc/net/arp`); completo en Linux | — |
| **Test de Conexión** | `/speedtest/` | ✅ Completo (100 % offline LAN/VPN) | — |
| **Gestor WireGuard** | `/wireguard/` | ✅ `profile_only` (claves, invitados y QR SVG local) | Interfaz kernel en vivo (`wg set` / `wg show dump`) |
| **Audio Ambiental** | `/ambient/` | ✅ Stream navegador `Range` + `mpv`/`ffplay`/`termux-media-player` | — |
| **AdGuard Home (DNS)** *(opt-in)* | HTTPS aislado (`adguard.omega.local:8444`) | ✅ Puerto DNS configurable (por defecto `5335`, nunca `5353`) | Puerto DNS estándar `53` (`use_root: true`) |
| **Bot de Control Telegram** *(opt-in)* | Demonio stdlib | ✅ Completo (lista blanca estricta) | — |
| **Vigilantes (6 tareas)** | CLI / Cron (`omega-ctl watch`) | ✅ Completo | — |

---

## Inicio Rápido (Android Termux o Linux)

```bash
# 1. En Termux (Android desde F-Droid), instala los requisitos mínimos:
pkg update && pkg upgrade -y -o Dpkg::Options::="--force-confold"
pkg install -y python openssl-tool git
# Paquetes opcionales recomendados:
pkg install -y caddy cronie mpv termux-api

# 2. Clona el repositorio
git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server

# 3. Ejecuta el instalador interactivo bilingüe
./install.sh --lang es
```

Consulta [`docs/INSTALLATION.md`](docs/INSTALLATION.md) para permisos en Android 13/14, primer arranque de `Termux:Boot`, ejemplos de `crontab` con `cronie`, instalación del binario `AdGuardHome` y servicio `systemd` de usuario ([`contrib/systemd/omega-server.service`](contrib/systemd/omega-server.service)).

---

## Comandos Principales (`bin/omega-ctl`)

```bash
./bin/omega-ctl status                    # Estado en vivo, PIDs, puertos y memoria RAM
./bin/omega-ctl doctor                    # Diagnóstico de config, seguridad, TLS, duplicados y huérfanos
./bin/omega-ctl start [módulo]            # Arranca todos los módulos activos o uno concreto
./bin/omega-ctl stop [módulo]             # Detiene limpiamente (marca parada manual)
./bin/omega-ctl supervise                 # Supervisión single-instance, recuperación y deduplicación
./bin/omega-ctl watch all                 # Ejecuta vigilantes de red, CPU, batería, IP e informe diario
./bin/omega-ctl rotate-hub-key            # Revoca todas las sesiones y recarga el Hub automáticamente
./bin/omega-ctl backup                    # Crea copia local 0600 sin secretos por defecto
./bin/omega-ctl restore <archivo> --dry-run # Previsualiza o restaura una copia de forma segura
./bin/omega-ctl update --restart          # Backup previo + regeneración segura + reinicio
./uninstall.sh                            # Parada verificada y limpieza de hooks conservando datos
```

---

## Pruebas Locales

Toda la suite se ejecuta en un `HOME` temporal aislado sobre `127.0.0.1` y con **verificación TLS estricta** (`ssl.CERT_REQUIRED`, `check_hostname=True`):

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

---

## Licencia y Autoría

Publicado bajo **Licencia MIT** — consulta [`LICENSE`](LICENSE).
Creado por **jaimesote**. Las licencias de herramientas externas opcionales se detallan en [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
