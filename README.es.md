# 🛰️ Omega Server (`omega-android-server`)

> **Convierte cualquier móvil Android antiguo en un servidor doméstico modular y seguro por defecto usando Termux — o ejecútalo en cualquier equipo Linux sin dependencias globales.**

🇬🇧 [Read in English](README.md) · 📐 [Arquitectura](docs/02-ARCHITECTURE.md) · 🛠️ [Instalación](docs/INSTALLATION.md) · 🧩 [Módulos](docs/MODULES.md) · 🔒 [Seguridad](docs/SECURITY.md)

---

## ¿Por qué Omega Server?

Un móvil Android antiguo consume entre 1 y 3 W, trae SAI integrado (su propia batería), Wi-Fi y procesador ARM multinúcleo. **Omega Server** lo convierte en un plano de control doméstico fiable y seguro:

- **Punto de entrada HTTPS único y Hub SSO v2 (paridad Caddy v2 + `python_tls`):** Un puerto TLS 1.2/1.3 (`Caddy` v2.6.2+ o proxy nativo `python_tls`), cookie `__Host-omega_sess` (`HttpOnly`, `Secure`, `SameSite=Strict`), autenticación PIN PBKDF2-SHA256 (200.000 iteraciones, validación unificada sin espacios exteriores en instalador, CLI y navegador), bloqueo persistente ante fuerza bruta y cabeceras `X-Omega-Hub` anti-suplantación verificadas en ambos motores.
- **Diseño compatible sin root y resistente a SELinux:** Funciona sin root en Android/Termux y Linux. Muestra **`No disponible`** ante métricas bloqueadas, persiste muestras `/proc/stat` entre ejecuciones separadas de cron y emplea `session_epoch.json` (`0600` CSPRNG + `CLOCK_BOOTTIME`) si SELinux bloquea `boot_id`.
- **Integraciones externas honestas:**
  - **AdGuard Home:** Preserva ajustes personalizados de `AdGuardHome.yaml` (usuarios, filtros, upstreams) con respaldo/recuperación, separa proxy HTTPS aislado (`adguard.omega.local:8444`, certificado SAN solo DNS, `421` en `Host` incorrecto y filtrado de cookies Hub en Caddy y `python_tls`), binario `AdGuardHome` y sonda UDP RFC 1035 DNS real; nunca usa `5353` (mDNS).
  - **WireGuard:** Diferencia modo `profile_only` sin privilegios (claves, `.conf`, QR SVG local) de `local_interface` opcional (`wg set` con estado de sincronización y retención de errores).
  - **Bot Telegram:** 100 % biblioteca estándar HTTPS con lista blanca *fail-closed*; nunca se habilita ni arranca sin configuración válida.
- **Ciclo de vida seguro y cero huérfanos:** Deshabilitar un módulo detiene primero su proceso; `uninstall.sh` detiene todos los procesos de la instancia (incluidos huérfanos deshabilitados), verifica parada limpia, aborta cualquier purga si falla la parada y conserva datos del usuario por defecto.
- **Interfaz bilingüe y adaptable:** Estética oscura original de Omega en **español e inglés**, optimizada tanto para móviles como para ordenadores.

---

## Módulos y Compatibilidad Sin Root

| Módulo | Ruta / Modo | Sin Root | Mejora Opcional con Root |
|---|---|---:|---|
| **Hub Central (Proxy HTTPS)** | `/` (puerto `8443`) | ✅ Completo | Puerto `443` si se desea |
| **Gestor de Servicios y Puertos** | `/services/` | ✅ Completo | — |
| **Monitor del Sistema** | `/monitor/` | ✅ Métricas honestas | Lectura de `/proc/stat` si SELinux lo restringe |
| **Equipos y Wake-on-LAN** | `/hosts/` | ✅ Completo (WoL UDP stdlib) | — |
| **Vigía de Red LAN** | `/netwatch/` | ✅ Tabla de vecinos (`ip neigh`) | Acceso ampliado si SELinux bloquea `/proc/net/arp` |
| **Test de Conexión** | `/speedtest/` | ✅ Completo (funciona sin Internet) | — |
| **Gestor WireGuard** | `/wireguard/` | ✅ Perfiles, invitados y QR SVG local | Telemetría en vivo `wg show dump` |
| **Audio Ambiental** | `/ambient/` | ✅ Stream navegador + `mpv`/`termux-media-player` | — |
| **AdGuard Home (DNS)** | HTTPS aislado (`adguard.omega.local:8444`) | ✅ Puerto DNS configurable (por defecto `5335`, nunca `5353`) | Puerto DNS estándar `53` |
| **Bot de Control Telegram** | Demonio stdlib | ✅ Completo (lista blanca estricta) | — |
| **Vigilantes (6 tareas)** | CLI / Cron (`omega-ctl watch`) | ✅ Completo | Lectura ampliada de sensores |

---

## Inicio Rápido (Termux o Linux)

```bash
# 1. En Termux (Android), instala los requisitos mínimos:
pkg update && pkg install -y python openssl git
# Opcionales: pkg install -y caddy cronie mpv termux-api

# 2. Clona el repositorio
git clone https://github.com/jaimesote/omega-android-server.git ~/omega-server
cd ~/omega-server

# 3. Ejecuta el instalador interactivo bilingüe
./install.sh --lang es
```

Para pruebas aisladas en bucle local (`127.0.0.1`) sin interacción:

```bash
./install.sh --non-interactive --lang es --profile standard \
  --lan-ip 127.0.0.1 --hub-port 18443 --pin 739150 --start
```

---

## Comandos Principales (`bin/omega-ctl`)

```bash
./bin/omega-ctl status          # Estado en vivo, PIDs y memoria RAM
./bin/omega-ctl doctor          # Diagnóstico de seguridad, permisos y TLS
./bin/omega-ctl start [módulo]  # Arranca todos los módulos activos o uno concreto
./bin/omega-ctl stop [módulo]   # Detiene limpiamente (marca parada manual)
./bin/omega-ctl supervise       # Supervisión single-instance, recuperación y deduplicación
./bin/omega-ctl watch all       # Ejecuta vigilantes de conectividad, CPU, batería, red e informe
./bin/omega-ctl rotate-hub-key  # Invalida inmediatamente todas las sesiones abiertas
./bin/omega-ctl update          # Backup previo + regeneración segura sin perder datos
./uninstall.sh                  # Detiene servicios y quita hooks conservando datos por defecto
```

---

## Estado de Validación y Pruebas Locales

> **Madurez actual:** Verificado en Linux aislado (`x86_64`, sin root) con **Caddy 2.6.2 real** y **`python_tls`** (42 pruebas automatizadas unitarias, de seguridad, higiene e integración TLS estricta). La validación física en **Android real con Termux, SELinux enforcing, Termux:Boot, binario ARM64 real de `AdGuardHome` e interfaces kernel `wg`** continúa **pendiente** — ver [`docs/M8-REVIEW-AND-FIXES.md`](docs/M8-REVIEW-AND-FIXES.md).

Toda la suite se ejecuta en un `HOME` temporal aislado sobre `127.0.0.1` y con **verificación TLS estricta**:

```bash
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do bash -n "$s"; done
node --check omega_server/web/shared/common.js
python3 -m unittest discover -s tests -t . -v
```

---

## Licencia

Licencia **MIT provisional** — consulta [LICENSE](LICENSE). Las licencias verificadas de dependencias opcionales figuran en [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
