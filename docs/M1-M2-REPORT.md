# Informe Técnico de Implementación y Pruebas — Omega Server (Hitos M1 y M2)

> **Estado:** Hitos **M1** y **M2** completados y verificados en entorno aislado Linux. Ejecución detenida antes de M3 a la espera de revisión con Hermes y autorización explícita del usuario.
> **Directorio de trabajo:** `~/omega-server` (repositorio Git independiente, rama `main` sin commits ni publicaciones, anclado localmente a `jaimesote`).

---

## 1. Cumplimiento de Restricciones y Correcciones Arquitectónicas Previas

Antes de escribir código de M1 y M2 se aplicaron las **cinco correcciones arquitectónicas** solicitadas tras la revisión con Hermes:

| # | Corrección exigida | Implementación verificada |
|---|---|---|
| 1 | **No usar automáticamente puerto `5353` (mDNS) en AdGuard Home sin root** | Documentado en `docs/02-ARCHITECTURE.md` (Rev. 2): el puerto DNS sin root por defecto es `5335` (configurable) y `validate_config()` en `omega_server/core/config.py` rechaza explícitamente el puerto `5353` (y cualquier puerto privilegiado `< 1024` cuando se ejecuta sin root), documentando las limitaciones reales de DNS en Android sin root. |
| 2 | **No exponer panel de AdGuard Home por HTTP en LAN; aislamiento real de cookies** | Diseñado en `docs/02-ARCHITECTURE.md`: el panel administrativo de AdGuard escucha exclusivamente en `127.0.0.1` y se publica bajo un listener HTTPS independiente con hostname propio (`adguard.omega.local`), respetando RFC 6265 (un puerto distinto en el mismo host **no** aísla cookies). |
| 3 | **Fallback seguro si SELinux bloquea `/proc/sys/kernel/random/boot_id`** | Implementado en `omega_server/core/auth.py` y `omega_server/core/capabilities.py`: si `boot_id` es ilegible por SELinux, se usa `session_epoch.json` (`0600`) con un token aleatorio CSPRNG de 256 bits (`secrets.token_hex(32)`) y la marca de arranque real derivada de `CLOCK_BOOTTIME`. Si el sistema reinicia o el archivo falta / tiene permisos abiertos (`mode & 0o077 != 0`), se invalida la sesión en modo *fail-closed* (nunca identificadores constantes ni desactivación de controles). |
| 4 | **`docs/01-AUDIT-REPORT.md` como documentación privada excluida de publicación** | Movido a `docs/private/01-AUDIT-REPORT.md` y excluido mediante `.gitignore` (`docs/private/` y `docs/01-AUDIT-REPORT.md`). Verificado automáticamente en `tests/security/test_repo_hygiene.py`. |
| 5 | **Verificación oficial de licencias de terceros** | Auditadas contra los repositorios oficiales upstream y documentadas en `THIRD_PARTY_NOTICES.md`. Licencia provisional **MIT** registrada en `LICENSE`, condicionada a la confirmación final de autoría del código propio reutilizado. |

**Restricciones operativas verificadas:**
- Repositorio `Omega` original intacto (`git status --short` vacío).
- Ningún paquete global instalado, sin `sudo`/root, sin acceso SSH ni modificación de dispositivos reales.
- Sin commits en `main`, sin `git push`, sin remoto configurado.
- Alcance estricto: únicamente **M1** y **M2** implementados (los módulos de M3/M4 figuran declarados como `implemented=False` en el registro para mantener coherencia arquitectónica sin adelantar trabajo).

---

## 2. Archivos Creados y Modificados

### Documentación, Licencias y Control del Repositorio
- `.gitignore` — Excluye `docs/private/`, secretos runtime, certificados, claves, logs y artefactos Python.
- `LICENSE` — Licencia MIT provisional.
- `THIRD_PARTY_NOTICES.md` — Licencias SPDX verificadas en fuentes oficiales (Python PSF-2.0, Caddy Apache-2.0, OpenSSL 3.5.5 Apache-2.0, curl MIT/X, cronie GPL-2.0-or-later, util-linux GPL-2.0-or-later, Termux/Termux:Boot/Termux:API GPL-3.0, OpenSSH BSD, AdGuard Home GPL-3.0, mpv GPL-2.0+/LGPL-2.1+).
- `ROADMAP.md` — Actualizado reflejando M1 y M2 completados y pausa obligatoria antes de M3.
- `docs/02-ARCHITECTURE.md` — Arquitectura Rev. 2 incorporando las 5 correcciones.
- `docs/M1-M2-REPORT.md` — Este informe técnico y guía reproducible para Hermes.
- `docs/private/01-AUDIT-REPORT.md` *(privado, gitignored)* — Auditoría original de desarrollo.
- `docs/private/screenshots/*.png` *(privado, gitignored)* — Capturas escritorio y móvil de los paneles M2.

### Hito M1 — Core Compartido e Identidad Visual (`omega_server/core/` y `omega_server/web/`)
- `omega_server/__init__.py` — Versión del paquete (`1.0.0`).
- `omega_server/core/__init__.py` — Inicialización del subpaquete `core`.
- `omega_server/core/config.py` — Configuración JSON versionada (`schema_version = 1`), rutas XDG (`~/.config`, `~/.local/share`, `~/.local/state`), escritura atómica `0600`, validación estricta de puertos (conflictos, no privilegiados sin root, bloqueo explícito de `5353`/mDNS), loader `.env` en biblioteca estándar.
- `omega_server/core/capabilities.py` — Detección de entorno Android/Termux/Linux, root, lectura real de `boot_id`, modo de época de sesión, disponibilidad de `/proc/stat`, `/proc/loadavg`, batería, sensores térmicos y binarios (`caddy`, `openssl`, `termux-wake-lock`, etc.).
- `omega_server/core/auth.py` — PBKDF2-SHA256 (200.000 iteraciones), bloqueo persistente ante fuerza bruta (`auth.json` `0600`), Hub SSO v2 (`__Host-omega_sess`, `HttpOnly`, `Secure`, `SameSite=Strict`), verificación de `X-Omega-Hub` (*fail-closed* si `hub.key` tiene permisos abiertos), validación CSRF (`Origin` + `Sec-Fetch-Site`), y fallback `session_epoch.json` para SELinux sin `boot_id`.
- `omega_server/core/network.py` — Detección de IP LAN RFC1918, puerta de enlace, validación de subred privada, búsqueda de puertos libres (`find_free_port` con tolerancia a `EADDRNOTAVAIL`) y cliente Wake-on-LAN UDP en stdlib.
- `omega_server/core/tls.py` — Generación de certificados X.509 v3 con SAN (`IP:127.0.0.1`, `DNS:localhost` + IP LAN configurable), `CA:TRUE` + `serverAuth` para confianza estricta en clientes y clave privada `0600`.
- `omega_server/core/server.py` — `OmegaHTTPServer` endurecido contra bucles al 100 % de CPU en `accept()` en Android, semáforo de concurrencia acotada (`MAX_HANDLERS = 16`), timeout por petición (`10 s`) y cabeceras de seguridad (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `CSP`).
- `omega_server/core/registry.py` — Registro modular declarativo (marca `hub`, `services`, `monitor` como `implemented=True` en M2 y futuros módulos M3/M4 como `implemented=False`).
- `omega_server/core/process.py` — Inspección de procesos en `/proc` aislada por instancia (`OMEGA_CONFIG_DIR`), soporte `include_self`, bloqueos `flock`, lectura real de memoria RSS MB y marcadores de parada manual vinculados a `resolve_session_epoch()`.
- `omega_server/core/notifier.py` — Interfaz de alertas locales y opcionales sin dependencias externas obligatorias.
- `omega_server/core/i18n.py` — Carga de catálogos JSON bilingües EN/ES con fallback determinista.
- `omega_server/core/web_panel.py` — Base HTTP reutilizable para paneles (autenticación SSO, CSRF, enrutado y respuestas JSON/HTML).
- `omega_server/web/shared/theme.css` — Hoja de estilos oscura fiel a Omega (`#090d16`, `#121826`, `#3b82f6`, `#10b981`), 100 % local sin CDNs, adaptada a móvil y escritorio.
- `omega_server/web/shared/common.js` — Helpers compartidos de red, gestión de idioma EN/ES y formato de métricas (mostrando `No disponible` / `Not available`).
- `omega_server/web/i18n/en.json` y `omega_server/web/i18n/es.json` — Catálogos completos de interfaz en inglés y español.

### Hito M2 — Stack Base Operativo (`omega_server/modules/`, `omega_server/ops/`, `bin/`)
- `omega_server/modules/__init__.py` — Inicialización del subpaquete `modules`.
- `omega_server/modules/hub/__init__.py` — Generador dinámico de `Caddyfile` (Caddy v2 con `header_up -X-Omega-Hub` + `header_up X-Omega-Hub`), renderizado del dashboard central responsive EN/ES (`index.html`) y selección automática de motor HTTPS (`caddy` si está instalado, o `python_tls` nativo).
- `omega_server/modules/hub/proxy.py` — Proxy inverso HTTPS TLS 1.2/1.3 en Python stdlib: elimina cualquier `X-Omega-Hub` enviado por el cliente antes de inyectar la clave de procedencia real, sirve `/` y `/shared/*`, y enruta `/services/*` y `/monitor/*` únicamente hacia `127.0.0.1`.
- `omega_server/modules/services/__init__.py` y `__main__.py` — Gestor de Servicios y Puertos: inicio/parada/reinicio en vivo, detección previa de conflictos de puertos, reporte real de PIDs y RAM RSS MB (incluyendo el propio servicio `services`), protección contra auto-bloqueo desde la UI y endpoints de Hub SSO (`/api/hub/status`, `/api/hub/login`, `/api/hub/logout`).
- `omega_server/modules/monitor/__init__.py` y `__main__.py` — Monitor del Sistema en tiempo real con hilo ligero de muestreo delta de CPU (cada 2 s). Devuelve explícitamente `available: false` / `null` y muestra **`No disponible` / `Not available`** para cualquier métrica no accesible (p. ej. batería o zonas térmicas en VMs/entornos restringidos), sin fabricar valores.
- `omega_server/ops/__init__.py`, `supervisor.py`, `logrotate.py`, `diagnostics.py`, `backup.py` — Supervisor single-instance (`flock`) con recuperación tras caída (`SIGKILL`), reinicio de sockets colgados, deduplicación de procesos duplicados, guardia anti-consumo de CPU y respeto de paradas manuales; rotación de logs *in-place* preservando inodo para proteger memoria eMMC; `omega-ctl doctor`; copias locales de configuración sin secretos por defecto.
- `bin/omega-ctl` — CLI unificada (`init`, `start`, `stop`, `restart`, `boot`, `status`, `doctor`, `set-pin`, `rotate-hub-key`, `modules`, `render`, `supervise`, `logrotate`, `backup`).

### Pruebas Automatizadas (`tests/`)
- `tests/__init__.py`, `tests/unit/__init__.py`, `tests/security/__init__.py`, `tests/integration/__init__.py`
- `tests/unit/test_core.py` — Configuración XDG/schema v1, rechazo de puerto `5353`, `.env`, red privada, certificado SAN TLS con carga SSL estricta, capacidades y alcance M1–M2, `Caddyfile` anti-spoofing, métricas honestas sin fabricar valores, i18n y rotación de logs preservando inodo.
- `tests/security/test_auth_and_sso.py` — Longitud mínima de PIN y bloqueo persistente, permisos `0600` *fail-closed* de `hub.key`, Hub SSO v2 con `boot_id` del kernel, fallback `session_epoch.json` ante ausencia de `boot_id` con invalidación tras reinicio simulado, paradas manuales sin `boot_id`, y protección CSRF (`Origin` + `Sec-Fetch-Site`).
- `tests/security/test_repo_hygiene.py` — Escaneo automático contra tokens, claves privadas, ADB TCP `5555`, `telebot` GPL, CDNs externos, rutas personales, IPs/MACs personales, nombres propios/ubicaciones y archivos runtime en la raíz del repositorio.
- `tests/integration/test_m2_isolated_linux.py` — Prueba integral real en Linux aislado (`HOME` temporal, puertos libres en `127.0.0.1`, verificación TLS estricta `CERT_REQUIRED` + `check_hostname=True`).

---

## 3. Resultado Real de las Pruebas

### Entorno de Ejecución (Linux — NO Android)
- **Sistema:** Ubuntu 26.04.1 LTS (`x86_64`, 4 núcleos), usuario sin privilegios (`has_root = false`).
- **Herramientas usadas (ya presentes en el sistema):** Python `3.14.4`, OpenSSL `3.5.5`, curl `8.18.0`, Chromium/Chrome headless `156.0.8078.47` (solo para capturas).
- **Aislamiento:** `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME` y `XDG_STATE_HOME` aislados en directorios temporales bajo `/tmp`; escucha exclusiva en `127.0.0.1` en puertos efímeros; **verificación TLS estricta activa en todas las peticiones (`ssl.CERT_REQUIRED`, `check_hostname=True`, `--cacert`)**.

### Pruebas Automatizadas Ejecutadas (`18 / 18 OK`)

Comando: `python3 -m unittest discover -s tests -t . -v` → **18 pruebas ejecutadas en ~9.3 s — RESULTADO: `OK` (0 fallos, 0 omitidas)**.

| Área verificada | Prueba / Escenario real | Resultado en Linux aislado |
|---|---|---|
| Arranque y apagado | `omega-ctl init`, `boot`, `start`, `status --json`, `doctor --json`, `stop` | **PASS** (arranque en frío `0.66 s`, 0 procesos huérfanos al detener) |
| Autenticación correcta e incorrecta | PIN corto rechazado, PIN erróneo → `401` + bloqueo persistente tras intentos fallidos, PIN correcto → `200` + cookie `__Host-omega_sess` (`Secure`, `HttpOnly`, `SameSite=Strict`) | **PASS** |
| Caducidad e invalidación de sesiones | TTL expirado rechazado, `rotate-hub-key` + reinicio revoca sesión inmediatamente (`401`), cambio de `boot_id` / reinicio revoca sesión | **PASS** |
| Ausencia de `boot_id` (simulación SELinux) | Lectura bloqueada de `boot_id` activa `session_epoch.json` (`0600` CSPRNG + `CLOCK_BOOTTIME`), rechaza archivos con permisos abiertos (`0644`) e invalida al cambiar tiempo de arranque | **PASS** |
| Protección CSRF y anti-spoofing | `POST` con `Origin` ajeno → `403`; cabecera `X-Omega-Hub` falsificada por el cliente eliminada por el proxy (`401`); acceso directo al backend loopback sin procedencia → `403` | **PASS** |
| Acceso a paneles y métricas honestas | `/`, `/shared/theme.css`, `/services/`, `/monitor/`, `/services/api/services`, `/monitor/api/metrics`; batería y térmicas devuelven `available: false` (`No disponible`) sin inventar cifras | **PASS** |
| Proxy HTTPS TLS estricto | Python `ssl.CERT_REQUIRED` + `check_hostname=True` contra `omega-server.crt` + validación externa con `curl --cacert` (`HTTP 200`, `ssl_verify_result=0`) | **PASS** (motor integrado `python_tls`) |
| Conflictos de puertos | Socket ocupando puerto de `monitor` hace fallar `omega-ctl start monitor` con aviso explícito `Port conflict`; `validate_config` rechaza duplicados y puerto `5353` | **PASS** |
| Ausencia de root | Ejecutado 100 % como usuario no privilegiado; `has_root=false`, puertos no privilegiados configurables, rechazo de puertos `< 1024` | **PASS** |
| Recuperación ante fallos | `SIGKILL` sobre `monitor` → `omega-ctl supervise` lo relanza con nuevo PID; instancia duplicada eliminada; parada manual respetada sin relanzar | **PASS** |
| Higiene y ausencia de datos personales | `test_repo_hygiene.py` + `compileall` sin secretos, credenciales, IPs/MACs personales, rutas locales privadas ni CDNs | **PASS** |

### Pruebas PENDIENTES (No ejecutables en este entorno Linux)

> Estas pruebas **NO** se han simulado como si fueran pruebas Android y quedan marcadas explícitamente como **PENDIENTES**:

1. **Binario nativo `caddy` (`caddy validate` y `caddy run --config Caddyfile`):** `caddy` no está instalado en este sistema Linux y está prohibido instalar paquetes globales o usar `sudo`. La generación y sintaxis del `Caddyfile` (incluyendo `header_up -X-Omega-Hub` + `header_up X-Omega-Hub`) sí está verificada por pruebas unitarias; la ejecución real con el binario `caddy` queda pendiente en un entorno/Termux con Caddy disponible.
2. **Dispositivo Android real con Termux:**
   - Arranque automático real vía **Termux:Boot** (`~/.termux/boot/`) y `termux-wake-lock`.
   - Comportamiento real bajo **SELinux enforcing** en Android 10–14 (restricciones reales en `/proc/stat`, `/proc/sys/kernel/random/boot_id`, `/sys/class/power_supply/` y `/sys/class/thermal/`).
   - Interacción con **Android Doze / Phantom Process Killer** en sesiones prolongadas (>24 h).
   - Validación en navegadores móviles reales sobre LAN Wi-Fi instalando `omega-server.crt` en el almacén de usuario.

---

## 4. Consumo Real de RAM y CPU Medido (Entorno Aislado Linux)

Medido sobre el stack M2 completo (3 procesos: `hub` proxy TLS, `services` y `monitor`) en `127.0.0.1`, arrancado con `omega-ctl boot` (`0.66 s`):

### Escenario A — Reposo puro (`5.00 s`, 0 peticiones)
| Módulo | Memoria RSS | Uso de CPU (media 5 s) |
|---|---:|---:|
| `hub` (proxy HTTPS `python_tls`) | `27.29 MB` | `0.00 %` |
| `services` (gestor + Hub SSO) | `25.61 MB` | `0.00 %` |
| `monitor` (hilo muestreo 2 s) | `25.81 MB` | `0.00 %` |
| **Total stack M2 en reposo** | **`78.71 MB`** | **`0.00 %`** |

### Escenario B — Carga activa HTTPS TLS estricto (`5.46 s`, 30 peticiones autenticadas: `/`, `/services/api/services`, `/monitor/api/metrics`)
| Módulo | Memoria RSS | Uso de CPU (media 5.46 s) |
|---|---:|---:|
| `hub` (proxy HTTPS `python_tls`) | `27.89 MB` | `2.01 %` |
| `services` (gestor + Hub SSO) | `26.38 MB` | `5.13 %` |
| `monitor` (telemetría `/proc`) | `26.22 MB` | `0.73 %` |
| **Total stack M2 bajo carga (~5.5 req/s TLS)** | **`80.49 MB`** | **`7.87 %`** |

*Nota:* El consumo en reposo del `0.00 %` confirma la ausencia de bucles activos de CPU en los servidores HTTP y el muestreador de telemetría. El uso de RAM (~79–81 MB combinados) se mantiene muy por debajo del presupuesto para móviles Android antiguos con 2–3 GB de RAM.

---

## 5. Capturas de la Interfaz (Escritorio y Móvil)

Se capturaron y revisaron visualmente los tres paneles operativos (Hub Central, Gestor de Servicios y Puertos, y Monitor del Sistema) tanto en escritorio (`1280×720`) como en móvil (`390×844`), autenticados mediante HTTPS TLS real en el entorno aislado:

- `docs/private/screenshots/hub_desktop.png` y `docs/private/screenshots/hub_mobile.png` — Estética oscura Omega, tarjetas de acceso a módulos, selector bilingüe `EN | ES` y control de sesión.
- `docs/private/screenshots/services_desktop.png` y `docs/private/screenshots/services_mobile.png` — Los 3 servicios mostrados como `Activo` con puerto, PID y RAM reales, enlaces de acceso rápido y protección de botones para evitar desconexión accidental del propio Hub/Services.
- `docs/private/screenshots/monitor_desktop.png` y `docs/private/screenshots/monitor_mobile.png` — Barras de CPU/RAM/Almacenamiento reales y estado honesto **`No disponible`** para Batería y Sensores Térmicos cuando el entorno no expone esos datos.

*Nota de privacidad:* Las capturas se mantienen dentro de `docs/private/screenshots/` (excluidas en `.gitignore`) porque el panel Monitor refleja el hostname del equipo de pruebas donde se generaron; para la futura publicación en GitHub (Fase 4) se generarán capturas limpias con hostname neutro.

---

## 6. Limitaciones Conocidas y Puntos Pendientes

1. **Alcance deliberadamente detenido en M2:** Módulos de M3 (`hosts`/WoL, `netwatch`, `speedtest`, `watchers`), M4 (`telegram_bot`, `adguard`, `wireguard`, `ambient`), M5 (instalador interactivo/actualizador/desinstalador) y Fase 4 (`README.md`/`README.es.md`, CI, nota pública saneada) aún no están implementados y requieren aprobación expresa para iniciar M3.
2. **Motor proxy HTTPS en ausencia de Caddy:** Si `caddy` no está en `PATH`, Omega Server usa automáticamente `omega_server/modules/hub/proxy.py` (TLS 1.2/1.3 en stdlib). Este proxy está pensado para LAN doméstica con tráfico moderado; en producción Android/Termux se recomienda instalar el paquete oficial `caddy` de Termux (ya contemplado en el motor `auto` y en el `Caddyfile` generado).
3. **Verificación de `caddy` nativo y dispositivo Android real:** Pendientes según la sección 3.
4. **Licencia MIT provisional:** Pendiente de confirmación definitiva por el autor sobre la titularidad limpia de los patrones visuales/conceptuales heredados del proyecto personal original.
5. **Escaneo de procesos en Android con `hidepid`:** En dispositivos Android modernos donde SELinux restrinja enumerar `/proc` ajeno, cada proceso Termux sí comparte UID con el usuario Termux (por lo que puede ver sus propios módulos), pero debe verificarse en hardware Android real.

---

## 7. Instrucciones Reproducibles para Revisión Aislada por Hermes

Hermes puede verificar y probar la implementación de M1 y M2 de forma **100 % aislada** sin tocar ningún dato personal, dispositivo ni servicio activo, copiando y ejecutando los comandos siguientes desde la raíz del repositorio (`cd ~/omega-server`):

### 1. Verificación sintáctica y suite completa de pruebas (18 tests)
```bash
cd ~/omega-server
python3 -m compileall -q omega_server bin/omega-ctl tests
python3 -m unittest discover -s tests -t . -v
```

### 2. Prueba interactiva manual en `HOME` temporal, loopback y TLS estricto
```bash
cd ~/omega-server
TMP_HOME="$(mktemp -d /tmp/omega-hermes-review.XXXXXX)"
export HOME="$TMP_HOME"
export XDG_CONFIG_HOME="$TMP_HOME/.config"
export XDG_DATA_HOME="$TMP_HOME/.local/share"
export XDG_STATE_HOME="$TMP_HOME/.local/state"
export PYTHONPATH="$PWD"

# 1) Inicializar en 127.0.0.1 con puertos locales libres
./bin/omega-ctl init \
  --lan-ip 127.0.0.1 \
  --hub-port 18443 \
  --services-port 18080 \
  --monitor-port 18090 \
  --engine auto \
  --lang es \
  --pin 739150

# 2) Arrancar stack completo M2 y diagnosticar
./bin/omega-ctl boot
./bin/omega-ctl status
./bin/omega-ctl doctor

# 3) Verificar HTTPS con validación TLS ESTRICTA (--cacert, SIN -k)
CERT="$XDG_DATA_HOME/omega-server/certs/omega-server.crt"
COOKIE_JAR="$TMP_HOME/cookies.txt"

# Hub accesible por HTTPS estricto (esperado: 200)
curl --cacert "$CERT" -sS -o /dev/null -w "Hub GET /: HTTP %{http_code} (ssl_verify=%{ssl_verify_result})\n" \
  https://127.0.0.1:18443/

# Panel monitor sin sesión (esperado: 401)
curl --cacert "$CERT" -sS -o /dev/null -w "Monitor sin auth: HTTP %{http_code}\n" \
  https://127.0.0.1:18443/monitor/api/metrics

# Login Hub SSO con Origin válido (esperado: 200 + cookie __Host-omega_sess)
curl --cacert "$CERT" -sS -c "$COOKIE_JAR" -X POST \
  -H "Content-Type: application/json" \
  -H "Origin: https://127.0.0.1:18443" \
  -H "Sec-Fetch-Site: same-origin" \
  -d '{"pin":"739150"}' \
  https://127.0.0.1:18443/services/api/hub/login
echo ""

# Acceso autenticado a Servicios y Monitor
curl --cacert "$CERT" -sS -b "$COOKIE_JAR" https://127.0.0.1:18443/services/api/services | python3 -m json.tool
curl --cacert "$CERT" -sS -b "$COOKIE_JAR" https://127.0.0.1:18443/monitor/api/metrics | python3 -m json.tool

# 4) Probar rotación de clave (invalida la cookie inmediatamente -> esperado: 401)
./bin/omega-ctl rotate-hub-key
./bin/omega-ctl restart hub
curl --cacert "$CERT" -sS -b "$COOKIE_JAR" -o /dev/null -w "Tras rotate-hub-key: HTTP %{http_code}\n" \
  https://127.0.0.1:18443/monitor/api/metrics

# 5) Detener limpiamente y eliminar el entorno temporal
./bin/omega-ctl stop --no-manual-mark
rm -rf "$TMP_HOME"
```

### 3. Comprobación rápida de higiene del repositorio y aislamiento
```bash
# Verificar estado limpio en Omega original (solo lectura)
git -C ~/omega/Omega status --short

# Verificar ausencia de commits propios en main y ausencia de remotos en omega-server
git -C ~/omega-server status --short
git -C ~/omega-server remote -v
```
