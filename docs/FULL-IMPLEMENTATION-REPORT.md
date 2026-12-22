# Informe Final de Implementación Local — Omega Server (M1–M7)

> **Estado:** Implementación local completa de las Fases 1–4 (**Hitos M1 a M7**) en `~/omega-server`, sin commits en `main`, sin `push` ni publicación en GitHub, y con el repositorio `Omega` original intacto en modo solo lectura.

---

## 1. Resumen Ejecutivo

Omega Server convierte cualquier móvil Android antiguo (mediante Termux) o equipo Linux en un servidor doméstico modular, bilingüe (ES/EN), seguro por defecto y sin dependencias `pip` obligatorias ni CDNs externos.

Se han mantenido intactas las **5 correcciones arquitectónicas** aprobadas tras la revisión con Hermes:
1. **AdGuard Home DNS sin root:** Puerto configurable por defecto `5335`; `5353` (mDNS) y puertos `< 1024` sin root son rechazados explícitamente tanto en `config.py` como en `modules/adguard/`.
2. **Aislamiento real del panel de AdGuard Home (RFC 6265):** Nunca HTTP plano en LAN; `AdGuardHome.yaml` enlaza el panel solo en `127.0.0.1` y la exposición LAN se realiza en un origen HTTPS independiente con hostname propio (`adguard.omega.local:8444`), certificado SAN propio (`adguard.crt`), rechazo `421 Misdirected Request` para hostnames incorrectos y eliminación de cookies `__Host-omega_sess` y cabecera `X-Omega-Hub`.
3. **SELinux sin `boot_id`:** Mecanismo alternativo *fail-closed* mediante `session_epoch.json` (`0600`, 256 bits CSPRNG + `CLOCK_BOOTTIME`), sin constantes estáticas ni desactivación de controles.
4. **Auditoría original privada:** Mantenida en `docs/private/01-AUDIT-REPORT.md` (excluida en `.gitignore`), complementada con la documentación pública saneada en `docs/SECURITY.md` y `docs/02-ARCHITECTURE.md`.
5. **Licencias verificadas:** Licencia MIT provisional en `LICENSE` y auditoría upstream en `THIRD_PARTY_NOTICES.md` (bot de Telegram 100 % Python stdlib sin `telebot` GPL; QR SVG 100 % Python stdlib sin librerías externas).

---

## 2. Inventario Completo de Módulos y Componentes

- **Core (`omega_server/core/`):** `config.py`, `capabilities.py`, `auth.py`, `network.py`, `tls.py`, `server.py`, `registry.py`, `process.py`, `notifier.py`, `i18n.py`, `web_panel.py`, `qrcode_svg.py`.
- **Interfaz compartida (`omega_server/web/`):** `shared/theme.css`, `shared/common.js`, `i18n/en.json`, `i18n/es.json`.
- **Módulos M2 (`omega_server/modules/`):** `hub/` (generador `Caddyfile`, Hub HTML, proxy HTTPS TLS 1.2/1.3), `services/`, `monitor/`.
- **Módulos M3 (`omega_server/modules/`):** `hosts/` (WoL UDP stdlib + sondas RFC1918), `netwatch/` (ARP/vecinos sin root + confianza MAC), `speedtest/` (LAN/VPN offline + SVG local), `watchers/` (`connectivity`, `cpu`, `energy`, `network`, `public_ip`, `daily_report`).
- **Módulos M4 (`omega_server/modules/`):** `telegram_bot/` (stdlib HTTPS + allowlist *fail-closed*), `adguard/` (YAML loopback + Caddy block + proxy HTTPS aislado con hostname), `wireguard/` (X25519 + invitados con caducidad + QR SVG local), `ambient/` (streaming navegador + altavoz servidor opcional + anti-traversal).
- **Operación y CLI (`omega_server/ops/`, `bin/omega-ctl`):** `supervisor.py`, `logrotate.py`, `diagnostics.py`, `backup.py` (excluye secretos y `wireguard.json` por defecto), CLI con `init`, `start`, `stop`, `restart`, `boot`, `status`, `doctor`, `modules`, `render`, `set-pin`, `rotate-hub-key`, `supervise`, `logrotate`, `backup`, `watch`, `wg-sweep`, `update`.
- **Instalador y Desinstalador M5:** `install.sh`, `installer/checks.py`, `installer/wizard.py`, `uninstall.sh`, plantillas en `installer/templates/{shortcuts,wireguard}/`.
- **Fase 4 (Documentación, Ejemplos y CI):** `README.md`, `README.es.md`, `docs/02-ARCHITECTURE.md`, `docs/INSTALLATION.md`, `docs/MODULES.md`, `docs/SECURITY.md`, `CONTRIBUTING.md`, `examples/*.json`, `examples/env.example`, `.github/workflows/ci.yml`.
- **Pruebas (`tests/`):** `unit/test_core.py`, `unit/test_modules_m3_m4.py`, `security/test_auth_and_sso.py`, `security/test_repo_hygiene.py`, `integration/test_m2_isolated_linux.py`, `integration/test_full_stack_and_installer.py`.

---

## 3. Resultado Real de Pruebas (Entorno Aislado Linux)

Todas las pruebas se ejecutaron en **Ubuntu Linux (`x86_64`, sin root)**, en directorios `HOME` temporales bajo `/tmp`, únicamente en `127.0.0.1` y con **verificación TLS estricta (`ssl.CERT_REQUIRED`, `check_hostname=True`)**:

- **Compilación Python (`compileall`):** `0` errores en `omega_server`, `bin/omega-ctl`, `installer` y `tests`.
- **Sintaxis Shell (`bash -n`):** `0` errores en `install.sh`, `uninstall.sh` y todas las plantillas `.sh`.
- **Suite completa (`python3 -m unittest discover -s tests -t . -v`):** **27 / 27 PASS (`OK` en ~25.9 s)**:
  - Instalación no interactiva real con `bash install.sh --profile full --setup-autostart --start`.
  - Arranque de todos los paneles web detrás del proxy HTTPS con validación TLS estricta.
  - Hub SSO v2 (login, cookies `__Host-`, bloqueo fuerza bruta, expiración, `rotate-hub-key`, CSRF, anti-spoofing `X-Omega-Hub`, fallback `session_epoch.json` sin `boot_id`).
  - CRUD Hosts/WoL + rechazo IPs públicas/loopback, Netwatch, Speedtest (descarga/subida 64 KB + historial), WireGuard (X25519 + invitados + sweep + QR SVG), Ambient (streaming + bloqueo *path traversal*).
  - **Origen HTTPS aislado de AdGuard Home:** verificado con `adguard.crt` (TLS estricto), `421 Misdirected Request` ante `Host: 127.0.0.1`, estado en `Host: adguard.omega.local` y comprobación real de eliminación de `__Host-omega_sess` y `X-Omega-Hub` hacia el backend loopback.
  - Vigilantes (`omega-ctl watch all`), actualización segura (`omega-ctl update --restart` preservando datos), desinstalación segura (`uninstall.sh` preservando `config.json`/`hosts.json`) y purga explícita (`uninstall.sh --purge-data`).
  - Higiene del repositorio (`test_repo_hygiene.py`): `0` secretos, `0` datos personales, `0` CDNs, `0` `telebot`, `0` ADB TCP `5555`.

### Pruebas Explícitamente PENDIENTES (No ejecutables en este Linux sin root)
1. **Ejecución del binario nativo `caddy` (`caddy validate` / `caddy run`):** `caddy` no está instalado globalmente en esta máquina (sin `sudo`/instalaciones globales); la generación del `Caddyfile` sí está verificada unitariamente.
2. **Pruebas en dispositivo Android real con Termux:** Termux:Boot real, `termux-wake-lock`, restricciones SELinux enforcing reales en Android 10–14, Doze / Phantom Process Killer, `AdGuardHome` binario ARM64 real, `wg` kernel/root real y `pkg install` en Termux.

---

## 4. Consumo Real Medido de RAM y CPU (Entorno Aislado Linux)

| Perfil medido | Servicios activos | Tiempo arranque/init | RAM RSS total (reposo 5 s) | CPU total (reposo 5 s) |
|---|---:|---:|---:|---:|
| **`minimal` (M2)** | `3` (`hub`, `services`, `monitor`) | `0.66 s` | **`78.71 MB`** | **`0.00 %`** |
| **`full` (M2+M3+M4)** | `9` (`hub`, `services`, `monitor`, `hosts`, `netwatch`, `speedtest`, `wireguard`, `ambient`, `adguard`) | `2.05 s` *(incl. `install.sh` + certs)* | **`236.79 MB`** *(~26.3 MB/proceso)* | **`0.20 %`** *(8/9 en `0.00 %`)* |

---

## 5. Capturas UI Verificadas Visualmente (Privadas en `docs/private/screenshots/`)

Todas las capturas fueron generadas con autenticación real sobre HTTPS en entorno aislado y excluidas en `.gitignore`:
- M2: `hub_desktop.png`, `hub_mobile.png`, `services_desktop.png`, `services_mobile.png`, `monitor_desktop.png`, `monitor_mobile.png`.
- M3–M4 (perfil `full`): `hub_full_desktop.png`, `hosts_desktop.png`, `netwatch_desktop.png`, `speedtest_desktop.png`, `wireguard_desktop.png` (con código QR SVG offline renderizado), `ambient_desktop.png`.

---

## 6. Comando Único Reproducible para Revisión Aislada

```bash
cd ~/omega-server
python3 -m compileall -q omega_server bin/omega-ctl installer tests
bash -n install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh
python3 -m unittest discover -s tests -t . -v
```

*(Para comprobar el estado limpio de ambos repositorios: `git -C ~/omega/Omega status --short` y `git -C ~/omega-server status --short`.)*
