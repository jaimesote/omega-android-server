# Fase 2 — Arquitectura Modular de Omega Server (Rev. 2 — Corregida tras revisión)

> **Objetivo:** Transformar el concepto, la identidad visual y la solidez operativa de Omega en un servidor doméstico Android/Termux **universal, modular, portable y seguro por defecto**, ejecutable tanto **sin root** como **con root**.
>
> **Documentación privada de desarrollo:** La auditoría original se conserva fuera de publicación en `docs/private/01-AUDIT-REPORT.md` (excluida en `.gitignore`). Antes de la publicación en Fase 4 se preparará una nota de diseño pública saneada.

---

## 1. Principios de Diseño

1. **Zero Personal Data:** Ninguna IP, MAC, dominio, nombre de dispositivo, ciudad, ISP ni credencial viene predefinida. Toda configuración vive fuera del código fuente.
2. **Secure by Default (Fail-Closed):**
   - Todos los paneles internos escuchan **exclusivamente en `127.0.0.1`**.
   - **Caddy** (o el proxy HTTPS local integrado cuando `caddy` no está disponible) es la única puerta de entrada, con TLS obligatorio y **Hub SSO v2** activo por defecto.
   - Nunca se abren puertos hacia Internet, no se usa UPnP, no se activa ADB TCP ni se modifican routers automáticamente.
3. **Zero Forced Root (Degradación Elegante y Métricas Honestas):**
   - La experiencia principal funciona en **Termux estándar sin root**.
   - Cuando Android/SELinux impide leer una métrica (`/proc/stat`, `/proc/loadavg`, batería o sensores térmicos), **jamás se inventan ni interpolan valores**: se devuelve `available: false` y la interfaz muestra explícitamente **`No disponible` / `Not available`**.
4. **Python Stdlib First (Cero Dependencias `pip` Obligatorias):**
   - El núcleo completo corre en **Python 3 estándar**, evitando conflictos de licencia y problemas de compilación en Android ARM/Termux, y garantizando operación 100 % offline sin recursos CDN externos.
5. **Separación Estricta Código vs. Estado (Rutas XDG):**
   - Código inmutable en `~/omega-server` (o ruta elegida).
   - Configuración y secretos (`0700` / `0600`): `~/.config/omega-server/`.
   - Certificados y datos persistentes (`0700`): `~/.local/share/omega-server/`.
   - Logs, locks y estado de ejecución (`0700`): `~/.local/state/omega-server/`.
6. **Preservación y Mejora de la Identidad Visual de Omega:**
   - Paleta oscura técnica original (`#090d16` / `#121826` / `#1e2638` / `#3b82f6` / `#10b981`) unificada en `omega_server/web/shared/theme.css`, con diseño responsive optimizado para **móvil y escritorio** e internacionalización **ES/EN**.

---

## 2. Correcciones Arquitectónicas Incorporadas (Rev. 2)

### 2.1 Invalidación Segura de Sesiones cuando SELinux Bloquea `boot_id`
En algunos dispositivos Android modernos sin root, SELinux impide leer `/proc/sys/kernel/random/boot_id`. **Nunca** se desactiva la autenticación ni se usa un identificador constante de respaldo.

**Mecanismo de doble nivel implementado en `core/auth.py` (y `core/process.py`):**
1. **Nivel 1 (preferido):** lectura de `/proc/sys/kernel/random/boot_id` (`epoch_source = "kernel_boot_id"`).
2. **Nivel 2 (fallback seguro ante `OSError` / SELinux):** `session_epoch.json` en `~/.local/state/omega-server/run/` con permisos estrictos **`0600`** (`epoch_source = "ephemeral_epoch"`):
   - Contiene un `epoch_id` criptográfico aleatorio de **256 bits** (`secrets.token_hex(32)`), la marca `created_boottime` obtenida de `time.clock_gettime(CLOCK_BOOTTIME)` (syscall no bloqueada por SELinux) y `est_boot_wall = wall_time - boottime`.
   - En **cada verificación y emisión de token**, se comprueba:
     - Permisos del fichero (`mode & 0o077 == 0`); si están abiertos, **falla cerrado (`False`)**.
     - Detección de reinicio del dispositivo: si `boottime_actual < created_boottime` (imposible sin reinicio) o el desplazamiento de `est_boot_wall` supera 15 s → **rotación automática e inmediata** de `epoch_id`, invalidando todos los tokens previos sin intervención manual.
   - Al verificar un token, si `session_epoch.json` no existe o está corrupto, **siempre falla cerrado** (nunca crea un epoch silencioso para validar un token entrante).
   - `omega-ctl boot` y `omega-ctl rotate-hub-key` fuerzan siempre la rotación de `epoch_id`.
   - Los tokens v2 firman `HMAC-SHA256(HUB_KEY, "v2:<exp>:<epoch_source>:<epoch_value>")`; el secreto del epoch nunca viaja en la cookie.

### 2.2 AdGuard Home (M4): Puerto DNS Sin Root Configurable (Nunca `5353` Automático)
- **Corrección:** Se prohíbe usar automáticamente el puerto **`5353`** porque colisiona con **mDNS** (Avahi / Bonjour / Android NSD).
- **Diseño:** El puerto DNS sin root será **configurable** (`modules.adguard.dns_port`, valor sugerido no conflictivo **`5335`**, rechazando `5353` por defecto y exigiendo `>= 1024` sin root).
- **Limitación real documentada:** Los clientes DHCP/SO estándar envían consultas DNS exclusivamente al puerto `53`. Sin root, un DNS en puerto alto (p. ej. `5335`) **no funciona como servidor DNS directo por DHCP**: requiere un reenviador/redirección en el router (p. ej. `dnsmasq` del router reenviando a `<IP_OMEGA>:5335` o regla DNAT manual) o clientes que admitan puertos DNS personalizados. Solo con `root` puede escucharse directamente en `:53`.

### 2.3 AdGuard Home (M4): Sin HTTP Plano en LAN y Aislamiento Real de Cookies
- **Por qué un puerto diferente en el mismo host NO basta (RFC 6265):** Las cookies HTTP se aíslan por **host/dominio**, no por puerto. Exponer AdGuard en `http://<IP_LAN>:3000` en la misma IP que `https://<IP_LAN>:8443` tiene dos riesgos reales:
  1. Las credenciales administrativas de AdGuard viajan en **HTTP plano** por la LAN.
  2. Un servicio HTTP en el mismo host puede sufrir *cookie tossing* / desbordamiento de cookies o MITM en la LAN contra el mismo host del Hub.
- **Diseño obligatorio para M4:**
  - El panel interno de AdGuard Home escucha **exclusivamente en `127.0.0.1:<web_port>`** (nunca HTTP plano en LAN por defecto).
  - Su exposición en LAN se realiza únicamente por **HTTPS independiente en un hostname distinto** (p. ej. `https://adguard.omega.local:<puerto_ag_https>` configurado en Caddy con su propio bloque virtual TLS, o mediante túnel SSH `ssh -L 3000:127.0.0.1:3000`), logrando **aislamiento real por host + TLS** junto a las cookies `__Host-` + `Secure` + `HttpOnly` + `SameSite=Strict` del Hub.

### 2.4 Privacidad de la Documentación de Auditoría
- `docs/private/01-AUDIT-REPORT.md` se trata como documentación privada de desarrollo y está excluida en `.gitignore`.
- En Fase 4 se elaborará una nota técnica pública saneada, libre de referencias a nombres de ficheros o detalles operativos del proyecto personal previo.

### 2.5 Licencias Verificadas y Licencia Provisional
- La licencia **MIT** de Omega Server es **provisional**, condicionada a la verificación definitiva de derechos sobre el código reutilizado y a la auditoría oficial de dependencias reflejada en `THIRD_PARTY_NOTICES.md` (con fuentes oficiales y SPDX exactos).

---

## 3. Arquitectura General (Alcance M1 + M2 Implementado y Módulos Futuros)

```mermaid
flowchart TB
    Client["Navegador LAN / Loopback (Móvil / Escritorio)"] -->|"HTTPS :8443 (TLS SAN + Hub SSO v2)"| Proxy["Caddy HTTPS (o Proxy TLS integrado)"]

    subgraph Core["M1 + M2 — Implementado (127.0.0.1 únicamente)"]
        Hub["Hub Central /\n(index.html dinámico + /shared/*)"]
        Services["Gestor de Servicios\n127.0.0.1:8080\n(Emisor Hub SSO v2)"]
        Monitor["Monitor del Sistema\n127.0.0.1:8090\n(Métricas honestas)"]
    end

    subgraph Ops["M2 — Operación y Resiliencia"]
        CLI["bin/omega-ctl"]
        Sup["ops/supervisor.py\n(single-instance + CPU guard)"]
        LR["ops/logrotate.py\n(truncado in-place eMMC)"]
    end

    subgraph Future["M3 / M4 — Planificados (Aún NO implementados)"]
        M3["M3: Hosts/WoL · NetWatch · SpeedTest · Watchers"]
        M4["M4: Telegram stdlib · WireGuard · Ambient · AdGuard (HTTPS aislado)"]
    end

    Proxy --> Hub
    Proxy -->|"X-Omega-Hub (spoof-stripped)"| Services
    Proxy -->|"X-Omega-Hub (spoof-stripped)"| Monitor
    CLI --> Proxy
    CLI --> Core
    Sup --> Proxy
    Sup --> Core
```

---

## 4. Estructura de Directorios (M1 + M2)

```text
omega-server/
├── .gitignore                      # Excluye docs/private/, secretos, logs y estado
├── LICENSE                         # Licencia MIT (provisional hasta verificación final)
├── THIRD_PARTY_NOTICES.md          # Licencias verificadas en fuentes oficiales
├── ROADMAP.md                      # Estado real por hitos (M1–M7)
├── bin/
│   └── omega-ctl                   # CLI unificada (init|start|stop|restart|boot|status|doctor|set-pin|rotate-hub-key|modules|render|supervise|logrotate|backup)
├── docs/
│   ├── 02-ARCHITECTURE.md          # Arquitectura vigente (Rev. 2)
│   ├── M1-M2-REPORT.md             # Informe de implementación, pruebas reales y métricas
│   └── private/                    # Excluido en .gitignore (auditoría privada de desarrollo)
├── omega_server/
│   ├── __init__.py
│   ├── core/
│   │   ├── config.py               # JSON versionado (schema v1), rutas XDG, validación de puertos
│   │   ├── capabilities.py         # Detección Android/Termux/Linux, root, boot_id, /proc, sysfs
│   │   ├── auth.py                 # PIN PBKDF2-SHA256 200k, lockout persistente, Hub SSO v2 + fallback session_epoch
│   │   ├── server.py               # OmegaHTTPServer (anti-100% CPU, concurrencia acotada, timeouts, cabeceras)
│   │   ├── tls.py                  # Certificados X.509 v3 con SAN verificables con TLS estricto
│   │   ├── network.py              # Detección LAN RFC1918, puertos libres y validación de subred
│   │   ├── registry.py             # Registro modular (distingue módulos implementados M1-M2 vs planificados)
│   │   ├── process.py              # Verificación /proc, flock, paradas manuales ligadas a boot_id/session_epoch
│   │   ├── notifier.py             # Notificador base (log local + hook extensible)
│   │   ├── i18n.py                 # Catálogos bilingües EN/ES
│   │   └── web_panel.py            # Gate común Hub SSO v2 + arranque loopback
│   ├── modules/
│   │   ├── hub/                    # Generador Caddyfile + Dashboard Hub + Proxy HTTPS TLS integrado
│   │   ├── services/               # Gestor de servicios y puertos + API Hub SSO (/api/hub/*)
│   │   └── monitor/                # Monitor de sistema honesto (muestra "No disponible" si Android restringe)
│   ├── ops/
│   │   ├── supervisor.py           # Supervisión single-instance, anti-duplicados, recuperación y guardia CPU
│   │   ├── logrotate.py            # Rotación y truncado en sitio (mismo inodo) para eMMC
│   │   ├── diagnostics.py          # `omega-ctl doctor`
│   │   └── backup.py               # Exportación local sin secretos por defecto
│   └── web/
│       ├── i18n/{en,es}.json
│       └── shared/{theme.css,common.js}
└── tests/
    ├── unit/                       # Pruebas unitarias M1 (config, network, tls, auth, capabilities, registry, i18n)
    ├── security/                   # Pruebas de seguridad (SSO, boot_id ausente, CSRF, header spoofing, lockout, higiene)
    └── integration/                # Pruebas reales en entorno Linux aislado (loopback, HTTPS proxy, fallos, puertos, RAM/CPU)
```

---

## 5. Seguridad y Protección de Cabeceras en el Proxy HTTPS

Tanto la plantilla `Caddyfile` (para Caddy v2) como el proxy HTTPS integrado (`omega_server.modules.hub.proxy`) aplican:
1. **Eliminación previa de cabeceras falsificadas:** cualquier cabecera `X-Omega-Hub` enviada por el cliente se descarta antes de inyectar el valor real de `HUB_PROVENANCE`.
2. **Aislamiento de backends:** `services` y `monitor` escuchan únicamente en `127.0.0.1:<puerto>`, rechazando con `403` toda petición sin cabecera de procedencia válida.
3. **Protección CSRF:** todas las rutas mutadoras (`POST`) verifican `Origin` exacto contra el origen HTTPS del Hub (rechazando ausente, `null` u otro origen) y cookie `SameSite=Strict`.
4. **TLS estricto:** los certificados generados incluyen `subjectAltName` (`IP:127.0.0.1`, `DNS:localhost` y la IP LAN configurada), `basicConstraints=CA:TRUE` y `extendedKeyUsage=serverAuth`, permitiendo verificación TLS estricta en clientes y pruebas sin desactivar nunca la validación.
