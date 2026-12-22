# Informe de Revisión y Correcciones M8 — Omega Server

> **Alcance:** Consolidación local de los **13 hallazgos** (M8.1 bloqueantes 1–6 y M8.2 funcionales 7–13) identificados en la auditoría de Hermes, validación aislada M8.3 con **Caddy 2.6.2 real** y **`python_tls`**, y actualización documental M8.4.
> **Estado:** Listo para **segunda auditoría independiente por Hermes**. **NO** se declara el proyecto cerrado para producción ni publicación hasta completar dicha auditoría y la validación física pendiente en hardware Android/Termux.
> **Restricciones respetadas:** Desarrollo exclusivo en `~/omega-server`, `~/omega/Omega` intacto (solo consulta), sin commits en `main`, sin `push`, sin remotos, sin `sudo`, sin instalaciones globales y sin tocar dispositivos ni interfaces reales.

---

## 1. Estado Inicial, Respaldo Pre-M8 y Reproducción Previa

Antes de modificar ningún archivo de `~/omega-server`:
1. Se conservó copia recuperable completa del estado pre-M8 (`omega-server-pre-m8-backup.tar.gz`, `1.5 MB`, fuera del repositorio).
2. Se verificó el baseline original (`27 / 27` pruebas previas en verde) y se extrajo un binario unprivileged de **Caddy 2.6.2** en `/tmp/omega-m8-caddy/rootfs/usr/bin/caddy` (mediante `apt-get download` + `dpkg-deb -x`, sin `sudo` ni instalación global).
3. Se reprodujeron con evidencia real los fallos reportados:
   - **#1 (Caddy 2.6.2 SSO):** Reproducido `403 {"error": "Invalid Hub provenance header."}` en `POST /services/api/hub/login` bajo Caddy 2.6.2 (y adicionalmente detectado un segundo fallo en perfil `full`: `SSLCertVerificationError` porque `adguard.crt` compartía SAN `IP:127.0.0.1` con `omega-server.crt`).
   - **#2 (AdGuard YAML):** Reproducido `customadmin_preserved: false` tras `omega-ctl render`.
   - **#5 (Huérfanos):** Reproducido PID de `hosts` vivo tras `omega-ctl modules --disable hosts` y todavía vivo tras `uninstall.sh --non-interactive`.
   - **#6 (Falsos éxitos):** Reproducido `omega-ctl doctor --json` devolviendo `rc = 0` y `ok = true` con todos los servicios detenidos.
   - **#7 (CPU watcher):** Reproducido `cpu_available: false, cpu_pct: null` en dos ejecuciones consecutivas separadas de `omega-ctl watch cpu`.
   - **#8 (Hosts):** Reproducido `"PC Sala"` + `"PC-Sala"` sobrescribiendo silenciosamente (`count = 1`).
   - **#12 (PIN):** Reproducido `set_pin(" 123456 ")` aceptado (`true`) pero login tras `.trim()` rechazado (`false`).
   - **#13 (CI `bash -n`):** Reproducido `bash -n good.sh bad.sh` devolviendo `rc = 0` pese a error de sintaxis en `bad.sh`.

---

## 2. Detalle de los 13 Hallazgos, Causa Raíz, Solución y Pruebas

### M8.1 — Bloqueantes

#### Hallazgo 1 — Caddy SSO (`403 Invalid Hub provenance header`)
- **Diagnóstico y causa raíz:**
  1. Al incluir simultáneamente `header_up -X-Omega-Hub` y `header_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}` dentro del mismo bloque `reverse_proxy`, Caddy 2.6.2 compila ambos en `headers.request.delete` y `headers.request.set`; en `HeaderOps.ApplyTo()`, `delete` se aplica **después** de `set`, borrando la cabecera de procedencia antes de enviarla al backend en `127.0.0.1`.
  2. Hallazgo adicional descubierto en perfil `full` bajo Caddy 2.6.2: `adguard.crt` incluía `IP:127.0.0.1` en su SAN, haciendo que el selector TLS de Caddy sirviera `adguard.crt` en conexiones IP al puerto del Hub.
  3. Sin `admin off` en el bloque global de Caddy, el puerto `:2019` podía colisionar entre instancias aisladas.
- **Archivos y líneas modificados:**
  - `omega_server/modules/hub/__init__.py` (L45–60, L84–95): añadido `admin off`, `request_header -X-Omega-Hub` a nivel de sitio (etapa anterior al enrutado) y únicamente `header_up X-Omega-Hub {env.OMEGA_HUB_PROVENANCE}` dentro de `reverse_proxy`.
  - `omega_server/core/tls.py` (L15–146): parámetro `include_ip_san: bool = True` para emitir certificados SAN solo DNS cuando corresponda.
  - `omega_server/modules/adguard/__init__.py` (L358–371): `ensure_adguard_tls_cert()` usa `include_ip_san=False`.
- **Pruebas añadidas:** `tests/integration/test_m8_caddy_and_lifecycle.py` (`test_m8_full_parity_real_caddy_2_6_2` y `test_m8_full_parity_python_tls`), más actualización de `tests/unit/test_core.py`.
- **Antes vs. Después:** Antes: `403 Invalid Hub provenance header` (y `SSLCertVerificationError` en `full`) en Caddy 2.6.2. Después: `200 OK` en login SSO, `401` ante `X-Omega-Hub` falsificada por cliente y paneles operativos con validación TLS estricta en **Caddy 2.6.2 real** y **`python_tls`**.

#### Hallazgo 2 — AdGuard pierde configuración personalizada (`AdGuardHome.yaml`)
- **Diagnóstico y causa raíz:** `write_hub_artifacts()` llamaba a `write_adguard_config()`, que reescribía `AdGuardHome.yaml` completo desde la plantilla en cada `render`, `boot`, `restart` y `update`, borrando `users`, `filters`, `user_rules` y `upstream_dns`.
- **Archivos y líneas modificados:**
  - `omega_server/modules/adguard/__init__.py` (L143–356): separadas `init_adguard_config()` (solo inicializa si no existe), `sync_adguard_config()` (actualiza únicamente `http.address`, `dns.bind_hosts` y `dns.port` preservando todas las demás secciones, creando `AdGuardHome.yaml.bak` antes de migrar, y poniendo en cuarentena `AdGuardHome.yaml.corrupt.<ts>` con recuperación automática si está corrupto) y `restore_adguard_backup()`.
  - `omega_server/modules/hub/__init__.py` (L318–322) y `bin/omega-ctl` (L352–355, comando `adguard-restore-backup`).
- **Pruebas añadidas:** `test_f2_adguard_yaml_preserves_custom_settings_and_recovers` (unitaria: preservación, migración de puertos, backup, corrupción y recuperación) + verificación en `test_m8_full_parity_*` sobre `render`, `restart adguard` y `update --restart`.
- **Antes vs. Después:** Antes: `customadmin_preserved: false`. Después: usuarios, filtros, reglas y upstreams intactos en `render`, `restart`, `boot` y `update`, con respaldo recuperable.

#### Hallazgo 3 — DNS real de AdGuard Home (sin declarar DNS disponible por el proxy)
- **Diagnóstico y causa raíz:** El módulo solo arrancaba el proxy HTTPS aislado y `service_status("adguard")` marcaba `active: true` únicamente por estar abierto el puerto del proxy, sin gestionar el binario `AdGuardHome` ni comprobar DNS.
- **Archivos y líneas modificados:**
  - `omega_server/modules/adguard/__init__.py` (L88–104, L424–635): detección de binario (con `OMEGA_ADGUARD_BIN` para dobles de prueba aislados), `start_adguard_binary()`, `stop_adguard_binary()`, `find_adguard_binary_pids()`, sonda UDP RFC 1035 real `probe_dns_udp()`, y `adguard_status()` separando `proxy`, `backend`, `dns` y `overall_state` (`operational` solo si proxy + backend + consulta DNS UDP real responden; `degraded_no_binary` / `degraded_proxy_only` / `degraded_dns_unreachable` en caso contrario).
  - `omega_server/modules/services/__init__.py` (L56–62, L102–116, L168–202, L264–274), `omega_server/ops/supervisor.py` (L133–153), `bin/omega-ctl` (L349–351, `adguard-status`).
- **Pruebas añadidas:** `test_f3_adguard_udp_dns_probe_and_honest_degradation` (sonda UDP real contra responder RFC 1035 sintético y fallo al parar) + prueba de ciclo de vida completo con doble ejecutable sintético `AdGuardHome-double` en `test_m8_caddy_and_lifecycle.py` (y degradación explícita `optional_unavailable: ["adguard"]` cuando el binario no existe).
- **Antes vs. Después:** Antes: reportaba `active: true` sin binario ni DNS. Después: sin binario reporta `degraded_no_binary` y `dns.operational: false`; con doble/binario activo + DNS respondiendo reporta `operational` y detiene ambos procesos limpiamente.

#### Hallazgo 4 — WireGuard (perfiles JSON vs. interfaz local y reconciliación)
- **Diagnóstico y causa raíz:** Crear, borrar y limpiar caducados solo modificaban `wireguard.json` sin diferenciar generación local de perfiles frente a aplicación en una interfaz `wg`, ni rastrear operaciones pendientes o errores de permisos.
- **Archivos y líneas modificados:**
  - `omega_server/modules/wireguard/__init__.py` (L1–626): modo explícito `apply_to_interface` (`profile_only` por defecto vs. `local_interface` opcional), `find_wg_binary()` (con `OMEGA_WG_BIN` para dobles aislados), estados por peer (`profile_only`, `pending_apply`, `applied`, `apply_failed`, `pending_revoke`, `revoke_failed`), `reconcile_interface()`, retención de errores en fallos de revocación sin borrado silencioso, `sweep_expired_guests()` honesto e interfaz web actualizada con insignias de modo/sincronización y botón Reconciliar.
  - `bin/omega-ctl` (L346–348, comando `wg-reconcile`).
- **Pruebas añadidas:** `test_f4_wireguard_reconciliation_with_isolated_wg_double` usando doble ejecutable `fake-wg` en directorio temporal (cubre `profile_only`, aplicación `local_interface`, error `Operation not permitted` preservando `revoke_failed`, reconciliación posterior y revocación de invitado caducado).
- **Antes vs. Después:** Antes: cualquier cambio en JSON parecía operativo/revocado. Después: distinción explícita entre perfil local y reconciliación real, sin ocultar errores de permisos.

#### Hallazgo 5 — Procesos huérfanos al deshabilitar módulos y al desinstalar
- **Diagnóstico y causa raíz:** (a) `omega-ctl modules --disable` no detenía procesos vivos; (b) `omega-ctl stop` solo recorría módulos habilitados; (c) `uninstall.sh` ocultaba errores con `|| true` y borraba archivos aun con procesos vivos; (d) adicionalmente, durante las pruebas se descubrió que `terminate_pids()` comprobaba `Path(f"/proc/{pid}").exists()`, devolviendo falso fallo ante procesos ya muertos en estado zombi (`Z`).
- **Archivos y líneas modificados:**
  - `omega_server/core/process.py` (L232–270): `_pid_is_alive_non_zombie()` en `terminate_pids()`.
  - `omega_server/modules/services/__init__.py` (L71–89, L260–308): `find_all_instance_processes()`, `find_orphan_disabled_processes()`, `stop_all_instance_services()` y verificación post-parada.
  - `omega_server/ops/supervisor.py` (L111–118): limpia huérfanos deshabilitados.
  - `bin/omega-ctl` (L115–132, L218–232, L306–309): `modules --disable` detiene y verifica antes de guardar; `stop --verify-clean` detiene habilitados y huérfanos deshabilitados fallando si queda algún PID.
  - `uninstall.sh` (L26–43): ejecuta `omega-ctl stop --no-manual-mark --verify-clean` sin `|| true` y aborta sin quitar hooks ni purgar datos si no garantiza parada segura.
- **Pruebas añadidas:** Verificación en `test_m8_full_parity_*` (deshabilitar `hosts` mata PID al instante; huérfano manual detectado por `doctor` y detenido por `uninstall.sh`) + `test_m8_uninstall_aborts_purge_when_stop_fails` (confirma cancelación de `--purge-data` y conservación intacta si falla la parada).
- **Antes vs. Después:** Antes: PID de `hosts` sobrevivía a `--disable` y a `uninstall.sh`. Después: `0` procesos huérfanos y aborto seguro de purga si falla la parada.

#### Hallazgo 6 — Falsos éxitos en `doctor`, instalador y `omega-ctl update`
- **Diagnóstico y causa raíz:** `diagnostics.py` marcaba servicios caídos como `severity="warn"` devolviendo `ok: true` (`rc = 0`); `wizard.py` y `omega-ctl update` no distinguían instalación/configuración válida frente a fallo de arranque o reinicio.
- **Archivos y líneas modificados:**
  - `omega_server/ops/diagnostics.py` (L1–108): separa `config_ok`, `operational_ok`, `services_summary` (`running`, `stopped_or_failed`, `optional_unavailable`, `orphans`) y parámetro `config_only`.
  - `installer/wizard.py` (L268–317): separa `install_ok`, `start_requested`, `start_ok`, `failed_starts`, `optional_unconfigured` y devuelve código distinto de cero si `--start` falla.
  - `bin/omega-ctl` (L175–188, L265–292, L320–322): `doctor [--config-only]` y `update --restart` propagan fallos reales en JSON, mensajes y código de salida.
- **Pruebas añadidas:** `test_f6_doctor_never_reports_ok_when_enabled_services_are_down` y `test_m8_install_start_failure_never_reports_false_success`.
- **Antes vs. Después:** Antes: `doctor` devolvía `ok=true, rc=0` con todo caído. Después: `ok=false, operational_ok=false, rc=1` (y `config_ok=true` con `--config-only`).

---

### M8.2 — Funcionales

#### Hallazgo 7 — CPU watcher pierde muestra anterior entre ejecuciones separadas
- **Diagnóstico y causa raíz:** `_PREV_STAT` vivía solo en memoria de proceso; cada invocación de `cron` / `omega-ctl watch cpu` empezaba con `_PREV_STAT = None` devolviendo siempre `cpu_available: false`.
- **Archivos y líneas modificados:**
  - `omega_server/modules/monitor/__init__.py` (L116–128): extraída `read_proc_stat_counters()`.
  - `omega_server/modules/watchers/cpu.py` (L14–160): persiste `prev_stat` (`total`, `idle`, `boot_epoch`, `ts`) en `state/watcher_cpu.json` (`0600`), detecta reinicios/deltas inválidos, realiza ventana corta solo en arranque frío y degrada honestamente a `cpu_available: false` si SELinux bloquea `/proc/stat`.
- **Pruebas añadidas:** `test_f7_cpu_watcher_persists_across_processes_and_handles_reboots_and_selinux` (incluyendo dos subprocesos reales independientes de `omega-ctl watch cpu`).
- **Antes vs. Después:** Antes: `cpu_available: false, cpu_pct: null` siempre. Después: delta real persistente entre procesos (`sample_mode: "persisted_delta"`), reinicio limpio tras cambio de `boot_epoch` y honestidad ante bloqueo SELinux.

#### Hallazgo 8 — Colisión silenciosa de slugs en Hosts (`PC Sala` vs. `PC-Sala`)
- **Diagnóstico y causa raíz:** Ambos nombres generaban `pc-sala` y `upsert_host()` sobrescribía silenciosamente el registro previo.
- **Archivos y líneas modificados:**
  - `omega_server/modules/hosts/__init__.py` (L45–63, L139–179, L266–360, L467–525): `_allocate_unique_slug()`, `create_host()` (`201 Created`, `409 Conflict` ante ID explícito duplicado), `update_host()` (`PUT /api/hosts/<id>`), botón Editar en UI y `do_PUT` añadido en `omega_server/modules/hub/proxy.py` (L172–173).
- **Pruebas añadidas:** `test_f8_hosts_unique_slugs_and_no_silent_overwrite` + verificación HTTP end-to-end (`201`, `409`, `PUT 200`) en `test_m8_full_parity_*`.
- **Antes vs. Después:** Antes: `count = 1` (sobrescritura silenciosa). Después: `pc-sala` y `pc-sala-2` coexisten con edición explícita `PUT`.

#### Hallazgo 9 — Ambient streaming progresivo, memoria acotada y `Range` también en `python_tls`
- **Diagnóstico y causa raíz:** `ambient` leía el archivo completo en RAM (`target.read_bytes()`) sin soporte `Range`, y `hub/proxy.py` leía toda la respuesta en RAM (`resp.read()`) antes de enviarla al cliente.
- **Archivos y líneas modificados:**
  - `omega_server/modules/ambient/__init__.py` (L28–67, L318–383): `parse_byte_range()` RFC 7233, `_stream_audio()` en bloques de `64 KiB` con `Accept-Ranges: bytes`, `206 Partial Content`, `416 Range Not Satisfiable`, `do_HEAD` y cierre limpio ante cancelación de cliente.
  - `omega_server/modules/hub/proxy.py` (L133–175): streaming progresivo de respuestas upstream en bloques de `64 KiB` sin buffering completo en memoria y manejo limpio de desconexiones.
- **Pruebas añadidas:** `test_f9_ambient_byte_range_parser` + prueba real con archivo de `4 MiB` (`HEAD`, `Range` en offset `2 MiB` → `206`, fuera de rango → `416` y cancelación a mitad de descarga) en **ambos motores (`python_tls` y `Caddy 2.6.2`)**.
- **Antes vs. Después:** Antes: `200` completo en memoria, sin seek ni `206`. Después: streaming `64 KiB`, `206`/`416` y resistencia a cancelaciones en ambos proxies.

#### Hallazgo 10 — Telegram unificado entre instalación, `start`, `boot` y `doctor`
- **Diagnóstico y causa raíz:** El perfil `full` activaba `telegram_bot` sin credenciales, el instalador lo omitía silenciosamente en `--start`, y `start`/`boot` intentaban lanzarlo fallando tras 6 s.
- **Archivos y líneas modificados:**
  - `omega_server/modules/telegram_bot/__init__.py` (L34–60, L223–237): `telegram_config_status()` verificando token + allowlist (*fail-closed*).
  - `installer/wizard.py` (L164–178), `omega_server/modules/services/__init__.py` (L117–127, L161–165), `omega_server/ops/supervisor.py` (L128–132), `omega_server/ops/diagnostics.py` (L77–80) y `bin/omega-ctl` (L59–61, L104–112).
- **Pruebas añadidas:** `test_f10_telegram_config_status_and_refusal_when_unconfigured` + verificación en `test_m8_full_parity_*` y `test_m8_install_start_failure_never_reports_false_success`.
- **Antes vs. Después:** Antes: habilitado roto en `full`. Después: permanece deshabilitado e informado como `optional_unconfigured` en `full` si faltan credenciales; si se fuerza sin configurar, rechaza arrancar al instante y nunca aparece operativo.

#### Hallazgo 11 — Paridad AdGuard entre Caddy y `python_tls`
- **Diagnóstico y causa raíz:** En Caddy faltaba el filtrado selectivo de `__Host-omega_sess` (preservando `agh_session`), el rechazo `421 Misdirected Request` para `Host` incorrecto y el aislamiento de SAN DNS sin IP en `adguard.crt`.
- **Archivos y líneas modificados:**
  - `omega_server/modules/adguard/__init__.py` (L358–420): `ensure_adguard_tls_cert(..., include_ip_san=False)` y `render_adguard_caddy_block()` en `https://:<port>` con `@adguard_host`, `request_header -X-Omega-Hub`, filtrado regex `Cookie` usando captura vacía `$1` (verificado en Caddy 2.6.2 donde `""` vacío se interpretaba como `set`) y respuesta `421` en el bloque por defecto.
- **Pruebas añadidas:** Paridad idéntica verificada con backend sintético en `test_m8_full_parity_python_tls` y `test_m8_full_parity_real_caddy_2_6_2`.
- **Antes vs. Después:** Antes: Caddy no filtraba `__Host-omega_sess` ni devolvía `421`. Después: paridad exacta en ambos motores (`421` en `Host` erróneo, `X-Omega-Hub` y `__Host-omega_sess` eliminados, `agh_session` preservada).

#### Hallazgo 12 — Validación unificada de PIN (espacios exteriores)
- **Diagnóstico y causa raíz:** `set_pin()` aceptaba espacios al inicio/final mientras la UI web aplicaba `.trim()`.
- **Archivos y líneas modificados:**
  - `omega_server/core/auth.py` (L192–212): `validate_pin_format()` rechaza espacios exteriores y caracteres de control.
  - `installer/wizard.py` (L205–208) y `omega_server/modules/hub/__init__.py` (L259–262): la UI web envía el valor exacto y avisa explícitamente ante espacios exteriores.
- **Pruebas añadidas:** `test_f12_pin_validation_rejects_outer_whitespace_consistently`.
- **Antes vs. Después:** Antes: PIN con espacios aceptado al crear e imposible de usar en web. Después: validación idéntica en instalador, CLI y web.

#### Hallazgo 13 — CI `bash -n` con múltiples argumentos
- **Diagnóstico y causa raíz:** `bash -n s1.sh s2.sh` solo analiza sintaxis del primer archivo.
- **Archivos y líneas modificados:** `.github/workflows/ci.yml` (L26–43): bucle `for script in ...; do bash -n "$script"; done`, `python3 -m py_compile bin/omega-ctl` y `node --check omega_server/web/shared/common.js`.
- **Pruebas añadidas:** `test_f13_ci_workflow_checks_each_shell_script_individually` y `test_m8_3_javascript_syntax_shared_and_inline_panels` (valida `common.js` y los `<script>` inline de los 8 paneles HTML con `node --check`).

---

## 3. Resultados Reales de Validación M8.3 (Linux Aislado — TLS Estricto)

- **Compilación Python (`compileall` + `py_compile bin/omega-ctl`):** `0` errores.
- **Sintaxis Shell individual (`bash -n` sobre los 6 scripts `.sh`):** `0` errores.
- **Sintaxis JavaScript (`node --check` sobre `common.js` + `<script>` inline de los 8 paneles):** `0` errores.
- **Suite completa (`python3 -m unittest discover -s tests -t . -v`):** **`42 / 42 PASS` (`OK` en `62.12 s`)**, 0 fallos, 0 omitidas.
- **Higiene del repositorio (`test_repo_hygiene.py`):** `0` secretos, `0` datos personales, `0` CDNs, `0` `telebot`, `0` archivos runtime.
- **Procesos residuales tras pruebas:** `0` procesos propios (`omega_server`, `caddy` o dobles).

### Consumo Medido Post-M8 (Reposo 3 s en Entorno Aislado Linux)

| Escenario | Motor HTTPS | Procesos | Arranque + init | RAM RSS total | CPU total | Estado `doctor` |
|---|---|---:|---:|---:|---:|---|
| `minimal` | `python_tls` | `3` | `0.86 s` | **`79.00 MB`** | **`0.00 %`** | `ok=true` |
| `minimal` | **Caddy 2.6.2 real** | `3` | `0.89 s` | **`86.95 MB`** | **`0.00 %`** | `ok=true` |
| `standard` | `python_tls` | `6` | `1.42 s` | **`158.05 MB`** | **`0.00 %`** | `ok=true` |
| `full` *(sin bin AdGuard)* | `python_tls` | `9` | `2.19 s` | **`236.70 MB`** | **`0.00 %`** | `ok=true` *(AdGuard en `optional_unavailable`)* |
| `full` *(sin bin AdGuard)* | **Caddy 2.6.2 real** | `8` | `1.90 s` | **`217.57 MB`** | **`0.00 %`** | `ok=true` *(AdGuard en `optional_unavailable`)* |

---

## 4. Diferenciación Clara: Implementación, Dobles de Prueba y Validación Física Pendiente

| Capacidad | Estado actual | Tipo de verificación ejecutada | Pendiente en hardware físico |
|---|---|---|---|
| Hub HTTPS, SSO v2, CSRF, anti-spoofing (`python_tls` y **Caddy 2.6.2 real**) | Implementado y verificado | Funcionamiento real en Linux aislado | Instalación de `omega-server.crt` en navegador móvil real sobre Wi-Fi LAN |
| Hosts/WoL, Netwatch, Speedtest, Ambient (`Range`/`206`), Supervisor, Watchers, Instalador/Desinstalador | Implementado y verificado | Funcionamiento real en Linux aislado | Comportamiento real de Termux:Boot, Doze, Phantom Process Killer, `termux-wake-lock` y altavoz Android (`termux-media-player`/`mpv`) |
| AdGuard Home (YAML preservado, proxy HTTPS aislado, lifecycle de binario y sonda DNS UDP) | Implementado | **Doble de prueba sintético** (`AdGuardHome-double` con HTTP + UDP RFC 1035) + Caddy/python_tls reales | Binario real `AdGuardHome` ARM64 en Android/Termux, resolución real LAN sin root (`5335`) y con root (`53`) |
| WireGuard (`profile_only` y `local_interface`) | Implementado | **Doble de prueba sintético** (`fake-wg` vía `OMEGA_WG_BIN`) sin tocar interfaces del SO | Interfaz kernel real `wg0` con `wireguard-tools` y privilegios reales en Android/Linux |
| SELinux sin `boot_id` y métricas restringidas (`/proc/stat`, batería, térmicas) | Implementado | Simulación unitaria + VM Linux sin batería/térmicas | SELinux enforcing real en Android 10–14 (`sysfs` batería real y `termux-battery-status`) |

### Limitaciones Restantes Conocidas
1. Sin root en Android/Linux, DNS en puerto `53` no es vinculable; AdGuard sin root requiere cliente/router que apunte al puerto configurable (por defecto `5335`) o reenvío externo.
2. En modo `local_interface` de WireGuard, la aplicación en kernel requiere que la interfaz ya exista y que el proceso cuente con permisos sobre `wg set` (por seguridad, Omega Server no crea interfaces ni altera tablas de enrutado).
3. El respaldo pre-M8 queda almacenado fuera del repositorio; la licencia `MIT` en `LICENSE` sigue siendo provisional pendiente de confirmación definitiva del autor.

---

## 5. Instrucciones Reproducibles para la Segunda Revisión Independiente de Hermes

```bash
cd ~/omega-server

# 1. Extraer Caddy 2.6.2 de forma aislada y sin root (opcional si ya está en PATH)
mkdir -p /tmp/omega-m8-caddy
(cd /tmp/omega-m8-caddy && apt-get download caddy && dpkg-deb -x caddy_*.deb rootfs)
/tmp/omega-m8-caddy/rootfs/usr/bin/caddy version

# 2. Compilación Python (incluyendo bin/omega-ctl), sintaxis Shell individual y JS
python3 -m compileall -q omega_server installer tests
python3 -m py_compile bin/omega-ctl
for s in install.sh uninstall.sh installer/templates/shortcuts/*.sh installer/templates/wireguard/*.sh; do
  echo "Checking $s"
  bash -n "$s"
done
node --check omega_server/web/shared/common.js

# 3. Ejecutar suite completa (42 pruebas: 27 originales + 15 regresiones/integración M8 con Caddy 2.6.2 y python_tls)
python3 -m unittest discover -s tests -t . -v

# 4. Verificar cero procesos residuales e integridad de repositorios
pgrep -af "omega_server\.modules|omega-m8-caddy" || echo "ZERO_RESIDUAL_PROCS"
git -C ~/omega/Omega status --short
git -C ~/omega-server status --short
git -C ~/omega-server remote -v
```
