"""Interactive & non-interactive bilingual installer wizard for Omega Server (M5)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shlex
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer.checks import (  # noqa: E402
    install_termux_packages,
    missing_termux_packages,
    resolve_non_conflicting_ports,
    run_preflight,
)
from omega_server import __version__  # noqa: E402
from omega_server.core.auth import generate_hub_keys, init_session_epoch, set_pin, validate_pin_format  # noqa: E402
from omega_server.core.config import (  # noqa: E402
    OmegaPaths,
    atomic_write_text,
    load_config,
    resolve_paths,
    save_config,
    validate_config,
    write_env_file,
)
from omega_server.core.network import find_free_port, is_private_lan_ip  # noqa: E402
from omega_server.core.registry import MODULES, MODULES_BY_ID, PROFILES, profile_module_ids  # noqa: E402
from omega_server.core.tls import ensure_tls_certificate  # noqa: E402
from omega_server.modules.adguard import (  # noqa: E402
    adguard_yaml_backup_path, adguard_yaml_path, find_adguard_binary, validate_adguard_config,
)
from omega_server.modules.hub import write_hub_artifacts  # noqa: E402
from omega_server.modules.services import find_all_instance_processes, start_service, stop_all_instance_services  # noqa: E402
from omega_server.modules.telegram_bot import telegram_config_status  # noqa: E402
from omega_server.ops.diagnostics import run_doctor  # noqa: E402

MAX_PROMPT_RETRIES = 3

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "banner": "Omega Server Installer — Safe-by-default Android/Termux & Linux home server",
        "detected": "Environment detected",
        "server_name": "Server display name",
        "lan_ip": "LAN IP to bind HTTPS Hub",
        "profile": "Select profile (minimal / standard / full)",
        "invalid_profile": "Invalid profile. Choose one of: minimal, standard, full.",
        "hub_port": "Hub HTTPS port (1024-65535)",
        "invalid_port": "Invalid port. Enter an integer between 1024 and 65535.",
        "pin_prompt": "Create Hub PIN (min {min_len} chars): ",
        "pin_confirm": "Confirm Hub PIN: ",
        "pin_mismatch": "PINs do not match.",
        "invalid_pin": "Invalid PIN",
        "pin_attempts_exceeded": "Too many invalid PIN attempts.",
        "adguard_missing_prompt": "AdGuardHome binary is not installed. Enable AdGuard HTTPS proxy anyway? [y/N]: ",
        "install_boot": "Configure Termux:Boot auto-start and Widget shortcuts inside $HOME? [Y/n]: ",
        "start_now": "Start Omega Server now and run doctor verification? [Y/n]: ",
        "done": "Installation completed safely! No router ports were opened.",
    },
    "es": {
        "banner": "Instalador de Omega Server — Servidor doméstico seguro por defecto para Android/Termux y Linux",
        "detected": "Entorno detectado",
        "server_name": "Nombre visible del servidor",
        "lan_ip": "IP LAN donde escuchará el Hub HTTPS",
        "profile": "Selecciona perfil (minimal / standard / full)",
        "invalid_profile": "Perfil inválido. Elige uno de: minimal, standard, full.",
        "hub_port": "Puerto HTTPS del Hub (1024-65535)",
        "invalid_port": "Puerto inválido. Introduce un número entero entre 1024 y 65535.",
        "pin_prompt": "Crea el PIN del Hub (mín. {min_len} caracteres): ",
        "pin_confirm": "Confirma el PIN del Hub: ",
        "pin_mismatch": "Los PINs no coinciden.",
        "invalid_pin": "PIN inválido",
        "pin_attempts_exceeded": "Demasiados intentos inválidos de PIN.",
        "adguard_missing_prompt": "El binario AdGuardHome no está instalado. ¿Activar el proxy HTTPS de AdGuard igualmente? [s/N]: ",
        "install_boot": "¿Configurar arranque automático Termux:Boot y accesos Widget dentro de $HOME? [S/n]: ",
        "start_now": "¿Iniciar Omega Server ahora y ejecutar verificación doctor? [S/n]: ",
        "done": "¡Instalación completada de forma segura! No se ha abierto ningún puerto en el router.",
    },
}


def _s(lang: str, key: str) -> str:
    return STRINGS.get(lang, STRINGS["en"]).get(key, key)


def _prompt(label: str, default: str) -> str:
    raw = input(f"{label} [{default}]: ").strip()
    return raw if raw else default


def _prompt_yes_no(prompt_text: str, default: bool = True) -> bool:
    raw = input(prompt_text).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "s", "si", "sí")


def _detect_termux_prefix() -> str:
    env_prefix = (os.environ.get("PREFIX") or "").strip().rstrip("/")
    default_termux_prefix = "/data/data/com.termux/files/usr"
    if env_prefix and (
        "com.termux" in env_prefix
        or bool(os.environ.get("TERMUX_VERSION"))
        or Path(env_prefix, "bin", "bash").is_file()
    ):
        return env_prefix
    if Path(default_termux_prefix, "bin", "bash").is_file():
        return default_termux_prefix
    return ""


def install_autostart_scripts(paths: OmegaPaths, *, home_dir: Path | None = None) -> dict[str, str]:
    """Install Termux:Boot script and Termux:Widget shortcuts strictly inside $HOME."""
    home = Path(home_dir or os.environ.get("HOME") or Path.home()).expanduser()
    ctl = paths.repo_dir / "bin" / "omega-ctl"
    created: dict[str, str] = {}

    termux_prefix = _detect_termux_prefix()
    q_repo = shlex.quote(str(paths.repo_dir))
    q_cfg = shlex.quote(str(paths.config_dir))
    q_data = shlex.quote(str(paths.data_dir))
    q_state = shlex.quote(str(paths.state_dir))
    q_ctl = shlex.quote(str(ctl))

    if termux_prefix:
        q_prefix = shlex.quote(termux_prefix)
        shebang = f"#!{termux_prefix}/bin/bash"
        termux_env_lines = (
            f"export PREFIX={q_prefix}\n"
            'export PATH="$PREFIX/bin:${PATH:-}"\n'
            'PY_BIN="$PREFIX/bin/python3"\n'
            '[ -x "$PY_BIN" ] || PY_BIN="python3"'
        )
        py_cmd = '"$PY_BIN"'
    else:
        shebang = "#!/usr/bin/env bash"
        termux_env_lines = ""
        py_cmd = "python3"

    boot_dir = home / ".termux" / "boot"
    boot_dir.mkdir(parents=True, exist_ok=True)
    boot_script = boot_dir / "omega-server-boot.sh"
    boot_lines = [
        shebang,
        "# Generated by Omega Server Installer — auto-start on Termux:Boot",
        "set -euo pipefail",
    ]
    if termux_env_lines:
        boot_lines.append(termux_env_lines)
    boot_lines.extend([
        f"export OMEGA_REPO_DIR={q_repo}",
        f"export OMEGA_CONFIG_DIR={q_cfg}",
        f"export OMEGA_DATA_DIR={q_data}",
        f"export OMEGA_STATE_DIR={q_state}",
        'mkdir -p "$OMEGA_STATE_DIR/logs"',
        'exec >>"$OMEGA_STATE_DIR/logs/boot.log" 2>&1',
        "command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true",
        f"{py_cmd} {q_ctl} boot",
    ])
    atomic_write_text(boot_script, "\n".join(boot_lines) + "\n", mode=0o700)
    created["termux_boot"] = str(boot_script)

    shortcuts_dir = home / ".shortcuts"
    shortcuts_dir.mkdir(parents=True, exist_ok=True)
    tpl_dir = paths.repo_dir / "installer" / "templates" / "shortcuts"
    for tpl_name, dst_name in (("server-mode.sh", "omega-server-mode.sh"), ("normal-mode.sh", "omega-normal-mode.sh")):
        src = tpl_dir / tpl_name
        dst = shortcuts_dir / dst_name
        if src.is_file():
            raw_tpl = src.read_text(encoding="utf-8")
            if termux_prefix and raw_tpl.startswith("#!/usr/bin/env bash\n"):
                raw_tpl = f"{shebang}\n" + raw_tpl[len("#!/usr/bin/env bash\n") :]
            rendered = (
                raw_tpl
                .replace("# __OMEGA_TERMUX_ENV__\n", (termux_env_lines + "\n") if termux_env_lines else "")
                .replace("__OMEGA_PYTHON__", py_cmd)
                .replace("__OMEGA_CTL__", q_ctl)
                .replace("__OMEGA_REPO_DIR__", q_repo)
                .replace("__OMEGA_CONFIG_DIR__", q_cfg)
                .replace("__OMEGA_DATA_DIR__", q_data)
                .replace("__OMEGA_STATE_DIR__", q_state)
            )
            atomic_write_text(dst, rendered, mode=0o700)
            os.chmod(dst, stat.S_IRWXU)
            created[dst_name] = str(dst)

    return created


def _is_port_race_error(module_id: str, msg: str, paths: OmegaPaths) -> bool:
    """Return True when start_service failed due to a TCP port conflict / EADDRINUSE race."""
    if "Port conflict" in msg:
        return True
    if "exited early" in msg:
        log_p = paths.logs_dir / f"{module_id}.log"
        try:
            tail = log_p.read_text(encoding="utf-8", errors="ignore")[-4096:]
        except OSError:
            return False
        if "Address already in use" in tail or "Errno 98" in tail:
            return True
    return False


def _validate_critical_targets(targets: list[Path]) -> list[str]:
    """Return human-readable errors for any symlink (valid or broken) or non-regular critical target."""
    issues: list[str] = []
    for target_p in targets:
        if target_p.is_symlink():
            kind = "symlink" if target_p.exists() else "broken symlink"
            issues.append(f"{target_p} ({kind})")
        elif target_p.parent.is_symlink():
            issues.append(f"{target_p.parent} (parent directory is a symlink)")
        elif os.path.lexists(target_p) and not target_p.is_file():
            issues.append(f"{target_p} (non-regular file)")
    return issues


def _critical_rollback_targets(paths: OmegaPaths, cfg: dict[str, Any]) -> list[Path]:
    targets: list[Path] = [
        paths.config_file,
        paths.auth_file,
        paths.hub_key_file,
        paths.session_epoch_file,
        paths.env_file,
        paths.caddyfile,
        paths.hub_www_dir / "index.html",
        paths.state_dir / "uninstalled.flag",
        adguard_yaml_path(paths),
        adguard_yaml_backup_path(paths),
        paths.certs_dir / "adguard.crt",
        paths.certs_dir / "adguard.key",
        paths.certs_dir / "adguard.crt.bak",
        paths.certs_dir / "adguard.key.bak",
        paths.certs_dir / "omega-server.crt",
        paths.certs_dir / "omega-server.key",
        paths.certs_dir / "omega-server.crt.bak",
        paths.certs_dir / "omega-server.key.bak",
    ]
    net_cfg = cfg.get("network") or {}
    for tls_key in ("tls_cert", "tls_key"):
        raw_tls = str(net_cfg.get(tls_key) or "").strip()
        if raw_tls:
            p_tls = Path(raw_tls)
            if p_tls not in targets:
                targets.append(p_tls)
    return targets


def run_install(args: argparse.Namespace) -> dict[str, Any]:
    paths = resolve_paths()
    is_reinstall = paths.config_file.is_file() and not paths.config_file.is_symlink()
    paths.ensure_dirs()
    pre = run_preflight(paths)
    if not pre["python_ok"]:
        raise RuntimeError(f"Python 3.11+ required, found {pre['python_version']}.")

    # Fail closed BEFORE touching any file or stopping any service if a critical target is a symlink/non-regular file.
    early_issues = _validate_critical_targets([paths.config_file, paths.auth_file, paths.hub_key_file, paths.env_file])
    if early_issues:
        raise RuntimeError(
            "Refusing to install/reinstall: incompatible critical path(s) cannot be safely snapshotted or restored: "
            + "; ".join(early_issues)
        )

    lang = args.lang
    interactive = not args.non_interactive
    caps = pre["capabilities"]
    detected_net = pre["network"]
    existing_cfg = load_config(paths) if is_reinstall else load_config(paths)

    if interactive:
        print(f"\n🛰️  {_s(lang, 'banner')} (v{__version__})\n")
        print(
            f"• {_s(lang, 'detected')}: OS={caps['os_name']} Termux={caps['is_termux']} "
            f"Root={caps['has_root']} boot_id={caps['can_read_boot_id']} "
            f"IP={detected_net['lan_ip']} Caddy={caps['binaries'].get('caddy', False)}"
        )

    server_name = args.server_name
    lan_ip = args.lan_ip or detected_net["lan_ip"] or "127.0.0.1"
    profile = args.profile

    if interactive:
        server_name = _prompt(_s(lang, "server_name"), server_name)
        lan_ip = _prompt(_s(lang, "lan_ip"), lan_ip)
        for _ in range(MAX_PROMPT_RETRIES):
            cand_profile = _prompt(_s(lang, "profile"), profile).strip().lower()
            if cand_profile in PROFILES:
                profile = cand_profile
                break
            print(_s(lang, "invalid_profile"), file=sys.stderr)
        else:
            raise ValueError(_s(lang, "invalid_profile"))

    explicit_modules = bool(args.modules)
    if args.modules:
        raw_mods = [m.strip() for m in args.modules.split(",") if m.strip()]
        unknown_mods = [m for m in raw_mods if m not in MODULES_BY_ID]
        if unknown_mods:
            raise ValueError(
                f"Unknown module(s) in --modules: {', '.join(unknown_mods)}. "
                f"Valid modules: {', '.join(sorted(MODULES_BY_ID))}"
            )
        unimpl_mods = [m for m in raw_mods if not MODULES_BY_ID[m].implemented]
        if unimpl_mods:
            raise ValueError(f"Unimplemented module(s) in --modules: {', '.join(unimpl_mods)}")
        selected = set(raw_mods)
        selected.update({"hub", "services", "monitor"})
    else:
        selected = profile_module_ids(profile, only_implemented=True)

    # Never auto-enable unconfigured telegram_bot or missing AdGuardHome binary by surprise in 'full' profile
    # (Do NOT create .env before validation/snapshots; write_env_file runs after pre-checks & stop.)
    optional_unconfigured: list[str] = []
    tg_pre = telegram_config_status(existing_cfg, paths)
    if "telegram_bot" in selected and not explicit_modules and not tg_pre["configured"]:
        selected.discard("telegram_bot")
        optional_unconfigured.append("telegram_bot")

    explicit_adguard = (
        getattr(args, "adguard_dns_port", None) is not None
        or getattr(args, "adguard_https_port", None) is not None
        or getattr(args, "adguard_hostname", None) is not None
        or bool(getattr(args, "adguard_root", False))
    )
    adguard_bin_present = (
        find_adguard_binary(paths) is not None
        or bool((caps.get("binaries") or {}).get("adguardhome", False))
        or bool((caps.get("tools") or {}).get("adguardhome", False))
    )
    if "adguard" in selected and not explicit_modules and not explicit_adguard and not adguard_bin_present:
        keep_adguard = _prompt_yes_no(_s(lang, "adguard_missing_prompt"), default=False) if interactive else False
        if not keep_adguard:
            selected.discard("adguard")
            optional_unconfigured.append("adguard")

    # Optional Termux user-space dependency install (never sudo, never outside Termux)
    missing_pkgs = missing_termux_packages(selected)
    installed_pkgs_msg = "skipped"
    if args.install_termux_deps and caps["is_termux"] and missing_pkgs:
        ok_pkg, installed_pkgs_msg = install_termux_packages(missing_pkgs)
        if not ok_pkg:
            print(f"[warn] {installed_pkgs_msg}", file=sys.stderr)

    # Build port overrides & validate ALL inputs (ports, PIN, AdGuard hostname, schema) BEFORE stopping any running instance!
    overrides: dict[str, int] = {}
    owned_ports: set[int] = set()
    previously_running: list[str] = []
    if is_reinstall:
        running_map = find_all_instance_processes(existing_cfg, paths)
        previously_running = sorted(running_map.keys(), key=lambda mid: (1 if mid == "hub" else 0, mid))
        ex_net = existing_cfg.get("network") or {}
        if isinstance(ex_net.get("hub_port"), int):
            overrides["hub"] = int(ex_net["hub_port"])
            if "hub" in running_map:
                owned_ports.add(int(ex_net["hub_port"]))
        ex_mods = existing_cfg.get("modules") or {}
        for mid in ("services", "monitor", "hosts", "netwatch", "speedtest", "wireguard", "ambient"):
            ex_port = (ex_mods.get(mid) or {}).get("port")
            if isinstance(ex_port, int):
                overrides[mid] = int(ex_port)
                if mid in running_map:
                    owned_ports.add(int(ex_port))
        ex_ag = ex_mods.get("adguard") or {}
        if isinstance(ex_ag.get("admin_loopback_port"), int):
            overrides["adguard_admin_loopback"] = int(ex_ag["admin_loopback_port"])
            if "adguard" in running_map or "adguard_binary" in running_map:
                owned_ports.add(int(ex_ag["admin_loopback_port"]))
        if isinstance(ex_ag.get("admin_https_port"), int):
            overrides["adguard_admin_https"] = int(ex_ag["admin_https_port"])
            if "adguard" in running_map or "hub" in running_map:
                owned_ports.add(int(ex_ag["admin_https_port"]))
        if isinstance(ex_ag.get("dns_port"), int):
            overrides["adguard_dns"] = int(ex_ag["dns_port"])
            if "adguard_binary" in running_map:
                owned_ports.add(int(ex_ag["dns_port"]))

    explicit_ports: set[str] = set()
    if args.hub_port:
        overrides["hub"] = int(args.hub_port)
        explicit_ports.add("hub")
    if args.services_port:
        overrides["services"] = int(args.services_port)
        explicit_ports.add("services")
    if args.monitor_port:
        overrides["monitor"] = int(args.monitor_port)
        explicit_ports.add("monitor")
    if args.adguard_dns_port is not None:
        overrides["adguard_dns"] = int(args.adguard_dns_port)
        explicit_ports.add("adguard_dns")
    if args.adguard_https_port is not None:
        overrides["adguard_admin_https"] = int(args.adguard_https_port)
        explicit_ports.add("adguard_admin_https")

    if interactive and not args.hub_port:
        default_hp = str(overrides.get("hub", 8443))
        for _ in range(MAX_PROMPT_RETRIES):
            typed_hp = input(f"{_s(lang, 'hub_port')} [{default_hp}]: ").strip()
            raw_hp = typed_hp if typed_hp else default_hp
            if raw_hp.isdigit() and 1024 <= int(raw_hp) <= 65535:
                overrides["hub"] = int(raw_hp)
                if typed_hp:
                    explicit_ports.add("hub")
                break
            print(_s(lang, "invalid_port"), file=sys.stderr)
        else:
            raise ValueError(_s(lang, "invalid_port"))

    allow_priv_dns = bool(args.adguard_root and caps["has_root"])
    raw_port_base = int(getattr(args, "port_base", 0) or 0)
    ag_hostname = args.adguard_hostname or (
        str((existing_cfg.get("modules") or {}).get("adguard", {}).get("admin_https_hostname") or "adguard.omega.local")
        if is_reinstall
        else "adguard.omega.local"
    )

    # Pre-validate PIN BEFORE stopping any running services
    pin_min_length = int((existing_cfg.get("security") or {}).get("pin_min_length", 6))
    pin = ""
    if getattr(args, "pin_stdin", False):
        raw_stdin_pin = sys.stdin.readline()
        if raw_stdin_pin.endswith("\r\n"):
            raw_stdin_pin = raw_stdin_pin[:-2]
        elif raw_stdin_pin.endswith("\n"):
            raw_stdin_pin = raw_stdin_pin[:-1]
        pin = raw_stdin_pin
    elif args.pin:
        pin = args.pin
    elif os.environ.get("OMEGA_PIN", ""):
        pin = os.environ["OMEGA_PIN"]

    if not pin:
        if not interactive:
            raise ValueError("--pin is required in --non-interactive mode (no default credentials allowed).")
        for _ in range(MAX_PROMPT_RETRIES):
            p1 = getpass.getpass(_s(lang, "pin_prompt").format(min_len=pin_min_length))
            ok_fmt, msg_fmt = validate_pin_format(p1, min_length=pin_min_length)
            if not ok_fmt:
                print(f"{_s(lang, 'invalid_pin')}: {msg_fmt}", file=sys.stderr)
                continue
            p2 = getpass.getpass(_s(lang, "pin_confirm"))
            if p1 != p2:
                print(_s(lang, "pin_mismatch"), file=sys.stderr)
                continue
            pin = p1
            break
        else:
            raise ValueError(_s(lang, "pin_attempts_exceeded"))

    ok_pin_fmt, msg_pin_fmt = validate_pin_format(pin, min_length=pin_min_length)
    if not ok_pin_fmt:
        raise ValueError(msg_pin_fmt)

    # Pre-validate ports (allowing ports currently owned by this instance on reinstall) and schema BEFORE stopping!
    pre_ports = resolve_non_conflicting_ports(
        selected,
        lan_ip=lan_ip,
        overrides=overrides,
        strict_keys=explicit_ports,
        ignore_busy_ports=owned_ports if is_reinstall else None,
        allow_privileged_dns=allow_priv_dns,
        port_base=raw_port_base or None,
    )
    if "adguard" in selected:
        ag_pre_errs = validate_adguard_config(
            {
                "enabled": True,
                "admin_loopback_port": pre_ports["adguard_admin_loopback"],
                "admin_https_port": pre_ports["adguard_admin_https"],
                "admin_https_hostname": ag_hostname,
                "dns_port": pre_ports["adguard_dns"],
                "use_root": allow_priv_dns,
            }
        )
        if ag_pre_errs:
            raise ValueError("; ".join(ag_pre_errs))

    pre_cfg = load_config(paths)
    pre_cfg["network"]["lan_ip"] = lan_ip
    pre_cfg["network"]["hub_port"] = pre_ports["hub"]
    pre_cfg["network"]["hub_proxy_engine"] = args.engine
    pre_schema_errs = validate_config(pre_cfg)
    if pre_schema_errs:
        raise ValueError("; ".join(pre_schema_errs))

    # Validate and snapshot ALL existing critical files for rollback BEFORE stopping or writing anything
    rollback_targets_list = _critical_rollback_targets(paths, existing_cfg)
    do_autostart = args.setup_autostart if not interactive else _prompt_yes_no(_s(lang, "install_boot"), True)
    if do_autostart:
        home = Path.home()
        if (home / ".termux").is_symlink():
            raise RuntimeError("Refusing to install autostart under a symlinked .termux")
        rollback_targets_list.extend([
            home / ".termux/boot/omega-server-boot.sh",
            home / ".shortcuts/omega-server-mode.sh",
            home / ".shortcuts/omega-normal-mode.sh",
        ])
    target_issues = _validate_critical_targets(rollback_targets_list)
    if target_issues:
        raise RuntimeError(
            "Refusing to install/reinstall: incompatible critical path(s) cannot be safely snapshotted or restored: "
            + "; ".join(target_issues)
        )

    snapshots: dict[Path, dict[str, Any]] = {}
    previously_running_enabled: list[str] = [
        mid
        for mid in previously_running
        if bool((existing_cfg.get("modules") or {}).get(mid, {}).get("enabled", False))
    ]

    def _atomic_restore_file(target_p: Path, data: bytes, mode: int) -> None:
        if target_p.is_symlink() or target_p.parent.is_symlink():
            raise OSError(f"refusing to follow or replace symlink target: {target_p}")
        target_p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target_p.parent, prefix=".omega-rb.", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name == "posix":
                os.chmod(tmp_name, mode)
            os.replace(tmp_name, target_p)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def _rollback_reinstall(*, files_modified: bool) -> dict[str, Any]:
        report: dict[str, Any] = {
            "ok": True,
            "restored_files": [],
            "file_errors": [],
            "stop_errors": [],
            "already_running": [],
            "restarted": [],
            "restart_errors": [],
            "unexpected_running": [],
            "duplicates": {},
        }
        if not is_reinstall:
            return report

        # 1. If we already started new services or modified config, stop ONLY newly started / unexpected services
        #    without disturbing previously running services that remained alive after a partial stop.
        if files_modified:
            try:
                cur_cfg = load_config(paths)
                ok_rb_stop, rb_stop_info = stop_all_instance_services(cur_cfg, paths, mark_manual=False)
                if not ok_rb_stop:
                    report["stop_errors"].extend(rb_stop_info.get("errors") or ["failed to stop newly started services"])
            except Exception as exc:
                report["stop_errors"].append(f"stop_all_instance_services raised: {exc}")

            # 2. Atomically restore ALL snapshotted critical files (never touching unexpected symlinks or silencing errors)
            for target_p, snap in snapshots.items():
                try:
                    if target_p.is_symlink():
                        report["file_errors"].append(
                            f"{target_p}: refusing to modify or delete unexpected symlink during rollback"
                        )
                        continue
                    kind = snap.get("kind")
                    if kind == "missing":
                        if os.path.lexists(target_p):
                            if not target_p.is_file():
                                report["file_errors"].append(
                                    f"{target_p}: refusing to remove non-regular file during rollback"
                                )
                                continue
                            target_p.unlink()
                        if os.path.lexists(target_p):
                            report["file_errors"].append(f"{target_p}: still exists after rollback cleanup")
                            continue
                        report["restored_files"].append(str(target_p))
                    elif kind == "file":
                        _atomic_restore_file(target_p, snap["data"], snap["mode"])
                        if target_p.is_symlink() or not target_p.is_file() or target_p.read_bytes() != snap["data"]:
                            report["file_errors"].append(f"{target_p}: restored content verification failed")
                            continue
                        report["restored_files"].append(str(target_p))
                    else:
                        report["file_errors"].append(f"{target_p}: unsupported snapshot kind {kind!r}")
                except OSError as exc:
                    report["file_errors"].append(f"{target_p}: {exc}")

        # 3. Restore ONLY previously running enabled services that are NOT currently running (zero duplicates!)
        try:
            restored_cfg = load_config(paths)
        except Exception as exc:
            report["file_errors"].append(f"load restored config: {exc}")
            report["ok"] = False
            return report

        live_before_restart = find_all_instance_processes(restored_cfg, paths)
        for mid in previously_running_enabled:
            if mid in live_before_restart:
                report["already_running"].append(mid)
                continue
            try:
                ok_r, msg_r = start_service(mid, restored_cfg, paths)
                if ok_r:
                    report["restarted"].append(mid)
                else:
                    report["restart_errors"].append(f"{mid}: {msg_r}")
            except Exception as exc:
                report["restart_errors"].append(f"{mid}: {exc}")

        # 4. Final verification: exact previously-running services present, no stopped services launched, no duplicates
        live_after = find_all_instance_processes(restored_cfg, paths)
        expected_set = set(previously_running_enabled)
        for mid in previously_running_enabled:
            if mid not in live_after:
                if not any(err.startswith(f"{mid}:") for err in report["restart_errors"]):
                    report["restart_errors"].append(f"{mid}: not running after rollback verification")
        for mid, pids in live_after.items():
            # Single-process modules must have <= 1 PID (adguard may have 1 proxy + 1 binary = 2)
            max_expected_pids = 2 if mid == "adguard" else 1
            if len(pids) > max_expected_pids:
                report["duplicates"][mid] = pids
            if mid not in expected_set and mid not in set(previously_running):
                report["unexpected_running"].append(mid)

        report["ok"] = not (
            report["file_errors"]
            or report["stop_errors"]
            or report["restart_errors"]
            or report["duplicates"]
            or report["unexpected_running"]
        )
        return report

    def _format_rollback_error(cause: str, rb: dict[str, Any]) -> str:
        if rb.get("ok"):
            details = []
            if rb["restarted"]:
                details.append(f"restarted={rb['restarted']}")
            if rb["already_running"]:
                details.append(f"kept_running={rb['already_running']}")
            if rb["restored_files"]:
                details.append(f"restored_files={len(rb['restored_files'])}")
            summary = ", ".join(details) if details else "no services needed restart"
            return f"{cause} Rollback succeeded ({summary})."
        problems = (
            rb.get("file_errors", [])
            + rb.get("stop_errors", [])
            + rb.get("restart_errors", [])
            + ([f"duplicates={rb['duplicates']}"] if rb.get("duplicates") else [])
            + ([f"unexpected_running={rb['unexpected_running']}"] if rb.get("unexpected_running") else [])
        )
        return f"{cause} CRITICAL: Rollback FAILED ({'; '.join(problems)})."

    if is_reinstall:
        for target_p in rollback_targets_list:
            if target_p.is_symlink():
                kind = "symlink" if target_p.exists() else "broken symlink"
                raise RuntimeError(
                    f"Refusing to reinstall: critical path {target_p} is a {kind} and cannot be safely snapshotted."
                )
            if not os.path.lexists(target_p):
                snapshots[target_p] = {"kind": "missing"}
            elif target_p.is_file():
                snapshots[target_p] = {
                    "kind": "file",
                    "data": target_p.read_bytes(),
                    "mode": target_p.stat().st_mode & 0o777,
                }
            else:
                raise RuntimeError(
                    f"Refusing to reinstall: critical path {target_p} is not a regular file."
                )

        ok_stop, stop_summary = stop_all_instance_services(existing_cfg, paths, mark_manual=False)
        if not ok_stop:
            errs = "; ".join(stop_summary.get("errors") or ["failed to stop running instance cleanly"])
            cause = f"Refusing to reinstall while previous instance could not be stopped cleanly: {errs}."
            rb = _rollback_reinstall(files_modified=False)
            raise RuntimeError(_format_rollback_error(cause, rb))

    try:
        ports = resolve_non_conflicting_ports(
            selected,
            lan_ip=lan_ip,
            overrides=overrides,
            strict_keys=explicit_ports,
            allow_privileged_dns=allow_priv_dns,
            port_base=raw_port_base or None,
        )

        ok_pin, msg_pin = set_pin(pin, paths=paths, min_length=pin_min_length)
        if not ok_pin:
            raise ValueError(msg_pin)

        generate_hub_keys(paths, rotate=False)
        init_session_epoch(paths, force_rotate=False)

        cfg = load_config(paths)
        cfg["server_name"] = server_name
        cfg["language"] = lang
        net = cfg["network"]
        net["lan_ip"] = lan_ip
        # Do not inherit host LAN subnet/gateway into loopback sandbox installs unless explicitly passed.
        is_lan_bind = is_private_lan_ip(lan_ip)
        net["lan_subnet"] = args.lan_subnet or (detected_net.get("lan_subnet") if is_lan_bind else "") or ""
        net["gateway"] = args.gateway or (detected_net.get("gateway") if is_lan_bind else "") or ""
        net["wifi_interface"] = detected_net.get("interface") or "wlan0"
        net["hub_port"] = ports["hub"]
        net["hub_proxy_engine"] = args.engine
        cfg.setdefault("ops", {})["supervisor_enabled"] = True

        for mod in MODULES:
            mcfg = cfg["modules"].setdefault(mod.id, {})
            mcfg["enabled"] = mod.id in selected
            if mod.id == "hub":
                mcfg["port"] = ports["hub"]
            elif mod.id == "adguard":
                if "adguard" in selected:
                    mcfg["admin_loopback_port"] = ports["adguard_admin_loopback"]
                    mcfg["admin_https_port"] = ports["adguard_admin_https"]
                    mcfg["admin_https_hostname"] = ag_hostname
                    mcfg["dns_port"] = ports["adguard_dns"]
                    mcfg["use_root"] = allow_priv_dns
            elif mod.id in ports:
                mcfg["port"] = ports[mod.id]

        ok_tls, cert_p, key_p, msg_tls = ensure_tls_certificate(lan_ip, paths=paths)
        if not ok_tls:
            raise RuntimeError(f"TLS certificate generation failed: {msg_tls}")
        net["tls_cert"] = str(cert_p)
        net["tls_key"] = str(key_p)
        net["tls_mode"] = "custom_cert"

        (paths.state_dir / "uninstalled.flag").unlink(missing_ok=True)
        save_config(cfg, paths)
        if not os.path.lexists(paths.env_file):
            write_env_file({}, paths=paths)

        caddy_p, idx_p = write_hub_artifacts(cfg, paths)

        autostart_files: dict[str, str] = {}
        if do_autostart:
            autostart_files = install_autostart_scripts(paths)

        started: dict[str, str] = {}
        failed_starts: list[str] = []
        do_start = args.start if not interactive else _prompt_yes_no(_s(lang, "start_now"), True)
        if do_start:
            ordered = sorted(selected, key=lambda m: (1 if m == "hub" else 0, m))
            reallocatable = {"services", "monitor", "hosts", "netwatch", "speedtest", "wireguard", "ambient", "hub"}
            for mid in ordered:
                ok_s, msg_s = start_service(mid, cfg, paths)
                if (
                    not ok_s
                    and not is_reinstall
                    and mid in reallocatable
                    and mid not in explicit_ports
                    and mid in ports
                    and _is_port_race_error(mid, msg_s, paths)
                ):
                    bind_host = lan_ip if mid == "hub" else "127.0.0.1"
                    for _attempt in range(2):
                        reserved_now = set(ports.values())
                        new_port = find_free_port(ports[mid] + 1, host=bind_host, reserved=reserved_now)
                        ports[mid] = new_port
                        if mid == "hub":
                            net["hub_port"] = new_port
                        cfg["modules"][mid]["port"] = new_port
                        save_config(cfg, paths)
                        caddy_p, idx_p = write_hub_artifacts(cfg, paths)
                        ok_s, msg_s = start_service(mid, cfg, paths)
                        if ok_s or not _is_port_race_error(mid, msg_s, paths):
                            break
                started[mid] = f"{'OK' if ok_s else 'ERR'}: {msg_s}"
                if not ok_s:
                    failed_starts.append(mid)
            if is_reinstall and failed_starts:
                raise RuntimeError(f"Reinstall failed to start services: {', '.join(failed_starts)}")
        doctor = run_doctor(paths, config_only=not do_start)
        install_ok = bool(doctor["config_ok"])
        start_ok = (len(failed_starts) == 0 and bool(doctor["operational_ok"])) if do_start else True
        overall_ok = install_ok and start_ok
        if is_reinstall and (not overall_ok or not doctor["ok"]):
            raise RuntimeError("Final doctor failed")
    except Exception as exc:
        if is_reinstall:
            rb = _rollback_reinstall(files_modified=True)
            raise RuntimeError(_format_rollback_error(f"Reinstall failed: {exc}.", rb)) from exc
        raise

    result = {
        "ok": overall_ok,
        "install_ok": install_ok,
        "start_requested": bool(do_start),
        "start_ok": start_ok,
        "operational_ok": bool(doctor["operational_ok"]),
        "failed_starts": failed_starts,
        "optional_unconfigured": optional_unconfigured,
        "optional_unavailable": doctor["services_summary"]["optional_unavailable"],
        "version": __version__,
        "language": lang,
        "profile": profile,
        "selected_modules": sorted(selected),
        "hub_url": f"https://{lan_ip}:{ports['hub']}/",
        "ports": ports,
        "config_file": str(paths.config_file),
        "tls_cert": str(cert_p),
        "caddyfile": str(caddy_p),
        "hub_index": str(idx_p),
        "missing_termux_packages": missing_pkgs,
        "termux_pkg_install": installed_pkgs_msg,
        "autostart_files": autostart_files,
        "started": started,
        "doctor_ok": doctor["ok"],
        "advisories": doctor["advisories"],
    }

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if overall_ok:
            print(f"\n✅ {_s(lang, 'done')}")
        else:
            print(f"\n⚠️ Installation finished with issues (install_ok={install_ok}, start_ok={start_ok}, failed_starts={failed_starts}).")
        print(f"   Hub URL   : {result['hub_url']}")
        print(f"   Config    : {result['config_file']}")
        print(f"   TLS Cert  : {result['tls_cert']}")
        print(f"   Modules   : {', '.join(result['selected_modules'])}")
        print(f"   Doctor    : {'OK' if result['doctor_ok'] else 'ISSUES FOUND'}")
        if optional_unconfigured:
            print(f"   Optional unconfigured (left disabled): {', '.join(optional_unconfigured)}")
        if missing_pkgs and not caps["is_termux"]:
            print(f"   Optional packages not on PATH: {', '.join(missing_pkgs)}")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omega-installer", description="Omega Server Interactive Installer")
    parser.add_argument("--lang", choices=("en", "es"), default="en")
    parser.add_argument("--non-interactive", action="store_true")
    parser.add_argument("--server-name", default="Omega Server")
    parser.add_argument("--lan-ip", default="")
    parser.add_argument("--lan-subnet", default="")
    parser.add_argument("--gateway", default="")
    parser.add_argument("--profile", choices=PROFILES, default="standard")
    parser.add_argument("--modules", default="", help="Comma-separated module ids overriding profile")
    parser.add_argument("--engine", choices=("auto", "caddy", "python_tls"), default="auto")
    parser.add_argument("--hub-port", type=int, default=0)
    parser.add_argument("--services-port", type=int, default=0)
    parser.add_argument("--monitor-port", type=int, default=0)
    parser.add_argument(
        "--port-base",
        type=int,
        default=0,
        help="Allocate non-overridden service ports starting from this base (1024-64500)",
    )
    parser.add_argument("--adguard-dns-port", type=int, default=None)
    parser.add_argument("--adguard-https-port", type=int, default=None)
    parser.add_argument("--adguard-hostname", default=None)
    parser.add_argument("--adguard-root", action="store_true")
    parser.add_argument("--pin", default="")
    parser.add_argument("--pin-stdin", action="store_true", help="Read Hub PIN from stdin")
    parser.add_argument("--setup-autostart", action="store_true")
    parser.add_argument("--install-termux-deps", action="store_true")
    parser.add_argument("--start", action="store_true")
    parser.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        res = run_install(args)
        return 0 if res["ok"] else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
