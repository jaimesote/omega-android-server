"""Persistent self-signed TLS certificate generation with SAN (IP + localhost)."""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from omega_server.core.config import OmegaPaths, resolve_paths


def ensure_tls_certificate(
    lan_ip: str,
    *,
    paths: OmegaPaths | None = None,
    days: int = 3650,
    force_regenerate: bool = False,
    cert_name: str = "omega-server.crt",
    key_name: str = "omega-server.key",
    extra_dns_names: list[str] | None = None,
    include_ip_san: bool = True,
) -> tuple[bool, Path, Path, str]:
    """Ensure a valid TLS cert+key with SubjectAlternativeName exists in data/certs/.

    Replaces atomically only after verifying the generated pair matches and is valid.
    When include_ip_san=False (used for AdGuard's isolated hostname certificate), only
    the dedicated DNS SANs are included so reverse proxies like Caddy never select this
    certificate for bare IP connections on the main Hub port.
    """
    p = paths or resolve_paths()
    p.ensure_dirs()
    cert_path = p.certs_dir / cert_name
    key_path = p.certs_dir / key_name

    openssl = shutil.which("openssl")
    if not openssl:
        return False, cert_path, key_path, "openssl binary not found in PATH."

    san_entries: list[str] = ["DNS:localhost", "IP:127.0.0.1"] if include_ip_san else []
    dns_list: list[str] = []
    for raw_dns in (extra_dns_names or []):
        clean_dns = str(raw_dns or "").strip().lower()
        if clean_dns and (not include_ip_san or clean_dns != "localhost") and f"DNS:{clean_dns}" not in san_entries:
            san_entries.insert(0, f"DNS:{clean_dns}")
            dns_list.append(clean_dns)
    if include_ip_san:
        try:
            ip_obj = ipaddress.IPv4Address(lan_ip)
            if not ip_obj.is_loopback:
                san_entries.insert(0, f"IP:{ip_obj}")
        except ValueError:
            pass
    if not san_entries:
        san_entries = ["DNS:localhost"]
    san_value = ",".join(san_entries)
    cn_val = dns_list[0] if dns_list else (lan_ip or "localhost")
    check_ip = lan_ip if include_ip_san else ""

    if not force_regenerate and _cert_pair_valid(openssl, cert_path, key_path, check_ip, dns_list, forbid_ip_san=not include_ip_san):
        return True, cert_path, key_path, "Existing certificate is valid."

    tmp_dir = Path(tempfile.mkdtemp(prefix=".tls.", dir=str(p.certs_dir)))
    tmp_crt = tmp_dir / "omega.crt"
    tmp_key = tmp_dir / "omega.key"
    tmp_cfg = tmp_dir / "openssl.cnf"
    try:
        tmp_cfg.write_text(
            "[req]\n"
            "default_bits = 2048\n"
            "prompt = no\n"
            "default_md = sha256\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_ext\n\n"
            "[dn]\n"
            f"CN = {cn_val}\n"
            "O = Omega Server\n\n"
            "[v3_ext]\n"
            "basicConstraints = critical,CA:TRUE,pathlen:0\n"
            "keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = {san_value}\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                str(int(days)),
                "-keyout",
                str(tmp_key),
                "-out",
                str(tmp_crt),
                "-config",
                str(tmp_cfg),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0 or not _cert_pair_valid(openssl, tmp_crt, tmp_key, check_ip, dns_list, forbid_ip_san=not include_ip_san):
            return False, cert_path, key_path, (proc.stderr or proc.stdout or "Certificate generation failed.").strip()

        if os.name == "posix":
            os.chmod(tmp_key, 0o600)
            os.chmod(tmp_crt, 0o644)

        if cert_path.exists():
            shutil.copy2(cert_path, p.certs_dir / f"{cert_name}.bak")
        if key_path.exists():
            shutil.copy2(key_path, p.certs_dir / f"{key_name}.bak")

        os.replace(tmp_crt, cert_path)
        os.replace(tmp_key, key_path)
        return True, cert_path, key_path, f"Generated SAN certificate ({san_value})."
    except (OSError, subprocess.SubprocessError) as exc:
        return False, cert_path, key_path, str(exc)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _cert_pair_valid(
    openssl: str,
    cert_path: Path,
    key_path: Path,
    expected_ip: str = "",
    expected_dns: list[str] | None = None,
    *,
    forbid_ip_san: bool = False,
) -> bool:
    if not (cert_path.is_file() and key_path.is_file()):
        return False
    try:
        mod_c = subprocess.run([openssl, "x509", "-in", str(cert_path), "-noout", "-modulus"], capture_output=True, text=True, timeout=5)
        mod_k = subprocess.run([openssl, "rsa", "-in", str(key_path), "-noout", "-modulus"], capture_output=True, text=True, timeout=5)
        if mod_c.returncode != 0 or mod_k.returncode != 0:
            return False
        if not mod_c.stdout.strip() or mod_c.stdout.strip() != mod_k.stdout.strip():
            return False
        exp = subprocess.run([openssl, "x509", "-in", str(cert_path), "-noout", "-checkend", "86400"], capture_output=True, text=True, timeout=5)
        if exp.returncode != 0:
            return False
        if (expected_ip and expected_ip != "127.0.0.1") or expected_dns or forbid_ip_san:
            txt = subprocess.run([openssl, "x509", "-in", str(cert_path), "-noout", "-text"], capture_output=True, text=True, timeout=5)
            if expected_ip and expected_ip != "127.0.0.1" and f"IP Address:{expected_ip}" not in txt.stdout:
                return False
            if forbid_ip_san and "IP Address:" in txt.stdout:
                return False
            for d in (expected_dns or []):
                if f"DNS:{d}" not in txt.stdout:
                    return False
        return True
    except (OSError, subprocess.SubprocessError):
        return False
