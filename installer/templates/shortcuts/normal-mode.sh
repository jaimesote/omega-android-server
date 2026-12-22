#!/usr/bin/env bash
# Termux:Widget shortcut — Stop Omega Server & release wake-lock
set -euo pipefail
export OMEGA_CONFIG_DIR="__OMEGA_CONFIG_DIR__"
export OMEGA_DATA_DIR="__OMEGA_DATA_DIR__"
export OMEGA_STATE_DIR="__OMEGA_STATE_DIR__"
python3 "__OMEGA_CTL__" stop
command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock || true
