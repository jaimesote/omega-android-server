#!/usr/bin/env bash
# Termux:Widget shortcut — Start Omega Server & acquire wake-lock
set -euo pipefail
# __OMEGA_TERMUX_ENV__
export OMEGA_REPO_DIR=__OMEGA_REPO_DIR__
export OMEGA_CONFIG_DIR=__OMEGA_CONFIG_DIR__
export OMEGA_DATA_DIR=__OMEGA_DATA_DIR__
export OMEGA_STATE_DIR=__OMEGA_STATE_DIR__
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true
__OMEGA_PYTHON__ __OMEGA_CTL__ boot
__OMEGA_PYTHON__ __OMEGA_CTL__ status
