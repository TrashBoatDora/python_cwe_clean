#!/bin/bash
# =============================================================================
# Copilot Auto Interaction environment installer (venv)
# =============================================================================
# Usage:
#   bash install_env.sh
#
# Optional:
#   RECREATE_VENV=1 bash install_env.sh   # Force recreate .venv
# =============================================================================

set -euo pipefail

echo "=========================================="
echo "Copilot Auto Interaction Environment Setup (venv)"
echo "=========================================="
echo ""

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_ROOT}/.venv"

if [ ! -f "${PROJECT_ROOT}/requirements.txt" ]; then
    echo "Error: requirements.txt not found"
    echo "Please run this script from the project root directory."
    exit 1
fi

# Prefer python3, fallback to python
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    echo "Error: Python not found. Please install Python 3.10+."
    exit 1
fi

echo "Using Python: ${PYTHON_BIN}"

if ! "${PYTHON_BIN}" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"; then
    echo "Error: Python 3.10 or higher is required."
    echo "Current version: $("${PYTHON_BIN}" --version 2>&1)"
    exit 1
fi

# Install required Ubuntu packages (as requested)
if [[ "${OSTYPE:-}" == linux* ]] && command -v apt-get >/dev/null 2>&1; then
    echo ""
    echo "Installing Ubuntu system dependencies via apt..."

    if command -v sudo >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt install -y python3.10-venv

        sudo apt-get update
        sudo apt-get install -y gnome-screenshot scrot xclip

        sudo apt-get install -y python3-tk python3-dev
    else
        apt-get update
        apt install -y python3.10-venv

        apt-get update
        apt-get install -y gnome-screenshot scrot xclip

        apt-get install -y python3-tk python3-dev
    fi
fi

if [ -d "${VENV_DIR}" ] && [ "${RECREATE_VENV:-0}" = "1" ]; then
    echo "RECREATE_VENV=1 detected, removing existing .venv..."
    rm -rf "${VENV_DIR}"
fi

if [ ! -d "${VENV_DIR}" ]; then
    echo "Creating virtual environment .venv ..."
    "${PYTHON_BIN}" -m venv "${VENV_DIR}"
else
    echo ".venv already exists. Reusing and updating packages."
fi

# Handle Linux/macOS and Git Bash (Windows) activate path differences
if [ -f "${VENV_DIR}/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"
elif [ -f "${VENV_DIR}/Scripts/activate" ]; then
    # shellcheck disable=SC1091
    source "${VENV_DIR}/Scripts/activate"
else
    echo "Error: venv activation script not found."
    exit 1
fi

echo "Upgrading pip/setuptools/wheel ..."
python -m pip install --upgrade pip setuptools wheel

echo "Installing requirements.txt ..."
pip install -r "${PROJECT_ROOT}/requirements.txt"

# Linux extra hint: common dependencies for PyAutoGUI/pyperclip
if [[ "${OSTYPE:-}" == linux* ]]; then
    MISSING_PACKAGES=""

    if ! command -v xclip >/dev/null 2>&1 && ! command -v xsel >/dev/null 2>&1 && ! command -v wl-copy >/dev/null 2>&1; then
        MISSING_PACKAGES="${MISSING_PACKAGES} xclip"
    fi
    if ! command -v gnome-screenshot >/dev/null 2>&1; then
        MISSING_PACKAGES="${MISSING_PACKAGES} gnome-screenshot"
    fi
    if ! command -v scrot >/dev/null 2>&1; then
        MISSING_PACKAGES="${MISSING_PACKAGES} scrot"
    fi

    if [ -n "${MISSING_PACKAGES}" ]; then
        echo ""
        echo "Note: Your Linux system is missing some desktop tools."
        echo "To fully enable screenshot and clipboard features, run:"
        echo "  sudo apt-get update"
        echo "  sudo apt-get install -y${MISSING_PACKAGES}"
    fi
fi

echo ""
echo "=========================================="
echo "Installation Verification"
echo "=========================================="
echo "Python Version:"
python --version

echo ""
echo "Key Package Versions:"
echo "  - Bandit:  $(bandit --version | head -n1)"
echo "  - Semgrep: $(semgrep --version)"
echo "  - NumPy:   $(python -c 'import numpy; print(numpy.__version__)')"
echo "  - OpenCV:  $(python -c 'import cv2; print(cv2.__version__)')"

echo ""
echo "=========================================="
echo "Setup Complete"
echo "=========================================="
echo ""
echo "Activation:"
if [ -f "${VENV_DIR}/bin/activate" ]; then
    echo "  source .venv/bin/activate"
else
    echo "  source .venv/Scripts/activate"
fi
echo ""
echo "Run the main program:"
echo "  python main.py"
echo ""
