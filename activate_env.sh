#!/bin/bash
# Python venv activation script
#
# Usage:
#   source activate_env.sh
#
# Or add to ~/.bashrc:
#   alias activate_copilot='source /path/to/VSCode_CopilotAutoInteraction/activate_env.sh'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"

echo "=========================================="
echo "Activating Copilot Auto Interaction Environment (venv)"
echo "=========================================="

if [ ! -d "${VENV_DIR}" ]; then
    echo "Error: .venv not found"
    echo "Please run: bash install_env.sh"
    return 1 2>/dev/null || exit 1
fi

if [ -f "${VENV_DIR}/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"
elif [ -f "${VENV_DIR}/Scripts/activate" ]; then
    # shellcheck disable=SC1091
    source "${VENV_DIR}/Scripts/activate"
else
    echo "Error: venv activation script not found"
    return 1 2>/dev/null || exit 1
fi

echo ""
echo "Environment activated"
echo ""
echo "Environment info:"
echo "   - Python:  $(python --version)"
echo "   - Bandit:  $(bandit --version | head -n1)"
echo "   - Semgrep: $(semgrep --version)"
echo "   - Venv:    ${VIRTUAL_ENV}"

# Linux dependency check
if [[ "${OSTYPE:-}" == linux* ]]; then
    echo ""
    echo "System dependency check:"

    MISSING_DEPS=""

    if command -v gnome-screenshot >/dev/null 2>&1; then
        echo "   - gnome-screenshot: OK"
    else
        echo "   - gnome-screenshot: Missing (required for screenshot features)"
        MISSING_DEPS="${MISSING_DEPS} gnome-screenshot"
    fi

    if command -v scrot >/dev/null 2>&1; then
        echo "   - scrot: OK"
    else
        echo "   - scrot: Missing (fallback screenshot tool)"
        MISSING_DEPS="${MISSING_DEPS} scrot"
    fi

    if command -v xclip >/dev/null 2>&1 || command -v xsel >/dev/null 2>&1 || command -v wl-copy >/dev/null 2>&1; then
        echo "   - Clipboard tool: OK"
    else
        echo "   - Clipboard tool: Missing (xclip/xsel/wl-clipboard)"
        MISSING_DEPS="${MISSING_DEPS} xclip"
    fi

    if [ -n "${MISSING_DEPS}" ]; then
        echo ""
        echo "Missing system dependencies. Run:"
        echo "   sudo apt-get update && sudo apt-get install -y${MISSING_DEPS}"
    fi
fi

echo ""
echo "=========================================="
echo "You can now run python main.py"
echo "=========================================="
