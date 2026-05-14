#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# run_keyfinder.sh
#
# Builds the PIN tool (if needed), runs it against leaky_rsa to extract the
# 64-bit RSA decryption key, writes it to key.txt, and optionally verifies it.
#
# Usage:
#   ./run_keyfinder.sh [OPTIONS]
#
# Options:
#   -p <path>   Path to Intel PIN root directory   (default: ~/pin)
#   -b <path>   Path to leaky_rsa binary           (default: ./leaky_rsa)
#   -v          Verify the extracted key by running ./leaky_rsa -a <key>
#   -h          Show this help
#
# Example:
#   ./run_keyfinder.sh -p ~/pin -b ./leaky_rsa -v
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

# ── Defaults ─────────────────────────────────────────────────────────────────
PIN_ROOT="${HOME}/pin"
BINARY="./leaky_rsa"
VERIFY=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Argument parsing ──────────────────────────────────────────────────────────
while getopts "p:b:vh" opt; do
    case $opt in
        p) PIN_ROOT="$OPTARG" ;;
        b) BINARY="$OPTARG"   ;;
        v) VERIFY=1            ;;
        h)
            sed -n '2,/^# ─\+$/p' "$0" | head -20
            exit 0
            ;;
        *) echo "Unknown option: -$OPTARG"; exit 1 ;;
    esac
done

# ── Validation ────────────────────────────────────────────────────────────────
if [ ! -f "${PIN_ROOT}/pin" ]; then
    echo "[ERROR] PIN executable not found at: ${PIN_ROOT}/pin"
    echo "        Set the correct path with: -p /path/to/pin"
    exit 1
fi

if [ ! -f "${BINARY}" ]; then
    echo "[ERROR] leaky_rsa binary not found at: ${BINARY}"
    echo "        Set the correct path with: -b /path/to/leaky_rsa"
    exit 1
fi

# ── Build tool if needed ──────────────────────────────────────────────────────
cd "${SCRIPT_DIR}"

OBJDIR="obj-intel64/"
TOOL_SO="${OBJDIR}rsa_keyfinder.so"

if [ ! -f "${TOOL_SO}" ]; then
    echo "[*] Building rsa_keyfinder PIN tool..."
    make PIN_ROOT="${PIN_ROOT}" OBJDIR="${OBJDIR}"
    echo "[*] Build complete: ${TOOL_SO}"
else
    echo "[*] PIN tool already built: ${TOOL_SO} (run 'make clean' to force rebuild)"
fi

# ── Run PIN ───────────────────────────────────────────────────────────────────
echo ""
echo "[*] Running PIN instrumentation on: ${BINARY}"
echo "    PIN root : ${PIN_ROOT}"
echo ""

"${PIN_ROOT}/pin" \
    -t "${SCRIPT_DIR}/${TOOL_SO}" \
    -o key.txt \
    -- "${BINARY}" \
    2>&1 | tee pin_output.log

echo ""

# ── Read extracted key ────────────────────────────────────────────────────────
if [ ! -f "key.txt" ] || [ ! -s "key.txt" ]; then
    echo "[ERROR] key.txt was not produced or is empty."
    exit 1
fi

EXTRACTED_KEY=$(cat key.txt | tr -d '[:space:]')
echo "[*] ─────────────────────────────────────────────────"
echo "[*] Extracted key written to: key.txt"
echo "[*] Extracted key (decimal) : ${EXTRACTED_KEY}"
printf "[*] Extracted key (hex)     : 0x%x\n" "${EXTRACTED_KEY}"
echo "[*] ─────────────────────────────────────────────────"

# ── Optional verification ─────────────────────────────────────────────────────
if [ "${VERIFY}" -eq 1 ]; then
    echo ""
    echo "[*] Verifying key with: ${BINARY} -a ${EXTRACTED_KEY}"
    VERIFY_OUT=$("${BINARY}" -a "${EXTRACTED_KEY}" 2>&1 || true)
    echo "    Result: ${VERIFY_OUT}"

    if echo "${VERIFY_OUT}" | grep -qi "correct"; then
        echo "[✓] Key verification PASSED!"
    else
        echo "[✗] Key verification FAILED. Check the extraction."
        exit 1
    fi
fi

echo ""
echo "[*] Done. Key is in: key.txt"
