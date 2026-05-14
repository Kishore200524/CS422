#!/usr/bin/env bash
set -euo pipefail

PIN_ROOT="${HOME}/pin"
BINARY="./leaky_rsa"
VERIFY=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while getopts "p:b:vh" opt; do
    case $opt in
        p) PIN_ROOT="$OPTARG" ;;
        b) BINARY="$OPTARG"   ;;
        v) VERIFY=1           ;;
        h) exit 0             ;;
        *) exit 1             ;;
    esac
done

cd "${SCRIPT_DIR}"
OBJDIR="obj-intel64/"
TOOL_SO="${OBJDIR}rsa_keyfinder.so"

if [ ! -f "${TOOL_SO}" ]; then
    make PIN_ROOT="${PIN_ROOT}" OBJDIR="${OBJDIR}" > /dev/null
fi

"${PIN_ROOT}/pin" -t "${SCRIPT_DIR}/${TOOL_SO}" -o key.txt -- "${BINARY}" > /dev/null 2>&1

if [ "${VERIFY}" -eq 1 ] && [ -f "key.txt" ]; then
    EXTRACTED_KEY=$(tr -d '[:space:]' < key.txt)
    "${BINARY}" -a "${EXTRACTED_KEY}"
fi
