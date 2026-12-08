#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo ./scripts/05-run-root-benchmarks.sh" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "================================================================"
echo " Phase 5 Master Privileged Benchmark Run"
echo "================================================================"
echo
"${ROOT_DIR}/scripts/03-bench-accuracy.sh"
echo
"${ROOT_DIR}/scripts/04-bench-bpf-overhead.sh"
echo
python3 "${ROOT_DIR}/scripts/06-generate-report.py"

if [[ -n "${SUDO_USER:-}" ]]; then
    chown -R "${SUDO_USER}:${SUDO_USER}" "${ROOT_DIR}/results" 2>/dev/null || true
fi
echo
echo "ALL DONE! Full report written to: ${ROOT_DIR}/results/REPORT.md"
