#!/usr/bin/env bash
# Boot the MSM8953 PBL BootROM (and, later, SBL1) under the custom
# qemu-system-arm machine built by qemu/build.sh.
#
# The machine (qemu/msm8953.c) mirrors the Unicorn harness memory map; every
# unmodelled peripheral read returns 0 (ignore_memory_transaction_failures), so
# the PBL runs its hardware-init sequence and stalls at the first register that
# needs a real value -- surfaced in the -d log as a repeated "Invalid read".
#
# Usage: harness/qemu_pbl.sh [seconds]
set -euo pipefail
cd "$(dirname "$0")/.."

QEMU="${QEMU_MSM8953:-$HOME/.local/src/qemu/build-msm8953/qemu-system-arm}"
ROM=dumps/msm8953.bootrom.bin
QFPROM=dumps/qfprom.bin
SECS=${1:-8}
LOG=qemu-pbl.log

[ -x "$QEMU" ] || { echo "build first: bash qemu/build.sh  (missing $QEMU)" >&2; exit 127; }
[ -f "$ROM" ] || { echo "missing $ROM (gitignored firmware)" >&2; exit 2; }

args=(
  "$QEMU" -M msm8953 -nographic
  -bios "$ROM"
  -d int,unimp,guest_errors -D "$LOG"
)
[ -f "$QFPROM" ] && args+=(-device loader,file="$QFPROM",addr=0xa0000)

echo "booting PBL for ${SECS}s -> $LOG" >&2
timeout "${SECS}" "${args[@]}" || true
echo "--- last register it polled (likely the current wall) ---" >&2
tail -3 "$LOG" 2>/dev/null || true
