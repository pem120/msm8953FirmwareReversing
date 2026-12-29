"""Incremental PM8953 / PMI8940 PMIC responder for the SBL1 boot.

The SPMI arbiter model (`spmi.py`) makes transactions *complete* but returns 0 for
read data, so SBL1's `pm_device_init` finds no peripherals and parks in the
`boot_error_handler`. This model answers the PMIC register reads SBL1 gates on, with
values taken from SBL1's own compare instructions and the kernel's register map
(`../linux/drivers/mfd/qcom-spmi-pmic.c`), not guesses.

SBL1 reads PMIC registers through two helpers (addresses are SBL1 image VAs), both of
which carry the full `periph:reg` address the arbiter CMD does not (the v2 CMD holds
only the register byte; the peripheral is the channel/APID):
- `0x0803baa8(sid, addr, len, outbuf=r3)` — read `len` bytes of register `addr`.
- `0x0803ba68(sid, addr, outbuf=r2, _)`  — single-register read.

The peripheral/APID map lives in arbiter config SBL1 programs at runtime (not easily
reachable in the harness), so rather than seed the arbiter RDATA the model patches the
*result*: it records (sid, addr, len, outbuf) at each helper's entry and, at the
helper's return epilogue (`0x0803ba82` / `0x0803bac2`), overwrites that buffer with the
mapped value and forces the success return (r0 = 0). No PC redirection (that is
unreliable under this Unicorn build); the helper runs normally and only its result is
corrected.

Device topology (from SBL1's enumeration loop at `0x080419b0`, which probes SIDs
0,2,4,...,12 reading 4 bytes at `0x102` and requires byte 2 — register `0x104` — to be
`0x51`; the kernel names the block `REV3=0x102, REV4=0x103, TYPE=0x104, SUBTYPE=0x105`):

- SID 0  — PM8953, PERPH_TYPE 0x51, PERPH_SUBTYPE 0x16. SBL1's device switch
  (`0x08041500`) maps subtype 0x16 to the `/boot/pm8953_pmi*` nodes; this is the only
  arm that yields a PM8953 name.
- SID 2  — PMI8940, PERPH_TYPE 0x51, PERPH_SUBTYPE 0x11 (SBL1 requires `type[1] ==
  0x11` at `0x08041548`), register `0x160 == 0x40` (the `0x40` arm at `0x08041550`
  selects `pm8953_pmi8940`, the node the image's DALConfig store carries).
- SID >= 4 — no device: the read helper's own error path (r0 = 9), which is what the
  enumeration loop's `cbnz r0` expects for an absent PMIC.

Unknown registers return 0 so each new PMIC wall surfaces as the boot advances and is
resolved by finding SBL1's compare and adding one entry.
"""
import os
import struct
import sys

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3)

from .model import Model

READ_LEN = 0x0803BAA8   # (sid, addr, len=r2, outbuf=r3)
READ_LEN_RET = 0x0803BAC2
READ_ONE = 0x0803BA68   # (sid, addr, outbuf=r2, _)
READ_ONE_RET = 0x0803BA82
READ_ERR = 9            # the helper's own error return (status != 1)

PERPH_TYPE = int(os.environ.get("PBL_PM8953_TYPE", "0x51"), 0)
SUBTYPE_PM8953 = int(os.environ.get("PBL_PM8953_SUBTYPE", "0x16"), 0)
SUBTYPE_PMI8940 = int(os.environ.get("PBL_PMI8940_SUBTYPE", "0x11"), 0)
PMI8940_REG_160 = int(os.environ.get("PBL_PMI8940_160", "0x40"), 0)
TRACE = bool(os.environ.get("PBL_PM8953_TRACE"))

# REVID block read as one 4-byte word at 0x102: bytes REV3, REV4, TYPE, SUBTYPE.
def _revid(rev3, rev4, subtype):
    return rev3 | (rev4 << 8) | (PERPH_TYPE << 16) | (subtype << 24)

# (sid, addr) -> (value, length in bytes); sid None matches any sid.
REGS = {
    (0, 0x0102): (_revid(0, 0, SUBTYPE_PM8953), 4),   # PM8953 ID block
    (0, 0x0100): (0, 6),                              # PM8953 revision block (values unknown -> 0)
    (2, 0x0102): (_revid(0, 0, SUBTYPE_PMI8940), 4),  # PMI8940 ID block
    (2, 0x0100): (0, 6),                              # PMI8940 revision block (values unknown -> 0)
    (2, 0x0160): (PMI8940_REG_160, 1),                # PMI8940 variant register (0x40 -> pmi8940)
    # pm_driver_init (0x0803dd74) reads (sid, 0x7004) -- periph 0x70 reg 0x04, the
    # `movw r1,#0x7004` at 0x0803ddbc -- and requires byte 0x16 (cmp r0,#0x16 at
    # 0x0803ddd8) before it sets the driver-ready flag byte[0x8060784].
    (0, 0x7004): (0x16, 1),
    (2, 0x7004): (0x16, 1),
    (None, 0x0804): (0x01, 1),                        # periph8 reg4 must read 1 (cmp r0,#1 at 0x0803e3c2)
}
DEVICES = {0, 2}   # SIDs that answer


class Pm8953(Model):
    name = "pm8953"

    def install(self, uc):
        self.uc = uc
        self.answers = 0
        self._pend_len = None
        self._pend_one = None
        uc.hook_add(UC_HOOK_CODE, self._enter_len, None, READ_LEN, READ_LEN)
        uc.hook_add(UC_HOOK_CODE, self._enter_one, None, READ_ONE, READ_ONE)
        uc.hook_add(UC_HOOK_CODE, self._ret_len, None, READ_LEN_RET, READ_LEN_RET)
        uc.hook_add(UC_HOOK_CODE, self._ret_one, None, READ_ONE_RET, READ_ONE_RET)

    def _enter_len(self, uc, pc, size, user):
        self._pend_len = (uc.reg_read(UC_ARM_REG_R3), uc.reg_read(UC_ARM_REG_R1),
                          uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R0))

    def _enter_one(self, uc, pc, size, user):
        self._pend_one = (uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R1), 1,
                          uc.reg_read(UC_ARM_REG_R0))

    def _ret_len(self, uc, pc, size, user):
        if self._pend_len is not None:
            self._apply(uc, *self._pend_len)
            self._pend_len = None

    def _ret_one(self, uc, pc, size, user):
        if self._pend_one is not None:
            self._apply(uc, *self._pend_one)
            self._pend_one = None

    def _apply(self, uc, outbuf, addr, length, sid):
        hit = REGS.get((sid, addr))
        if hit is None:
            hit = REGS.get((None, addr))
        if hit is None:
            value, vlen = (0, length) if sid in DEVICES or sid is None else (None, 0)
        else:
            value, vlen = hit
        if value is None:
            # No PMIC at this SID: let the caller see the helper's own error return.
            uc.reg_write(UC_ARM_REG_R0, READ_ERR)
            if TRACE:
                print("pm8953: read sid=%d addr=%#06x -> NO DEVICE (r0=%d)"
                      % (sid, addr, READ_ERR), file=sys.stderr)
            return
        n = min(length, vlen) if hit is not None else length
        if n > 0:
            uc.mem_write(outbuf, struct.pack("<I", value & 0xFFFFFFFF).ljust(n, b"\0")[:n])
        uc.reg_write(UC_ARM_REG_R0, 0)
        self.answers += 1
        if TRACE:
            print("pm8953: read sid=%d addr=%#06x (p%#x r%#x) -> %#x[%dB]"
                  % (sid, addr, (addr >> 8) & 0xFF, addr & 0xFF, value, n), file=sys.stderr)

    def describe(self):
        if self.answers:
            yield READ_LEN, self.answers, \
                f"{self.name}: {self.answers} PMIC reads answered (PM8953@0, PMI8940@2)"
