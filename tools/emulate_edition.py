#!/usr/bin/env python3
"""
Differential emulation of Bandizip's edition decision block.

The block is located with verify_patch.plan() - no hard-coded address - and
then the real instruction window is executed: from the `lea` that loads the
edition string up to the `mov dword [rXX+disp], imm32` that commits the
edition word.  Calls inside the window are skipped and every general purpose
register points at scratch memory, so the block runs detached from the rest of
the application while still being the application's own code.

Run on the pristine image and on the patched image:

    pristine : edition string "STD", edition 152 -> decode 100   (Standard)
    patched  : edition string "PRO", edition 980 -> decode 1000  (Professional)

Usage: python3 tools/emulate_edition.py [Bandizip.exe]      (needs: pip install unicorn)
"""

import struct
import sys
import tempfile
from pathlib import Path

try:
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_ALL
    from unicorn.x86_const import (UC_X86_REG_RIP, UC_X86_REG_RAX)
except ImportError:                                        # pragma: no cover
    sys.exit("this tool needs unicorn: pip install unicorn")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_patch import Image, plan, apply, decode, insn_mov_imm_disp32  # noqa: E402

SCRATCH = 0x400000000
SCRATCH_SIZE = 0x20000
STACK = SCRATCH + 0x10000

# encoding order: ModRM reg/rm fields are REX.B/R aware, so the table has to
# be indexed by the 4-bit register number, not by a convenient register list
GPRS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]

MAX_STEPS = 64


def reg_id(name):
    import unicorn.x86_const as c
    return getattr(c, "UC_X86_REG_" + name.upper())


def lea_dest_reg(buf, i):
    """destination register of `8D /r` (REX.R aware)."""
    rex = buf[i]
    modrm = buf[i + 2]
    return ((modrm >> 3) & 7) | ((rex & 4) << 1)


def base_reg(buf, i):
    """base register of the memory operand of `C7 /0 mod=10`."""
    rex = buf[i - 1] if i and 0x40 <= buf[i - 1] <= 0x4F else 0
    modrm = buf[i + 1]
    return (modrm & 7) | ((rex & 1) << 3)


def run(img: Image, block: dict):
    """Execute the decision window; returns (literal, stored edition)."""
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(img.image_base, (img.image_size + 0xFFFF) & ~0xFFFF, UC_PROT_ALL)
    mu.mem_write(img.image_base, bytes(img.data[:0x1000]))
    for _n, _vsize, vaddr, rsize, roff, _c in img.sections:
        if rsize:
            mu.mem_write(img.image_base + vaddr, bytes(img.data[roff:roff + rsize]))
    mu.mem_map(SCRATCH, SCRATCH_SIZE, UC_PROT_ALL)

    for idx, name in enumerate(GPRS):
        mu.reg_write(reg_id(name), SCRATCH + 0x1000 + idx * 0x400)

    lea_va = block["lea_va"]
    store_va = block["store_va"]
    state = {"literal": None, "stored": None, "dest": None}
    steps = {"n": 0}

    def store_info():
        buf = img.read_or_none(store_va, 12)
        hit = insn_mov_imm_disp32(buf, 0)
        if not hit:
            return None
        imm_off, disp = hit
        breg = mu.reg_read(reg_id(GPRS[base_reg(buf, 0)]))
        return struct.unpack_from("<I", buf, imm_off)[0], breg + disp

    def hook(mu_, address, size, _user):
        steps["n"] += 1
        if address == store_va:
            info = store_info()
            if info:
                state["stored"], state["dest"] = info
            mu_.emu_stop()
            return
        if steps["n"] > MAX_STEPS:
            mu_.emu_stop()
            return
        code = img.read_or_none(address, 8) or b""
        if code[:1] == b"\xe8":                       # call -> skip, fake result
            mu_.reg_write(UC_X86_REG_RAX, SCRATCH + 0x8000)
            mu_.reg_write(UC_X86_REG_RIP, address + 5)
        elif code[:1] in (b"\xff",):                  # indirect call
            mu_.emu_stop()

    # registers must be readable before the run for the lea destination
    mu.hook_add(UC_HOOK_CODE, hook)
    try:
        mu.emu_start(lea_va, 0, count=MAX_STEPS)
    except Exception as exc:                          # unicorn raises on bad memory
        raise RuntimeError(f"emulation failed at {mu.reg_read(UC_X86_REG_RIP):#x}: {exc}")

    code = img.read_or_none(lea_va, 8) or b""
    dest = lea_dest_reg(code, 0)
    literal = mu.reg_read(reg_id(GPRS[dest]))
    raw = img.read_or_none(literal, 8)
    state["literal"] = raw if raw is not None else None
    return state


def report(title: str, img: Image, block: dict) -> dict:
    st = run(img, block)
    text = (st["literal"] or b"").decode("utf-16le", "replace").split("\0")[0]
    stored = st["stored"]
    if stored is None:
        print(f"{title:<10}: emulation did not reach the store")
    else:
        print(f"{title:<10}: edition string {text!r}  stored={stored} "
              f"decoded={decode(stored)}  destination={st['dest']:#x}")
    return st


def main() -> int:
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "Bandizip.exe")
    img = Image(src)
    block = plan(img)
    report("pristine", img, block)

    patched = Image(src)
    apply(patched, block)
    tmp = Path(tempfile.gettempdir()) / ("emulated_" + src.name)
    tmp.write_bytes(patched.data)
    report("patched", Image(tmp), block)

    st = run(Image(tmp), block)
    ok = decode(st["stored"]) == 1000 and (st["literal"] or b"")[:6] == "PRO".encode("utf-16le")
    print("PASS" if ok else "FAIL: the patched block does not select the Professional edition")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
