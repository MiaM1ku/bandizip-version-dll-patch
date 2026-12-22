#!/usr/bin/env python3
"""
Independent model of the adaptive version.dll patch.

The model mirrors src/version.c step by step and is used to verify the
fingerprints and the resulting code against a real Bandizip.exe:

  python3 tools/verify_patch.py [Bandizip.exe]

Steps (identical to the DLL):

  * locate the image's unique wide L"PRO" literal - the replacement string;
  * find every `lea r64, [rip+d]` that targets the wide L"STD" literal and is
    followed, within DECISION_WINDOW bytes, by `mov dword [rXX+disp], imm32`
    with decode(imm) == 100 - exactly one such pair must exist;
  * the displacement of that store is the edition field offset; the
    Professional value is taken from another store to the same field that
    decodes to 1000, else computed from the decode routine;
  * every other Standard-edition writer for that field inside a function
    carrying the decode masks is redirected as well, and the field's unique
    `mov dword [rip+X], 152` initial value is redirected too.

Known-good images:

    Bandizip 7.4.6  Bandizip.exe   7.46.0.1  edition field 0x120
    Bandizip 7.47   Bandizip.x64.exe 7.47.0.1 edition field 0x120 + re-assertion
    Bandizip 8.03   Bandizip.exe   8.3.0.1   edition field 0x168 + re-assertion

Exit status is non-zero when the image does not match or when a post-condition
fails, so the script doubles as the build gate.
"""

import re
import struct
import sys
import tempfile
import subprocess
from pathlib import Path

W_STD = "STD".encode("utf-16le") + b"\x00\x00"
W_PRO = "PRO".encode("utf-16le") + b"\x00\x00"

DECISION_WINDOW = 0x80          # lea -> edition store distance
MASK_WINDOW = 0x800             # decode masks around a re-assertion site
MAX_SITES = 8

ED_STD, ED_PRO, ED_ENT = 100, 1000, 10000

EDITION_NAMES = {ED_STD: "STD", ED_PRO: "PRO", ED_ENT: "ENT"}


class PlanError(Exception):
    pass


def decode(edition: int) -> int:
    """Bandizip's inline edition decode, applied at every edition test."""
    return (((edition & 0xD5555555) << 1) | ((edition >> 1) & 0x55555555)) & 0xFFFFFFFF


def encode(public_value: int) -> int:
    """Inverse of decode() for the values the application compares against."""
    for stored in range(0x10000):
        if decode(stored) == public_value:
            return stored
    raise PlanError(f"no stored representation for {public_value}")


class Image:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = bytearray(self.path.read_bytes())
        e = struct.unpack_from("<I", self.data, 0x3C)[0]
        assert self.data[e:e + 4] == b"PE\0\0"
        coff = e + 4
        (machine, nsec, _ts, _ps, _ns, opt_size, _ch) = struct.unpack_from("<HHIIIHH", self.data, coff)
        assert machine == 0x8664, "not x86-64"
        self.opt = e + 24
        self.image_base = struct.unpack_from("<Q", self.data, self.opt + 24)[0]
        self.image_size = struct.unpack_from("<I", self.data, self.opt + 56)[0]
        self.sections = []
        sh = self.opt + opt_size
        for i in range(nsec):
            name, vsize, vaddr, rsize, roff = struct.unpack_from("<8sIIII", self.data, sh + i * 40)
            chars = struct.unpack_from("<I", self.data, sh + i * 40 + 36)[0]
            self.sections.append((name.rstrip(b"\0").decode(), vsize, vaddr, rsize, roff, chars))

    # -- address helpers -------------------------------------------------
    def rva_to_off(self, rva: int) -> int:
        for _n, vsize, vaddr, rsize, roff, _c in self.sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return roff + (rva - vaddr)
        raise KeyError(hex(rva))

    def off_to_va(self, off: int) -> int:
        for _n, vsize, vaddr, rsize, roff, _c in self.sections:
            if roff <= off < roff + rsize:
                return self.image_base + vaddr + (off - roff)
        raise KeyError(hex(off))

    def va_to_off(self, va: int) -> int:
        return self.rva_to_off(va - self.image_base)

    def read(self, va: int, n: int) -> bytes:
        off = self.va_to_off(va)
        return bytes(self.data[off:off + n])

    def read_or_none(self, va: int, n: int):
        """Like read(), but None when the range is not file backed."""
        try:
            off = self.va_to_off(va)
        except KeyError:
            return None
        if off + n > len(self.data):
            return None
        return bytes(self.data[off:off + n])

    def in_image(self, va: int, n: int) -> bool:
        lo = self.image_base
        return lo <= va and va + n <= lo + self.image_size

    def section_at(self, va: int):
        for s in self.sections:
            _n, vsize, vaddr, _rsize, _roff, _c = s
            if self.image_base + vaddr <= va < self.image_base + vaddr + vsize:
                return s
        return None

    def is_writable(self, va: int) -> bool:
        s = self.section_at(va)
        return bool(s and (s[5] & 0x80000000))

    def code_span(self):
        """(name, file offset, size, va) of every executable section."""
        for name, vsize, vaddr, rsize, roff, chars in self.sections:
            if chars & 0x20000000:                       # IMAGE_SCN_MEM_EXECUTE
                yield name, roff, min(vsize or rsize, rsize), self.image_base + vaddr


# ------------------------------------------------------------ instruction shapes

def insn_lea_rip(buf: bytes, i: int):
    """lea r64, [rip+disp32]  ->  offset of the disp32 field, target VA."""
    if i + 7 > len(buf):
        return None
    if (buf[i] & 0xF8) != 0x48 or buf[i + 1] != 0x8D:
        return None
    if (buf[i + 2] & 0xC7) != 0x05:                      # mod=00 rm=101
        return None
    disp = struct.unpack_from("<i", buf, i + 3)[0]
    return i + 3, disp


def insn_mov_imm_disp32(buf: bytes, i: int):
    """mov r/m32, imm32 with a disp32 memory operand  ->  (imm_off, disp)."""
    if i + 10 > len(buf) or buf[i] != 0xC7:
        return None
    modrm = buf[i + 1]
    if (modrm & 0xC0) != 0x80 or (modrm & 0x38) != 0:     # mod=10, reg=0
        return None
    length = 11 if (modrm & 0x07) == 4 else 10            # SIB byte
    if i + length > len(buf):
        return None
    disp = struct.unpack_from("<i", buf, i + 2 + (length == 11))[0]
    return i + length - 4, disp


def insn_mov_imm_rip(buf: bytes, i: int):
    """mov dword [rip+disp32], imm32  ->  (imm_off, target VA, va_of_insn)."""
    if i + 10 > len(buf) or buf[i] != 0xC7:
        return None
    if (buf[i + 1] & 0xC7) != 0x05:
        return None
    disp = struct.unpack_from("<i", buf, i + 2)[0]
    return i + 6, disp


def mask_near(buf: bytes, i: int) -> bool:
    lo = max(0, i - MASK_WINDOW)
    hi = min(len(buf), i + MASK_WINDOW)
    for k in range(lo, hi - 3):
        if buf[k] == 0x55 and buf[k + 1] == 0x55 and buf[k + 2] == 0x55 \
                and buf[k + 3] in (0x55, 0xD5):
            return True
    return False


# ------------------------------------------------------------------- planning

def _find_decision(img: Image):
    hits = []
    for name, roff, size, va0 in img.code_span():
        buf = bytes(img.data[roff:roff + size])
        for i in range(size):
            lea = insn_lea_rip(buf, i)
            if not lea:
                continue
            disp_off, disp = lea
            target = va0 + i + 7 + disp
            if img.read_or_none(target, 8) != W_STD:
                continue
            for j in range(i, min(i + DECISION_WINDOW, size - 10) + 1):
                store = insn_mov_imm_disp32(buf, j)
                if not store:
                    continue
                imm_off, ed_off = store
                imm = struct.unpack_from("<I", buf, imm_off)[0]
                if decode(imm) != ED_STD:
                    continue
                hits.append(dict(
                    section=name,
                    lea_off=roff + i, lea_va=va0 + i,
                    lea_disp_off=roff + disp_off,
                    std_literal_va=target,
                    store_off=roff + j, store_va=va0 + j,
                    imm_off=roff + imm_off, imm_va=va0 + imm_off,
                    edition_offset=ed_off, std_stored=imm))
                break
    if not hits:
        raise PlanError("edition decision block not found")
    if len(hits) > 1:
        raise PlanError(f"edition decision block ambiguous: {len(hits)} candidates")
    return hits[0]


def _find_pro_value(img: Image, edition_offset: int) -> int:
    for name, roff, size, va0 in img.code_span():
        buf = bytes(img.data[roff:roff + size])
        for i in range(size):
            store = insn_mov_imm_disp32(buf, i)
            if not store:
                continue
            imm_off, disp = store
            if disp != edition_offset:
                continue
            imm = struct.unpack_from("<I", buf, imm_off)[0]
            if decode(imm) == ED_PRO:
                return imm
    return encode(ED_PRO)


def _find_rewrites(img: Image, decision: dict):
    """Other Standard-edition writers for the same field + the initial value."""
    ed_off = decision["edition_offset"]
    std = decision["std_stored"]
    guards, init = [], None
    for name, roff, size, va0 in img.code_span():
        buf = bytes(img.data[roff:roff + size])
        for i in range(size):
            store = insn_mov_imm_disp32(buf, i)
            if store:
                imm_off, disp = store
                imm_va = va0 + imm_off
                if disp != ed_off or imm_va == decision["imm_va"]:
                    continue
                if struct.unpack_from("<I", buf, imm_off)[0] != std:
                    continue
                if not mask_near(buf, i):
                    continue
                if len(guards) >= MAX_SITES:
                    continue
                guards.append(dict(store_va=va0 + i, imm_off=roff + imm_off, imm_va=imm_va))
                continue
            rip = insn_mov_imm_rip(buf, i)
            if rip and init is None:
                imm_off, disp = rip
                imm = struct.unpack_from("<I", buf, imm_off)[0]
                if imm != std:
                    continue
                target = va0 + i + 10 + disp
                if not img.in_image(target, 4) or not img.is_writable(target):
                    continue
                if len(re.findall(re.escape(buf[i:i + 10]), bytes(img.data))) != 1:
                    continue          # ambiguous: leave it alone
                init = dict(store_va=va0 + i, imm_off=roff + imm_off,
                            imm_va=va0 + imm_off, field_va=target)
    return guards, init


def plan(img: Image) -> dict:
    """Locate every site src/version.c would patch.  Raises PlanError."""
    pro_hits = [m.start() for m in re.finditer(re.escape(W_PRO), bytes(img.data))]
    if len(pro_hits) != 1:
        raise PlanError(f'L"PRO" not unique: {len(pro_hits)} occurrences')
    pro_va = img.off_to_va(pro_hits[0])

    decision = _find_decision(img)
    decision["pro_va"] = pro_va
    decision["std_va"] = decision["std_literal_va"]
    decision["pro_stored"] = _find_pro_value(img, decision["edition_offset"])
    if decode(decision["pro_stored"]) != ED_PRO:
        raise PlanError("cannot derive the Professional value")

    guards, init = _find_rewrites(img, decision)
    decision["guards"] = guards
    decision["init"] = init

    # the lea must reach the PRO literal through a rel32 displacement
    new_disp = pro_va - (decision["lea_va"] + 7)
    if not -0x80000000 <= new_disp <= 0x7FFFFFFF:
        raise PlanError("PRO literal out of rel32 range")
    decision["lea_disp"] = new_disp
    return decision


def apply(img: Image, p: dict) -> Image:
    """Rewrite the image exactly like the DLL does, then re-read it."""
    struct.pack_into("<i", img.data, p["lea_disp_off"], p["lea_disp"])
    struct.pack_into("<I", img.data, p["imm_off"], p["pro_stored"])
    for g in p["guards"]:
        struct.pack_into("<I", img.data, g["imm_off"], p["pro_stored"])
    if p["init"]:
        struct.pack_into("<I", img.data, p["init"]["imm_off"], p["pro_stored"])
    return img


def verify(img: Image, p: dict) -> None:
    """Post-conditions that must hold on the patched image."""
    lea_disp = struct.unpack_from("<i", img.data, p["lea_disp_off"])[0]
    src_va = p["lea_va"] + 7 + lea_disp
    assert src_va == p["pro_va"], f"decision lea -> {src_va:#x}, expected {p['pro_va']:#x}"
    assert img.read_or_none(src_va, 8) == W_PRO, "decision lea source is not L\"PRO\""

    stored = struct.unpack_from("<I", img.data, p["imm_off"])[0]
    assert stored == p["pro_stored"] and decode(stored) == ED_PRO, "decision store is not PRO"

    for g in p["guards"]:
        v = struct.unpack_from("<I", img.data, g["imm_off"])[0]
        assert v == p["pro_stored"], f"re-assertion at {g['imm_va']:#x} not patched"

    if p["init"]:
        v = struct.unpack_from("<I", img.data, p["init"]["imm_off"])[0]
        assert v == p["pro_stored"], "initial value not patched"

    # no Standard-edition writer may survive for this field
    ed_off = p["edition_offset"]
    left = []
    for name, roff, size, va0 in img.code_span():
        buf = bytes(img.data[roff:roff + size])
        for i in range(size):
            store = insn_mov_imm_disp32(buf, i)
            if not store:
                continue
            imm_off, disp = store
            if disp == ed_off and decode(struct.unpack_from("<I", buf, imm_off)[0]) == ED_STD:
                left.append(va0 + i)
    assert not left, f"Standard-edition stores left at {[hex(x) for x in left]}"


# ----------------------------------------------------------------------- main

def report(img: Image, p: dict) -> None:
    print(f"image          : {img.path}  base={img.image_base:#x} size={img.image_size:#x}")
    print(f"decision block : lea {p['lea_va']:#x} -> store {p['store_va']:#x}"
          f"  (file off {p['store_off']:#x})")
    print(f'std literal    : {p["std_literal_va"]:#x}  {img.read_or_none(p["std_literal_va"], 8)!r}')
    print(f'pro literal    : {p["pro_va"]:#x}  {img.read_or_none(p["pro_va"], 8)!r}')
    print(f"edition offset : {p['edition_offset']:#x}")
    print(f"edition        : {p['std_stored']} -> decoded {decode(p['std_stored'])}"
          f" ({EDITION_NAMES.get(decode(p['std_stored']), '?')})")
    print(f"patch target   : {p['pro_stored']} -> decoded {decode(p['pro_stored'])}"
          f" ({EDITION_NAMES.get(decode(p['pro_stored']), '?')})")
    for g in p["guards"]:
        print(f"re-assertion   : store {g['store_va']:#x} redirected")
    if p["init"]:
        print(f"initial value  : {p['init']['store_va']:#x} -> field {p['init']['field_va']:#x}")
    else:
        print("initial value  : none found (runtime self-check disabled)")


def main() -> int:
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "Bandizip.exe")
    img = Image(src)
    try:
        p = plan(img)
    except PlanError as exc:
        print(f"FAIL: {exc}")
        return 1
    report(img, p)

    apply(img, p)
    verify(img, p)

    if len(sys.argv) > 2:
        out = Path(sys.argv[2])
        out.parent.mkdir(parents=True, exist_ok=True)
    else:
        out = Path(tempfile.gettempdir()) / ("patched_" + src.name)
    out.write_bytes(img.data)
    print(f"patched copy   : {out}")
    print("verify         : all post-conditions hold")

    dis = subprocess.run(
        ["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
         f"--start-address={p['lea_va'] - 0x20:#x}",
         f"--stop-address={p['store_va'] + 0x10:#x}", str(out)],
        capture_output=True, text=True)
    if dis.stdout.strip():
        print("\n--- patched code ---")
        print(dis.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
