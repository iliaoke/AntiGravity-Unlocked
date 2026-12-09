#!/usr/bin/env python3
"""Apply adaptive region unlock to Antigravity binaries (`agy` CLI / VSCode backend / `language_server`)
on Windows 11 (x86-64 / arm64 PE32+), macOS (arm64 Mach-O), and Linux (x86-64 / arm64 ELF64, PIE & non-PIE).

Patches `authclient.checkFreeTierEligibility` / `authclient.ValidateAndOnboardAccount`
to bypass the `ineligibleTiers` "free-tier" check while leaving `allowedTiers` untouched.

Usage:
    agy-patch.py [--binary PATH | --vscode] [--dry-run] [--in-place]
    agy-patch.py [--binary PATH | --vscode] --locate      # print symbols, change nothing

Without --in-place the result is written to PATH.patched (and ad-hoc signed on macOS).
"""

import argparse
import array
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys

PCLNTAB_MAGICS = (0xFFFFFFF1, 0xFFFFFFF0)
FREE_TIE = bytes.fromhex("667265652d746965")
REGION_FUNCS = (
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
)


class PatchError(Exception):
    pass


def sxt(val, bits):
    mask = 1 << (bits - 1)
    return (val & (mask - 1)) - (val & mask)


def read_cstr(data, off, limit=2048):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def parse_container(data):
    if len(data) < 64:
        raise PatchError("file too small to be a valid executable")
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return _macho_container(data)
    if data[:4] == b"\x7fELF":
        return _elf_container(data)
    if data[:2] == b"MZ":
        return _pe_container(data)
    raise PatchError("unrecognised container (want Mach-O, ELF64 or PE)")


def _macho_container(data):
    ncmds = struct.unpack_from("<I", data, 16)[0]
    cputype = struct.unpack_from("<I", data, 4)[0]
    arch = "arm64" if cputype == 0x0100000C else ("x86-64" if cputype == 0x01000007 else None)
    if arch is None:
        raise PatchError(f"unsupported Mach-O cputype {cputype:#x}")
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, size = struct.unpack_from("<II", data, off)
        if size < 8 or off + size > len(data):
            break
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            sect = off + 72
            for _ in range(nsects):
                if sect + 80 > off + size:
                    break
                if data[sect:sect + 16].rstrip(b"\0") == b"__text":
                    addr, sz, offset = struct.unpack_from("<QQI", data, sect + 32)
                    return {
                        "format": "Mach-O",
                        "arch": arch,
                        "text_va": addr,
                        "text_off": offset,
                        "text_size": sz,
                        "rela_dyn": None,
                        "sections": [],
                    }
                sect += 80
        off += size
    raise PatchError("__text section not found")


def _elf_container(data):
    if data[4] != 2 or data[5] != 1:
        raise PatchError("only 64-bit little-endian ELF is handled")
    machine = struct.unpack_from("<H", data, 18)[0]
    arch = {0xB7: "arm64", 0x3E: "x86-64"}.get(machine)
    if arch is None:
        raise PatchError(f"unsupported ELF machine {machine:#x}")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or shentsize < 64 or shnum == 0 or shstrndx >= shnum:
        raise PatchError("ELF missing valid section headers")
    shstr_entry = shoff + shstrndx * shentsize
    if shstr_entry + 64 > len(data):
        raise PatchError("ELF shstrtab entry out of bounds")
    strtab_off = struct.unpack_from("<Q", data, shstr_entry + 24)[0]

    sections = []
    by_name = {}
    for i in range(shnum):
        sh = shoff + i * shentsize
        if sh + 64 > len(data):
            break
        nameoff, _stype, _sflags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, sh)
        name = read_cstr(data, strtab_off + nameoff, 256)
        sec = (name, addr, offset, size)
        sections.append(sec)
        if name and name not in by_name:
            by_name[name] = sec

    if ".text" not in by_name:
        raise PatchError(".text section not found")
    _, text_va, text_off, text_size = by_name[".text"]
    return {
        "format": "ELF64",
        "arch": arch,
        "text_va": text_va,
        "text_off": text_off,
        "text_size": text_size,
        "rela_dyn": by_name.get(".rela.dyn"),
        "sections": sections,
    }


def _pe_container(data):
    if len(data) < 0x100:
        raise PatchError("file too small to be a valid PE32+ executable")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe < 0x40 or pe + 136 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise PatchError("bad PE signature")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    arch = {0xAA64: "arm64", 0x8664: "x86-64"}.get(machine)
    if arch is None:
        raise PatchError(f"unsupported PE machine {machine:#x}")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if opt_size < 112 or opt + opt_size > len(data):
        raise PatchError("PE Optional Header truncated")
    opt_magic = struct.unpack_from("<H", data, opt)[0]
    if opt_magic != 0x020B:
        raise PatchError(f"only 64-bit PE32+ is supported (magic={opt_magic:#x})")
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    checksum_off = opt + 64
    dll_chars_off = opt + 70
    dll_chars = struct.unpack_from("<H", data, dll_chars_off)[0]
    num_rva = struct.unpack_from("<I", data, opt + 108)[0]
    sec_dir_off = (opt + 112 + 32) if (num_rva > 4 and opt + 152 <= opt + opt_size) else None
    cert_off, cert_size = struct.unpack_from("<II", data, sec_dir_off) if sec_dir_off else (0, 0)
    sect_table = opt + opt_size
    sections = []
    text_sec = None
    max_raw_end = 0
    for i in range(nsec):
        sect = sect_table + i * 40
        if sect + 40 > len(data):
            break
        name = data[sect:sect + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, sect + 8)
        entry = (name, image_base + vaddr, rawptr, rawsize, vsize)
        sections.append(entry)
        if rawptr > 0 and rawsize > 0:
            max_raw_end = max(max_raw_end, rawptr + rawsize)
        if name == ".text" and text_sec is None:
            text_sec = entry
    if text_sec is None:
        raise PatchError(".text section not found")
    _, text_va, text_off, text_rawsize, text_vsize = text_sec
    return {
        "format": "PE",
        "arch": arch,
        "text_va": text_va,
        "text_off": text_off,
        "text_size": text_vsize or text_rawsize,
        "text_rawsize": text_rawsize,
        "checksum_off": checksum_off,
        "dll_chars_off": dll_chars_off,
        "dll_chars": dll_chars,
        "sec_dir_off": sec_dir_off,
        "cert_off": cert_off,
        "cert_size": cert_size,
        "max_raw_end": max_raw_end,
        "rela_dyn": None,
        "sections": sections,
    }


def file_off_to_va(container, file_off):
    if container["format"] == "ELF64":
        for _nm, sa, so, ss in container["sections"]:
            if ss > 0 and sa > 0 and so <= file_off < so + ss:
                return sa + (file_off - so)
        return file_off
    if container["format"] == "PE":
        for _nm, sa, so, rawsize, vsize in container["sections"]:
            if so > 0 and max(rawsize, vsize) > 0 and so <= file_off < so + rawsize:
                return sa + (file_off - so)
    return container["text_va"] - container["text_off"] + file_off


def _resolve_pe_go_text_base(data, container, pcln_off, ftab_rel, text_start):
    tva, toff, tsz = container["text_va"], container["text_off"], container["text_size"]
    if tva <= text_start < tva + tsz:
        return text_start, toff + (text_start - tva), "pclntab_header"
    pcln_va = file_off_to_va(container, pcln_off)
    expected_ftab = pcln_va + ftab_rel
    needle = struct.pack("<Q", pcln_va)
    ranges = []
    for nm, _sa, so, rawsize, _vsize in container["sections"]:
        if nm != ".text" and so > 0 and rawsize >= 0xD0:
            r = (so, min(len(data), so + rawsize))
            ranges.insert(0, r) if nm == ".data" else ranges.append(r)
    for r_start, r_end in ranges:
        pos = r_start
        while pos + 0xC0 <= r_end:
            hit = data.find(needle, pos, r_end)
            if hit < 0 or hit + 0xC0 > r_end:
                break
            pos = hit + 8
            if struct.unpack_from("<Q", data, hit + 0x80)[0] != expected_ftab:
                continue
            minpc, maxpc, mod_text = struct.unpack_from("<QQQ", data, hit + 0xA0)
            if tva <= mod_text < tva + tsz and minpc >= tva and mod_text < maxpc <= tva + tsz + 0x1000:
                return mod_text, toff + (mod_text - tva), "pe_firstmoduledata"
    return tva, toff, "text_section_start"


def compute_pe_checksum(data, checksum_off):
    total = 0
    mv = memoryview(data)
    if sys.byteorder == "little" and (checksum_off & 1) == 0:
        a1 = array.array("H")
        a1.frombytes(mv[:checksum_off])
        total += sum(a1)
        rem = len(data) - (checksum_off + 4)
        even_end = checksum_off + 4 + (rem & ~1)
        a2 = array.array("H")
        a2.frombytes(mv[checksum_off + 4:even_end])
        total += sum(a2)
        if rem & 1:
            total += data[-1]
    else:
        for off in range(0, len(data) & ~1, 2):
            if off not in (checksum_off, checksum_off + 2):
                total += struct.unpack_from("<H", data, off)[0]
        if len(data) & 1:
            total += data[-1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def finalize_pe_image(data, container):
    sec_dir_off = container.get("sec_dir_off")
    cert_off = container.get("cert_off", 0)
    cert_size = container.get("cert_size", 0)
    max_raw_end = container.get("max_raw_end", 0)
    if sec_dir_off is not None and cert_off > 0 and cert_size > 0:
        cert_end = cert_off + cert_size
        if cert_off >= max_raw_end and cert_end <= len(data) and (len(data) - cert_end) < 16:
            if all(b == 0 for b in data[cert_end:]):
                del data[cert_off:]
        struct.pack_into("<II", data, sec_dir_off, 0, 0)
    if container.get("dll_chars", 0) & 0x0080:
        struct.pack_into("<H", data, container["dll_chars_off"], container["dll_chars"] & ~0x0080)
    chk = compute_pe_checksum(data, container["checksum_off"])
    struct.pack_into("<I", data, container["checksum_off"], chk)
    return chk


def _resolve_elf_go_text_base(data, container, pcln_off, text_start):
    tva = container["text_va"]
    toff = container["text_off"]
    tsz = container["text_size"]
    if tva <= text_start < tva + tsz:
        return text_start, toff + (text_start - tva), "pclntab_header"

    rela_sec = container["rela_dyn"]
    if rela_sec and rela_sec[3] >= 24:
        pcln_va = file_off_to_va(container, pcln_off)
        _, _, roff, rsz = rela_sec
        rend = min(len(data), roff + rsz)
        needle = struct.pack("<Q", pcln_va)
        pos = roff
        while pos < rend:
            hit = data.find(needle, pos, rend)
            if hit < 0:
                break
            pos = hit + 8
            if (hit - roff) % 24 != 16:
                continue
            mva = struct.unpack_from("<Q", data, hit - 16)[0]
            cands = {}

            def scan_range(start_off, end_off):
                for q in range(start_off, end_off - 23, 24):
                    ro, _, ra = struct.unpack_from("<QQq", data, q)
                    if mva <= ro < mva + 0x160 and tva <= ra < tva + tsz:
                        cands[ra] = cands.get(ra, 0) + 1

            scan_range(max(roff, hit - 16 - 24 * 64), min(rend, hit - 16 + 24 * 128))
            if not cands:
                scan_range(roff, rend)
            if cands:
                best_va = sorted(cands.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
                return best_va, toff + (best_va - tva), "rela_firstmoduledata"

    return tva, toff, "text_section_start"


def build_functions(data, container):
    """Locate region validation functions from .gopclntab, resolving PIE ELF64 text base when needed."""
    minlc = 4 if container["arch"] == "arm64" else 1
    for magic in PCLNTAB_MAGICS:
        pat = struct.pack("<I", magic) + bytes([0, 0, minlc, 8])
        pos = 0
        while True:
            base = data.find(pat, pos)
            if base < 0:
                break
            pos = base + 4
            if base + 72 > len(data):
                continue
            nfunc = struct.unpack_from("<Q", data, base + 8)[0]
            text_start = struct.unpack_from("<Q", data, base + 24)[0]
            fn_off = struct.unpack_from("<Q", data, base + 32)[0]
            pcln_off = struct.unpack_from("<Q", data, base + 64)[0]
            if not (1 <= nfunc < 5_000_000):
                continue
            ft = base + pcln_off
            fnm = base + fn_off
            if pcln_off <= 0 or fn_off <= 0 or ft + (nfunc + 1) * 8 > len(data) or fnm >= len(data):
                continue

            if container["format"] == "ELF64":
                go_tva, go_toff, source = _resolve_elf_go_text_base(data, container, base, text_start)
            elif container["format"] == "PE":
                go_tva, go_toff, source = _resolve_pe_go_text_base(data, container, base, pcln_off, text_start)
            else:
                go_tva, go_toff, source = container["text_va"], container["text_off"], "text_section_start"

            found = {}
            for k in range(nfunc):
                eo, fo = struct.unpack_from("<II", data, ft + k * 8)
                frec = ft + fo
                if frec + 8 > len(data):
                    continue
                no = struct.unpack_from("<i", data, frec + 4)[0]
                if no < 0 or fnm + no >= len(data):
                    continue
                nm = read_cstr(data, fnm + no, 512)
                for suf in REGION_FUNCS:
                    if suf not in found and (nm == suf or nm.endswith("/" + suf) or nm.endswith("." + suf)):
                        neo = struct.unpack_from("<I", data, ft + (k + 1) * 8)[0]
                        found[suf] = {
                            "name": nm,
                            "entryoff": eo,
                            "next_entryoff": neo,
                            "size": max(0, neo - eo),
                            "fn_start": go_toff + eo,
                            "fn_end": go_toff + neo,
                            "fn_va": go_tva + eo,
                        }
                if len(found) == len(REGION_FUNCS):
                    break

            return found, go_tva, go_toff, source, nfunc

    raise PatchError("Go .gopclntab not found")


def is_x64_early_return_nil(b, pos, fn_e):
    if pos is None or pos < 0 or pos >= fn_e:
        return False
    lim = min(fn_e, pos + 0x18)
    has_zero_eax = False
    for i in range(pos, lim):
        if b[i] == 0xE8:
            return False
        if (i + 1 < lim and b[i] in (0x31, 0x33) and b[i + 1] == 0xC0) or (
            i + 4 < lim and b[i] == 0xB8 and b[i + 1] == 0 and b[i + 2] == 0 and b[i + 3] == 0 and b[i + 4] == 0
        ):
            has_zero_eax = True
        if b[i] == 0xC3:
            return has_zero_eax
    return False


def analyze_region_x64(b, fn_s, fn_e):
    cands = []
    seen = set()
    for p in range(fn_s, fn_e - 24):
        if (b[p] in (0x48, 0x49)) and b[p + 1] == 0x83 and (b[p + 2] & 0xF8) == 0xF8 and b[p + 3] == 0x09:
            clen = 4
        elif b[p] == 0x83 and (b[p + 1] & 0xF8) == 0xF8 and b[p + 2] == 0x09 and not (p > fn_s and b[p - 1] in (0x48, 0x49)):
            clen = 3
        else:
            continue
        jo = p + clen
        if jo in seen or jo + 2 > fn_e:
            continue
        b0, b1 = b[jo], b[jo + 1]
        if b0 == 0x0F and b1 == 0x85 and jo + 6 <= fn_e:
            r32 = struct.unpack_from("<i", b, jo + 2)[0]
            jlen, st, tgt, pbytes = 6, "unpatched", jo + 6 + r32, b"\x90\xe9" + bytes(b[jo + 2:jo + 6])
        elif b0 == 0x90 and b1 == 0xE9 and jo + 6 <= fn_e:
            r32 = struct.unpack_from("<i", b, jo + 2)[0]
            jlen, st, tgt, pbytes = 6, "patched", jo + 6 + r32, bytes(b[jo:jo + 6])
        elif b0 == 0xE9 and jo + 6 <= fn_e and b[jo + 5] == 0x90:
            r32 = struct.unpack_from("<i", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 6, "patched", jo + 5 + r32, bytes(b[jo:jo + 6])
        elif b0 == 0x75:
            r8 = struct.unpack_from("<b", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 2, "unpatched", jo + 2 + r8, bytes([0xEB, b[jo + 1]])
        elif b0 == 0xEB:
            r8 = struct.unpack_from("<b", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 2, "patched", jo + 2 + r8, bytes(b[jo:jo + 2])
        else:
            continue
        fi = b.find(FREE_TIE, jo + jlen, min(fn_e, jo + jlen + 24))
        if fi < 0:
            continue
        tail_end, ltop = None, None
        for q in range(fi + 8, min(fn_e - 6, fi + 0x30)):
            nq = -1
            if b[q] == 0x80 and (b[q + 1] & 0xF8) == 0x78 and b[q + 2] == 0x08 and b[q + 3] == 0x72:
                nq = q + 4
            elif b[q] == 0x80 and b[q + 1] == 0x7C and b[q + 3] == 0x08 and b[q + 4] == 0x72:
                nq = q + 5
            if nq < 0 or nq + 2 > fn_e:
                continue
            tt, te = None, None
            if b[nq] == 0x0F and b[nq + 1] == 0x85 and nq + 6 <= fn_e:
                tt = nq + 6 + struct.unpack_from("<i", b, nq + 2)[0]
                te = nq + 6
            elif b[nq] == 0x75:
                tt = nq + 2 + struct.unpack_from("<b", b, nq + 1)[0]
                te = nq + 2
            if tt is not None and fn_s <= tt < p:
                ltop, tail_end = tt, te
                break
        if tail_end is None:
            continue
        exits = []
        for r in range(ltop, min(p, ltop + 0x48) - 2):
            d = None
            if b[r] == 0x0F and 0x80 <= b[r + 1] <= 0x8F and r + 6 <= fn_e:
                d = r + 6 + struct.unpack_from("<i", b, r + 2)[0]
            elif 0x70 <= b[r] <= 0x7F:
                d = r + 2 + struct.unpack_from("<b", b, r + 1)[0]
            if d is not None and tail_end <= d < fn_e:
                exits.append(d)
        if not exits:
            continue
        imm_brk = None
        if tail_end + 2 <= fn_e and b[tail_end] == 0xEB:
            imm_brk = tail_end + 2 + struct.unpack_from("<b", b, tail_end + 1)[0]
        elif tail_end + 5 <= fn_e and b[tail_end] == 0xE9:
            imm_brk = tail_end + 5 + struct.unpack_from("<i", b, tail_end + 1)[0]
        is_brk = imm_brk is not None and imm_brk in exits
        is_ret = (not is_brk) and is_x64_early_return_nil(b, imm_brk if imm_brk is not None else tail_end, fn_e)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and tgt == ltop and any(d > tail_end + 0x10 for d in exits)
        seen.add(jo)
        cands.append((jo, st, pbytes, has_body, is_alw))
    inel = [c for c in cands if c[3]]
    alw = [c for c in cands if c[4] and not c[3]]
    if len(inel) != 1 or any(c[1] != "unpatched" for c in alw):
        return None
    return inel[0][0], inel[0][1], inel[0][2]


def analyze_region_a64(b, fn_s, fn_e):
    def dec_bne(w, o):
        return o + sxt((w >> 5) & 0x7FFFF, 19) * 4 if (w & 0xFF00001F) == 0x54000001 else None

    def dec_cb(w, o):
        return o + sxt((w >> 5) & 0x7FFFF, 19) * 4 if (w & 0xFF000010) == 0x54000000 else None

    def dec_b(w, o):
        return o + sxt(w & 0x03FFFFFF, 26) * 4 if (w & 0xFC000000) == 0x14000000 else None

    def is_early_return_nil(start_off):
        if start_off < 0 or start_off + 4 > fn_e:
            return False
        pos = start_off
        jt = dec_b(struct.unpack_from("<I", b, pos)[0], pos)
        if jt is not None and 0 <= jt and jt + 4 <= fn_e:
            pos = jt
        lim = min(fn_e, pos + 0x20)
        has_zero_x0 = False
        for off in range(pos, lim - 3, 4):
            w = struct.unpack_from("<I", b, off)[0]
            if (w & 0xFC000000) == 0x94000000 or (w & 0xFFFFFC1F) == 0xD63F0000:
                return False
            if w in (0xAA1F03E0, 0x2A1F03E0, 0xD2800000, 0x52800000):
                has_zero_x0 = True
            if w == 0xD65F03C0:
                return has_zero_x0
        return False

    cands = []
    for p in range(fn_s, fn_e - 20, 4):
        w0, w1 = struct.unpack_from("<II", b, p)
        if (w0 & 0x7FFFFC1F) != 0x7100241F:
            continue
        t_off = dec_bne(w1, p + 4)
        st = "unpatched" if t_off is not None else None
        if t_off is None:
            t_off = dec_b(w1, p + 4)
            if t_off is not None:
                st = "patched"
        if t_off is None or not (fn_s <= t_off < p):
            continue
        te, inter = None, 0
        for q in range(p + 8, min(fn_e - 8, p + 0x48) + 1, 4):
            wq0, wq1 = struct.unpack_from("<II", b, q)
            if (wq0 & 0x7FFFFC1F) == 0x7101C81F and dec_bne(wq1, q + 4) == t_off:
                te = q + 8
                break
            if dec_bne(wq0, q) == t_off:
                inter += 1
        if te is None or inter < 1:
            continue
        exits = []
        for r in range(t_off, min(p, t_off + 0x30), 4):
            d = dec_cb(struct.unpack_from("<I", b, r)[0], r)
            if d is not None and d >= te:
                exits.append(d)
        if not exits:
            continue
        is_brk = all(d == te for d in exits)
        is_ret = (not is_brk) and is_early_return_nil(te)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and any(d > te for d in exits)
        cands.append((p + 4, st, t_off, has_body, is_alw))
    inel = [c for c in cands if c[3]]
    alw = [c for c in cands if c[4] and not c[3]]
    if len(inel) != 1 or any(c[1] != "unpatched" for c in alw):
        return None
    bo, st, t_off = inel[0][0], inel[0][1], inel[0][2]
    off26 = (t_off - bo) // 4
    pbytes = struct.pack("<I", (0x14000000 | (off26 & 0x03FFFFFF)) & 0xFFFFFFFF)
    return bo, st, pbytes


def patch_region(data, funcs, arch, container=None):
    present = [(sym, funcs[sym]) for sym in REGION_FUNCS if sym in funcs]
    if not present:
        raise PatchError(f"{' / '.join(REGION_FUNCS)}: symbol not found")
    hits = []
    for sym, fn in present:
        fn_s = max(container["text_off"], fn["fn_start"]) if container else fn["fn_start"]
        fn_e = min(len(data), fn["fn_end"])
        if fn_e <= fn_s + 24:
            continue
        hit = analyze_region_a64(data, fn_s, fn_e) if arch == "arm64" else analyze_region_x64(data, fn_s, fn_e)
        if hit is not None:
            hits.append((sym, fn_s, fn_e, hit))
    if len(hits) == 0:
        checked = ", ".join(sym for sym, _ in present)
        raise PatchError(f"{checked}: present but free-tier branch pattern could not be matched safely")
    if len(hits) > 1:
        matched = ", ".join(sym for sym, _, _, _ in hits)
        raise PatchError(f"{matched}: ambiguous free-tier branch match across multiple functions")
    sym, fn_s, fn_e, (bo, st, pbytes) = hits[0]
    if st == "patched":
        return False, f"{sym}: already patched (@ file {bo:#x})"
    data[bo:bo + len(pbytes)] = pbytes
    if container is not None and container.get("format") == "PE":
        finalize_pe_image(data, container)
        fn_e = min(len(data), fn_e)
    verify = analyze_region_a64(data, fn_s, fn_e) if arch == "arm64" else analyze_region_x64(data, fn_s, fn_e)
    if verify is None or verify[0] != bo or verify[1] != "patched":
        raise PatchError(f"{sym}: in-memory verification failed after patching")
    return True, f"{sym}: patched free-tier branch @ file {bo:#x} ({pbytes.hex(' ')})"


OFFICIAL_WIN_APP_DIRS = {"antigravity", "antigravity.orig", "antigravity ide", "antigravity ide.orig"}
OFFICIAL_LINUX_ROOTS = (
    "/opt/antigravity",
    "/opt/antigravity.orig",
    "/opt/antigravity ide",
    "/opt/antigravity ide.orig",
    "/usr/share/antigravity",
    "/usr/share/antigravity.orig",
    "/usr/lib/antigravity",
    "/usr/lib/antigravity.orig",
)


def is_official_antigravity_path(path):
    abs_path = os.path.abspath(path)
    real_path = os.path.realpath(abs_path)
    env_roots = []
    if os.environ.get("LOCALAPPDATA"):
        env_roots.append(os.environ["LOCALAPPDATA"].replace("\\", "/").rstrip("/").lower() + "/programs")
    for k in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        if os.environ.get(k):
            env_roots.append(os.environ[k].replace("\\", "/").rstrip("/").lower())
    for candidate in (str(path), abs_path, real_path):
        lower = candidate.replace("\\", "/").rstrip("/").lower()
        if (
            lower == "/applications/antigravity.app"
            or lower.startswith("/applications/antigravity.app/")
            or lower == "/applications/antigravity.app.orig"
            or lower.startswith("/applications/antigravity.app.orig/")
        ):
            return True
        for lroot in OFFICIAL_LINUX_ROOTS:
            if lower == lroot or lower.startswith(lroot + "/"):
                return True
        parts = [p for p in lower.split("/") if p]
        for idx, part in enumerate(parts):
            if part in ("antigravity.app", "antigravity.app.orig"):
                return True
            if (
                idx + 3 < len(parts)
                and part == "appdata"
                and parts[idx + 1] == "local"
                and parts[idx + 2] == "programs"
                and parts[idx + 3] in OFFICIAL_WIN_APP_DIRS
            ):
                return True
            if (
                idx + 1 < len(parts)
                and part in ("program files", "program files (x86)")
                and parts[idx + 1] in OFFICIAL_WIN_APP_DIRS
            ):
                return True
        for root in env_roots:
            for dname in OFFICIAL_WIN_APP_DIRS:
                cand = f"{root}/{dname}"
                if lower == cand or lower.startswith(cand + "/"):
                    return True
    return False


def assert_not_official_antigravity(path):
    if is_official_antigravity_path(path):
        raise PatchError(f"Refusing to access official Antigravity installation: {path}")


def is_supported_executable(path):
    try:
        st = os.stat(path)
        if not os.path.isfile(path) or st.st_size < 64:
            return False
        with open(path, "rb") as fh:
            hdr = fh.read(64)
        if len(hdr) < 6:
            return False
        if hdr[:4] == b"\xcf\xfa\xed\xfe":
            return True
        if hdr[:4] == b"\x7fELF" and hdr[4] == 2 and hdr[5] == 1:
            return True
        if hdr[:2] == b"MZ" and len(hdr) >= 64 and st.st_size >= 0x100:
            pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
            if 0x40 <= pe_off <= st.st_size - 26:
                with open(path, "rb") as fh:
                    fh.seek(pe_off)
                    nt = fh.read(26)
                if len(nt) == 26 and nt[:4] == b"PE\0\0":
                    machine = struct.unpack_from("<H", nt, 4)[0]
                    opt_magic = struct.unpack_from("<H", nt, 24)[0]
                    return machine in (0x8664, 0xAA64) and opt_magic == 0x020B
    except OSError:
        return False
    return False


def resolve_homebrew_agy_wrapper(wrapper_path):
    """Resolve Homebrew's known wrapper format without executing shell code."""
    wrapper_dir = os.path.dirname(wrapper_path)
    version_dir = os.path.dirname(wrapper_dir)
    cask_dir = os.path.dirname(version_dir)
    if (
        os.path.basename(wrapper_path) != "agy"
        or os.path.basename(wrapper_dir) != ".homebrew-command-wrappers"
        or os.path.basename(cask_dir) != "antigravity-cli"
        or os.path.basename(os.path.dirname(cask_dir)) != "Caskroom"
    ):
        return None
    try:
        if not os.path.isfile(wrapper_path) or os.stat(wrapper_path).st_size > 4096:
            return None
        with open(wrapper_path, "r", encoding="utf-8") as fh:
            source = fh.read().strip()
        match = re.fullmatch(
            r'''\#!/bin/(?:bash|sh)\n(?:AGY_CLI_DISABLE_AUTO_UPDATE=(?:"true"|'true'|true)[ \t]+)?'''
            r'''exec[ \t]+(?:"([^"$`\\\r\n]+)"|'([^'\r\n]+)')[ \t]+"\$@"[ \t]*''',
            source,
        )
        if not match:
            return None
        target = match.group(1) or match.group(2)
        if (
            not os.path.isabs(target)
            or os.path.basename(target) != "antigravity"
            or os.path.realpath(os.path.dirname(target)) != version_dir
            or not os.path.exists(target)
        ):
            return None
        return os.path.realpath(target)
    except (OSError, UnicodeError):
        return None


def detect_default_agy_binary():
    home = os.path.expanduser("~")
    is_win = os.name == "nt" or sys.platform == "win32"
    local_app_data = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    candidates = []
    if os.environ.get("AGY_CLI_BIN"):
        candidates.append(os.environ["AGY_CLI_BIN"])
    if is_win:
        candidates.extend([
            os.path.join(local_app_data, "agy", "bin", "agy.exe"),
            os.path.join(local_app_data, "Programs", "agy", "bin", "agy.exe"),
            os.path.join(local_app_data, "antigravity", "bin", "agy.exe"),
            os.path.join(home, ".local", "bin", "agy.exe"),
            os.path.join(home, ".antigravity", "antigravity", "bin", "agy.exe"),
            os.path.join(home, ".antigravity", "bin", "agy.exe"),
            os.path.join(home, "bin", "agy.exe"),
        ])
    else:
        candidates.extend([
            os.path.join(home, ".local", "bin", "agy"),
            os.path.join(home, ".local", "bin", "agy.real"),
            os.path.join(home, ".antigravity", "antigravity", "bin", "agy"),
            os.path.join(home, ".antigravity", "bin", "agy"),
            os.path.join(home, "bin", "agy"),
        ])
    which_agy = shutil.which("agy.exe" if is_win else "agy") or shutil.which("agy")
    if which_agy:
        candidates.append(which_agy)
    if sys.platform == "darwin":
        candidates.append("/opt/homebrew/bin/agy")
    if not is_win:
        candidates.extend(["/usr/local/bin/agy", "/usr/bin/agy"])

    seen = set()
    for cand in candidates:
        absp = os.path.abspath(os.path.expanduser(cand))
        if absp in seen:
            continue
        seen.add(absp)
        if not os.path.exists(absp):
            continue
        realp = os.path.realpath(absp)
        realp = resolve_homebrew_agy_wrapper(realp) or realp
        try:
            assert_not_official_antigravity(realp)
        except PatchError:
            continue
        if is_supported_executable(realp):
            return realp
    return os.path.join(local_app_data, "agy", "bin", "agy.exe") if is_win else os.path.expanduser("~/.local/bin/agy")


def normalize_codesign_identifier(raw_id, fallback_id=None):
    trimmed = (raw_id or "").strip()
    if not trimmed:
        return fallback_id
    stripped = re.sub(r"-[0-9a-fA-F]{40}$", "", trimmed)
    return stripped or fallback_id


def extract_codesign_identifier(path, fallback_id=None):
    if sys.platform != "darwin":
        return fallback_id
    try:
        res = subprocess.run(["codesign", "-dv", path], capture_output=True, text=True)
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"^Identifier=(.+)$", out, re.MULTILINE)
        if m and m.group(1):
            return normalize_codesign_identifier(m.group(1), fallback_id)
    except OSError:
        pass
    return fallback_id


def resign(path, container_format, identifier=None):
    if sys.platform != "darwin" or container_format != "Mach-O":
        print("[i] non-Mach-O or non-macOS target: no ad-hoc signing step applied")
        return
    cmd = ["codesign", "--force", "--sign", "-"]
    if identifier:
        cmd.extend(["--identifier", identifier])
    cmd.extend(["--options", "runtime", path])
    subprocess.run(cmd, check=True, capture_output=True)
    subprocess.run(["codesign", "--verify", "--verbose=1", path], check=True, capture_output=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None, help="path to target binary (auto-detected agy CLI if omitted)")
    ap.add_argument("--vscode", action="store_true", help="target VSCode extension backend (~/.gemini/bin/agy)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--in-place", action="store_true")
    ap.add_argument("--locate", action="store_true", help="print symbols only")
    args = ap.parse_args()

    if args.binary and args.vscode:
        sys.exit("cannot specify both --binary and --vscode")

    is_win = os.name == "nt" or sys.platform == "win32"
    if args.vscode:
        src_arg = os.path.join(os.path.expanduser("~"), ".gemini", "bin", "agy.exe" if is_win else "agy")
    elif args.binary:
        src_arg = args.binary
    else:
        src_arg = detect_default_agy_binary()

    src = os.path.abspath(os.path.expanduser(src_arg))
    assert_not_official_antigravity(src)
    if not os.path.exists(src):
        sys.exit(f"no such file: {src}")
    src_real = os.path.realpath(src)
    src_real = resolve_homebrew_agy_wrapper(src_real) or src_real
    assert_not_official_antigravity(src_real)

    with open(src_real, "rb") as fh:
        data = bytearray(fh.read())
    before = hashlib.sha256(data).hexdigest()

    container = parse_container(bytes(data))
    funcs, go_tva, go_toff, go_src, total_syms = build_functions(bytes(data), container)
    arch = container["arch"]
    print(
        f"[i] {src_real}\n[i] format={container['format']} arch={arch} "
        f"go_text_va={go_tva:#x} go_text_off={go_toff:#x} ({go_src}) symbols={total_syms}"
    )

    printed_any = False
    for sym in REGION_FUNCS:
        if sym in funcs:
            print(f"[i] {sym} -> va={funcs[sym]['fn_va']:#x} off={funcs[sym]['fn_start']:#x}")
            printed_any = True
    if not printed_any:
        print(f"[i] {' / '.join(REGION_FUNCS)} -> MISSING")

    if args.locate:
        return

    ok, msg = patch_region(data, funcs, arch, container)
    print(("[*] " if ok else "[=] ") + msg)

    after = hashlib.sha256(bytes(data)).hexdigest()
    if args.dry_run:
        if before == after:
            print("[=] dry run: nothing to change")
        else:
            print(f"[*] dry run: {before[:12]} -> {after[:12]}")
        return

    dst = src_real if args.in_place else src + ".patched"
    if before != after:
        assert_not_official_antigravity(dst)
        orig_sign_id = extract_codesign_identifier(src_real, os.path.basename(src_real))
        tmp_dst = f"{dst}.region_tmp_{os.getpid()}"
        try:
            with open(tmp_dst, "wb") as fh:
                fh.write(data)
            if not is_win:
                os.chmod(tmp_dst, 0o755)
            os.replace(tmp_dst, dst)
            resign(dst, container["format"], orig_sign_id)
        except PermissionError as exc:
            if is_win:
                raise PatchError(
                    f"cannot write {dst} ({exc}): target executable may be running; close Antigravity / VSCode / agy first"
                ) from exc
            raise
        finally:
            if os.path.exists(tmp_dst):
                try:
                    os.unlink(tmp_dst)
                except OSError:
                    pass
        print(f"[*] wrote {dst}\n    sha256 {before[:12]} -> {after[:12]}")
    else:
        print("[=] binary already up to date")


if __name__ == "__main__":
    try:
        main()
    except PatchError as exc:
        sys.exit(f"error: {exc}")
