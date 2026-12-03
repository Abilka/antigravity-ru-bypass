"""Read-only helpers for inspecting the Go/PE part of language_server.exe.

Needs Python 3.8+ and the module capstone (pip install capstone).
Addresses (va) are hexadecimal; sizes may be decimal or 0x-prefixed.

Usage:
  agybin.py <exe> pat <hexbytes>        every occurrence of a byte pattern with its Go function
  agybin.py <exe> func <va>             disassemble the function (bounds from .pdata) containing va
  agybin.py <exe> range <va> <n>        disassemble n bytes starting at va
  agybin.py <exe> hex <va> <n>          hex dump n bytes at va
  agybin.py <exe> find <hexbytes>       all occurrences of a byte pattern (exact bytes, with context)
  agybin.py <exe> str <regex>           ASCII strings matching regex (va + file offset)
  agybin.py <exe> xref <va> [len]       rip-relative lea/mov references to va..va+len from .text
  agybin.py <exe> name <va>             Go function name for va (pclntab)
  agybin.py <exe> pcln                  pclntab summary
"""
import bisect
import mmap
import os
import re
import struct
import sys

try:
    import capstone
except ImportError:
    sys.exit("module capstone is missing: pip install capstone")

PRINT = set(range(0x20, 0x7F))


class Sec:
    def __init__(self, name, va, vsz, rptr, rsz):
        self.name, self.va, self.vsz, self.rptr, self.rsz = name, va, vsz, rptr, rsz

    def __repr__(self):
        return "%s va=%x vsz=%x raw=%x rsz=%x" % (self.name, self.va, self.vsz, self.rptr, self.rsz)


class AggBin:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.m = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        m = self.m
        e = struct.unpack_from("<I", m, 0x3C)[0]
        assert m[e:e + 4] == b"PE\0\0"
        self.nsec, = struct.unpack_from("<H", m, e + 6)
        optsz, = struct.unpack_from("<H", m, e + 20)
        opt = e + 24
        assert struct.unpack_from("<H", m, opt)[0] == 0x20B
        self.entry = struct.unpack_from("<I", m, opt + 16)[0]
        self.base = struct.unpack_from("<Q", m, opt + 24)[0]
        self.size_img = struct.unpack_from("<I", m, opt + 56)[0]
        ndirs = struct.unpack_from("<I", m, opt + 108)[0]
        self.dirs = [struct.unpack_from("<II", m, opt + 112 + i * 8) for i in range(ndirs)]
        self.secs = []
        sh = opt + optsz
        for i in range(self.nsec):
            name, vsz, va, rsz, rptr = struct.unpack_from("<8sIIII", m, sh + i * 40)
            self.secs.append(Sec(name.rstrip(b"\0").decode("latin1"), va, vsz, rptr, rsz))
        self.text = self.secs[0]
        # exception directory -> function bounds
        self.pf, self.pstarts = [], []
        d = self.dirs[3]
        if d[0]:
            off = self.off(d[0])
            for i in range(d[1] // 12):
                b, en, u = struct.unpack_from("<III", m, off + i * 12)
                if b:
                    self.pf.append((b, en, u))
        self.pf.sort()
        self.pstarts = [x[0] for x in self.pf]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self._pcln = self._load_pclntab()

    # ---- address translation -------------------------------------------------
    def sec_of_rva(self, rva):
        for s in self.secs:
            if s.va <= rva < s.va + s.vsz:
                return s
        return None

    def off(self, rva):
        s = self.sec_of_rva(rva)
        if s is None or rva - s.va >= s.rsz:
            return None
        return s.rptr + (rva - s.va)

    def rva_of_off(self, off):
        for s in self.secs:
            if s.rptr <= off < s.rptr + s.rsz:
                return s.va + (off - s.rptr)
        return None

    def va_of_off(self, off):
        r = self.rva_of_off(off)
        return None if r is None else self.base + r

    def read(self, va, n):
        o = self.off(va - self.base)
        if o is None:
            return b""
        return bytes(self.m[o:o + n])

    def cstr(self, va, maxlen=200):
        o = self.off(va - self.base)
        if o is None:
            return None
        end = self.m.find(b"\0", o, o + maxlen)
        if end < 0:
            end = o + maxlen
        return bytes(self.m[o:end])

    def gostr(self, va, maxlen=120):
        """Go strings are not NUL-terminated: print the printable prefix."""
        o = self.off(va - self.base)
        if o is None:
            return None
        out = bytearray()
        for i in range(maxlen):
            c = self.m[o + i]
            if c == 0x0A and i > 0:
                break
            if c not in PRINT:
                break
            out.append(c)
        return bytes(out)

    # ---- functions -----------------------------------------------------------
    def func_at(self, va):
        rva = va - self.base
        i = bisect.bisect_right(self.pstarts, rva) - 1
        if i >= 0 and self.pf[i][0] <= rva < self.pf[i][1]:
            return self.base + self.pf[i][0], self.base + self.pf[i][1]
        return None

    def _load_pclntab(self):
        for magic, ver in ((b"\xf1\xff\xff\xff\x00\x00\x01\x08", "1.20+"), (b"\xfa\xff\xff\xff\x00\x00\x01\x08", "1.18-1.19")):
            pos = self.m.find(magic)
            while pos >= 0:
                rva = self.rva_of_off(pos)
                if rva is not None and self.sec_of_rva(rva) and self.sec_of_rva(rva).name in (".rdata", ".data"):
                    try:
                        return self._parse_pclntab(pos, ver)
                    except Exception as ex:  # keep scanning other candidates
                        sys.stderr.write("pclntab candidate at %x failed: %r\n" % (pos, ex))
                pos = self.m.find(magic, pos + 1)
        return None

    def _parse_pclntab(self, pos, ver):
        m = self.m
        nfunc, nfiles, text_start, name_off, cu_off, file_off, pc_off, pcln_off = struct.unpack_from("<8Q", m, pos + 8)
        if not (0 < nfunc < 5_000_000) or not (0 < pcln_off < 0x8000000):
            raise ValueError("bad nfunc/pcln_off")
        tab = pos + pcln_off
        # entryoffs are relative to runtime.text. The header may carry it unrelocated (0),
        # so pick the base by checking that entries land on .pdata function starts
        # (leaf functions have no unwind info, so only a majority has to match).
        pset = set(x[0] for x in self.pf)
        bases = [text_start - self.base] if text_start else []
        bases += [self.text.va]
        text_base, best = None, 0.0
        sample = min(4000, nfunc)
        for cand in bases:
            ok = 0
            for i in range(sample):
                eo, = struct.unpack_from("<I", m, tab + i * 8)
                if cand + eo in pset:
                    ok += 1
            ratio = ok / sample
            if ratio > best:
                text_base, best = cand, ratio
        if text_base is None or best < 0.4:
            raise ValueError("no text base matches .pdata (best ratio %.2f)" % best)
        entries, names = [], []
        for i in range(nfunc):
            eo, fo = struct.unpack_from("<II", m, tab + i * 8)
            if entries and eo < entries[-1] - text_base:
                raise ValueError("unsorted functab at %d" % i)
            no, = struct.unpack_from("<i", m, tab + fo + 4)
            start = pos + name_off + no
            s = m.find(b"\0", start, start + 400) if 0 <= no < cu_off else -1
            nm = b"?" if s < 0 else bytes(m[start:s])
            entries.append(text_base + eo)
            names.append(nm.decode("utf-8", "replace"))
        self.pclntab_file_off = pos
        self.pcln_ver = ver
        self.pclntab_nfunc = nfunc
        self.pcln_names = names
        # the table ends with one extra entry that marks the end of the Go text
        self.go_text_end = text_base + struct.unpack_from("<I", m, tab + nfunc * 8)[0]
        return entries, names, entries[0]

    def name_at(self, va):
        """Go function (entry rva, name) whose code range contains va, or None.

        Addresses outside the Go text (data, or native code after it) must not resolve
        to the nearest function, so va has to fall between this entry and the next one.
        """
        if not self._pcln:
            return None
        rva = va - self.base
        entries, names, _ = self._pcln
        if not (entries[0] <= rva < self.go_text_end):
            return None
        i = bisect.bisect_right(entries, rva) - 1
        if i < 0:
            return None
        if i + 1 < len(entries) and rva >= entries[i + 1]:
            return None
        return entries[i], names[i]

    # ---- disassembly ---------------------------------------------------------
    def disasm(self, start, end, out=sys.stdout):
        rva0 = start - self.base
        o = self.off(rva0)
        code = self.read(start, end - start)
        span = "[data]"
        s = self.sec_of_rva(rva0)
        if s:
            span = s.name
        out.write("---- disasm va=%x..%x (%d bytes, %s) ----\n" % (start, end, len(code), span))
        if o is None or not code:
            out.write("  (not mapped in file)\n")
            return
        for insn in self.md.disasm(code, start):
            note = self.annotate(insn)
            out.write("%012x  %-22s %s %s%s\n" % (
                insn.address, insn.bytes.hex(" "), insn.mnemonic, insn.op_str,
                ("    ; " + note) if note else ""))

    def annotate(self, insn):
        notes = []
        for op in insn.operands:
            t = None
            if op.type == capstone.x86.X86_OP_IMM and insn.mnemonic in ("call", "jmp") and not insn.mnemonic.startswith("j"):
                t = op.imm
            elif op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp
            if t is None:
                continue
            nm = self.name_at(t)
            if nm and nm[1]:
                notes.append("-> %s" % nm[1])
                continue
            sec = self.sec_of_rva(t - self.base)
            if sec is None:
                notes.append("-> %x (unmapped)" % t)
                continue
            raw = self.read(t, 32)
            txt = self.gostr(t, 48)
            if txt and len(txt) >= 4:
                notes.append("-> %x %s %r" % (t, sec.name, txt.decode("ascii", "replace")))
            else:
                notes.append("-> %x %s %s" % (t, sec.name, raw[:16].hex(" ")))
        return " | ".join(notes)


def parse_va(s):
    return int(s, 16)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    path, cmd = sys.argv[1], sys.argv[2]
    if not os.path.isfile(path):
        print("file not found: " + path)
        return 1
    try:
        b = AggBin(path)
    except (AssertionError, struct.error, IndexError):
        print("not a PE32+ (x64) file: " + path)
        return 1
    try:
        return dispatch(b, cmd, sys.argv[3:])
    except (IndexError, ValueError) as ex:
        print("bad arguments for %s: %r" % (cmd, ex))
        print(__doc__)
        return 2


def dispatch(b, cmd, a):
    if cmd == "func":
        va = parse_va(a[0])
        fr = b.func_at(va)
        if not fr:
            print("no .pdata function contains %x" % va)
            return 1
        nm = b.name_at(fr[0])
        print("function %x..%x size=%d name=%s" % (fr[0], fr[1], fr[1] - fr[0], nm[1] if nm else None))
        b.disasm(fr[0], fr[1])
    elif cmd == "range":
        b.disasm(parse_va(a[0]), parse_va(a[0]) + int(a[1], 0))
    elif cmd == "hex":
        va, n = parse_va(a[0]), int(a[1], 0)
        data = b.read(va, n)
        for i in range(0, len(data), 16):
            row = data[i:i + 16]
            print("%012x  %s  %s" % (va + i, row.hex(" "), "".join(chr(c) if c in PRINT else "." for c in row)))
    elif cmd == "find":
        pat = bytes.fromhex(a[0])
        pos, cnt = 0, 0
        while True:
            pos = b.m.find(pat, pos)
            if pos < 0:
                break
            va = b.va_of_off(pos)
            print("off=%x va=%s %s" % (pos, "%x" % va if va else "-", b.read(va, 24).hex(" ") if va else ""))
            cnt += 1
            pos += 1
        print("total %d" % cnt)
    elif cmd == "str":
        rx = re.compile(a[0].encode(), re.I)
        pos, cnt = 0, 0
        while True:
            m = rx.search(b.m, pos)
            if not m:
                break
            ctx = bytes(b.m[max(0, m.start() - 40):m.end() + 60])
            txt = "".join(chr(c) if c in PRINT else "." for c in ctx)
            print("va=%x off=%x  %s" % (b.va_of_off(m.start()) or 0, m.start(), txt))
            cnt += 1
            pos = m.end()
            if cnt >= 400:
                print("... stopped at 400")
                break
        print("total %d" % cnt)
    elif cmd == "xref":
        t = parse_va(a[0])
        lo, hi = t, t + 1
        if len(a) > 1:
            hi = t + int(a[1], 0)
        s = b.text
        data = b.m[s.rptr:s.rptr + s.rsz]
        rx = re.compile(rb"[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", re.S)
        cnt = 0
        for mm in rx.finditer(data):
            i = mm.start()
            if i + 6 > len(data):
                continue
            d = struct.unpack_from("<i", data, i + 2)[0]
            va = b.base + s.va + i
            tgt = va + 6 + d
            if lo <= tgt < hi:
                fr = b.func_at(va)
                nm = b.name_at(va)
                print("xref from va=%x  in %s %s" % (va, "%x..%x" % fr if fr else "?", nm[1] if nm else "?"))
                cnt += 1
        print("total %d" % cnt)
    elif cmd == "pat":
        # every occurrence of a byte pattern with the enclosing Go function
        pat = bytes.fromhex(a[0])
        pos, n = 0, 0
        while True:
            pos = b.m.find(pat, pos)
            if pos < 0:
                break
            va = b.va_of_off(pos)
            if va:
                nm = b.name_at(va)
                fr = b.func_at(va)
                print("%x  off=%-9s func=%s  pdata=%s" % (
                    va, "%x" % pos, nm[1] if nm else "?", "%x..%x" % fr if fr else "-"))
            n += 1
            pos += 1
        print("total %d" % n)
    elif cmd == "name":
        nm = b.name_at(parse_va(a[0]))
        print("%x %s" % nm if nm else None)
    elif cmd == "pcln":
        if not b._pcln:
            print("pclntab not found")
            return 1
        print("pclntab off=%x ver=%s nfunc=%d first_entry_rva=%x" % (
            b.pclntab_file_off, b.pcln_ver, b.pclntab_nfunc, b._pcln[2]))
        for i in range(min(5, len(b.pcln_names))):
            print("  %x %s" % (b._pcln[0][i], b.pcln_names[i]))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
