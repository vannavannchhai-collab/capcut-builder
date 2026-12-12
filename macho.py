"""
Minimal Mach-O reader/patcher (thin + fat), pure stdlib.

Supports what an iOS IPA crack/repack pipeline actually needs:
  - enumerate fat slices / thin binaries
  - read + flip FairPlay cryptid (LC_ENCRYPTION_INFO[_64])
  - find the dylib load commands already present (LC_LOAD_DYLIB & co)
  - inject a new LC_LOAD_DYLIB into the header padding
  - list segments/sections offsets (used to locate injection slack)
  - patch raw bytes / search strings inside __TEXT

No external deps. Works on Linux, macOS, Windows.
"""
import struct

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

HEADER_SIZE_32 = 28
HEADER_SIZE_64 = 32

LC_SEGMENT = 0x1
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25

DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB)
ENCRYPTION_CMDS = (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64)

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 12 | CPU_ARCH_ABI64
CPU_TYPE_X86 = 7

ARCH_NAMES = {
    (CPU_TYPE_ARM, 9): "armv7",
    (CPU_TYPE_ARM, 11): "armv7s",
    (CPU_TYPE_ARM64, 0): "arm64",
    (CPU_TYPE_ARM64, 2): "arm64e",
    (CPU_TYPE_X86, 3): "i386",
    (CPU_TYPE_X86 | CPU_ARCH_ABI64, 3): "x86_64",
}


def _cstr(b):
    i = b.find(b"\x00")
    return (b if i < 0 else b[:i]).decode("utf-8", "replace")


class Section:
    __slots__ = ("segname", "sectname", "addr", "size", "offset", "flags")

    def __init__(self, segname, sectname, addr, size, offset, flags):
        self.segname = segname
        self.sectname = sectname
        self.addr = addr
        self.size = size
        self.offset = offset
        self.flags = flags

    def __repr__(self):
        return f"<{self.segname},{self.sectname} off=0x{self.offset:x} sz=0x{self.size:x}>"


class LoadCommand:
    __slots__ = ("index", "off", "cmd", "cmdsize", "raw")

    def __init__(self, index, off, cmd, cmdsize, raw):
        self.index = index
        self.off = off
        self.cmd = cmd
        self.cmdsize = cmdsize
        self.raw = raw


class Slice:
    """One architecture inside the file (or the whole file for a thin binary)."""

    def __init__(self, data, off, size, is_fat):
        self.data = data
        self.off = off
        self.size = size
        self.is_fat = is_fat
        self.is64 = False
        self.cputype = 0
        self.cpusubtype = 0
        self.filetype = 0
        self.ncmds = 0
        self.sizeofcmds = 0
        self.flags = 0
        self.header_size = 0
        self.commands = []
        self.sections = []
        self._parse_header()

    # ---------- parsing ----------

    def _parse_header(self):
        o = self.off
        magic = struct.unpack_from("<I", self.data, o)[0]
        if magic in (MH_MAGIC, MH_MAGIC_64):
            end = "<"
        elif magic in (0xCEFAEDFE, 0xCFFAEDFE):
            end = ">"
            magic = struct.unpack_from(">I", self.data, o)[0]
        else:
            raise ValueError(f"not a Mach-O at 0x{o:x} (magic 0x{magic:08x})")
        self.is64 = magic == MH_MAGIC_64
        hs = HEADER_SIZE_64 if self.is64 else HEADER_SIZE_32
        self.header_size = hs
        (self.cputype, self.cpusubtype, self.filetype,
         self.ncmds, self.sizeofcmds, self.flags) = struct.unpack_from(end + "iIIIII", self.data, o + 4)
        self._endian = end
        self._parse_commands()

    def _parse_commands(self):
        self.commands = []
        self.sections = []
        o = self.off + self.header_size
        idx = 0
        for _ in range(self.ncmds):
            if o + 8 > len(self.data):
                break
            cmd, cmdsize = struct.unpack_from(self._endian + "II", self.data, o)
            if cmdsize < 8 or o + cmdsize > len(self.data):
                break
            lc = LoadCommand(idx, o, cmd, cmdsize, bytes(self.data[o:o + cmdsize]))
            self.commands.append(lc)
            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                self._parse_segment(lc)
            o += cmdsize
            idx += 1

    def _parse_segment(self, lc):
        o = lc.off
        if lc.cmd == LC_SEGMENT_64:
            segname = _cstr(self.data[o + 8:o + 24])
            nsects = struct.unpack_from("<I", self.data, o + 64)[0]
            so = o + 72
            for _ in range(nsects):
                sect = _cstr(self.data[so:so + 16])
                seg = _cstr(self.data[so + 16:so + 32])
                addr, size = struct.unpack_from("<QQ", self.data, so + 32)
                offset, _align, _reloff, _nreloc, flags = struct.unpack_from("<IIIII", self.data, so + 48)
                self.sections.append(Section(segname or seg, sect, addr, size, offset, flags))
                so += 80
        else:
            segname = _cstr(self.data[o + 8:o + 24])
            nsects = struct.unpack_from("<I", self.data, o + 48)[0]
            so = o + 56
            for _ in range(nsects):
                sect = _cstr(self.data[so:so + 16])
                seg = _cstr(self.data[so + 16:so + 32])
                addr, size = struct.unpack_from("<II", self.data, so + 32)
                offset = struct.unpack_from("<I", self.data, so + 40)[0]
                flags = struct.unpack_from("<I", self.data, so + 56)[0]
                self.sections.append(Section(segname or seg, sect, addr, size, offset, flags))
                so += 68

    # ---------- info ----------

    @property
    def arch(self):
        return ARCH_NAMES.get((self.cputype, self.cpusubtype & 0xFF), f"cpu{self.cputype}/{self.cpusubtype & 0xFF}")

    def dylibs(self):
        out = []
        for lc in self.commands:
            if lc.cmd in DYLIB_CMDS:
                name_off = struct.unpack_from("<I", lc.raw, 8)[0]
                out.append(_cstr(lc.raw[name_off:]).strip())
        return out

    def encryption(self):
        """-> list of (index, cmd, off_of_cryptid, cryptid, cryptoff, cryptsize)"""
        out = []
        for lc in self.commands:
            if lc.cmd in ENCRYPTION_CMDS:
                cryptoff, cryptsize, cryptid = struct.unpack_from("<III", lc.raw, 8)
                out.append((lc.index, lc.cmd, lc.off + 16, cryptid, cryptoff, cryptsize))
        return out

    @property
    def is_encrypted(self):
        return any(e[3] != 0 for e in self.encryption())

    def info(self):
        return {
            "arch": self.arch,
            "filetype": self.filetype,
            "is64": self.is64,
            "ncmds": len(self.commands),
            "encrypted": self.is_encrypted,
            "cryptid": [e[3] for e in self.encryption()],
            "dylibs": self.dylibs(),
        }

    # ---------- mutation ----------

    def clear_cryptid(self):
        """Set cryptid = 0 on every LC_ENCRYPTION_INFO[_64]. Returns count changed."""
        n = 0
        for idx, cmd, off, cryptid, _co, _cs in self.encryption():
            if cryptid != 0:
                struct.pack_into("<I", self.data, off, 0)
                n += 1
        if n:
            self._parse_commands()
        return n

    def _slack(self):
        """Bytes available between end of load commands and first section data."""
        end_lc = self.off + self.header_size + self.sizeofcmds
        cand = [s.offset for s in self.sections if s.offset >= end_lc and s.size > 0]
        if not cand:
            return 0
        return min(cand) - end_lc

    def add_dylib(self, path, weak=False):
        """Insert an LC_LOAD_DYLIB (or LC_LOAD_WEAK_DYLIB) pointing at `path`.

        Requires padding after the load commands, which iOS binaries normally have.
        Returns True on success.
        """
        payload = path.encode() + b"\x00"
        cmdsize = 24 + len(payload)
        cmdsize = (cmdsize + 7) & ~7
        if self._slack() < cmdsize:
            return False
        end_lc = self.off + self.header_size + self.sizeofcmds
        cmd = LC_LOAD_WEAK_DYLIB if weak else LC_LOAD_DYLIB
        buf = bytearray(cmdsize)
        struct.pack_into("<IIIIII", buf, 0, cmd, cmdsize, 24, 2, 0x10000, 0x10000)
        buf[24:24 + len(payload)] = payload
        self.data[end_lc:end_lc + cmdsize] = bytes(buf)
        # bump ncmds / sizeofcmds in the header
        struct.pack_into(self._endian + "II", self.data, self.off + 16, self.ncmds + 1, self.sizeofcmds + cmdsize)
        self.ncmds += 1
        self.sizeofcmds += cmdsize
        self._parse_commands()
        return True

    def patch_bytes(self, old, new, limit=0):
        if len(old) != len(new):
            raise ValueError("in-place patch requires equal length")
        hits = 0
        start = self.off
        while True:
            i = self.data.find(old, start)
            if i < 0:
                break
            self.data[i:i + len(new)] = new
            hits += 1
            start = i + len(new)
            if limit and hits >= limit:
                break
        return hits

    def find_string(self, needle):
        if isinstance(needle, str):
            needle = needle.encode()
        out = []
        start = self.off
        while True:
            i = self.data.find(needle, start)
            if i < 0:
                break
            out.append(i - self.off)
            start = i + 1
        return out


class MachOFile:
    """Container for a thin or fat Mach-O file held in a bytearray."""

    def __init__(self, path=None, data=None):
        if data is None:
            with open(path, "rb") as f:
                data = f.read()
        self.data = bytearray(data)
        self.slices = []
        self._parse()

    def _parse(self):
        d = self.data
        if len(d) < 4:
            raise ValueError("file too small")
        magic = struct.unpack_from(">I", d, 0)[0]
        if magic in (FAT_MAGIC, FAT_MAGIC_64):
            nfat = struct.unpack_from(">I", d, 4)[0]
            is64 = magic == FAT_MAGIC_64
            o = 8
            for _ in range(nfat):
                if is64:
                    _cpu, _sub, offset, size, _align = struct.unpack_from(">iIQQI", d, o)
                    o += 32
                else:
                    _cpu, _sub, offset, size, _align = struct.unpack_from(">iIIII", d, o)
                    o += 20
                self.slices.append(Slice(self.data, offset, size, True))
        else:
            self.slices.append(Slice(self.data, 0, len(d), False))

    @property
    def is_fat(self):
        return len(self.slices) > 1 or (self.slices and self.slices[0].is_fat)

    @property
    def is_encrypted(self):
        return any(s.is_encrypted for s in self.slices)

    def info(self):
        return {
            "fat": self.is_fat,
            "encrypted": self.is_encrypted,
            "slices": [s.info() for s in self.slices],
        }

    def clear_cryptid(self):
        return sum(s.clear_cryptid() for s in self.slices)

    def add_dylib(self, path, weak=False):
        return all(s.add_dylib(path, weak=weak) for s in self.slices)

    def save(self, path):
        with open(path, "wb") as f:
            f.write(self.data)
