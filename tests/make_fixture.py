"""Builds a synthetic .ipa used to exercise the crack pipeline offline.

Creates a fake app bundle whose main binary is a real, parseable arm64 Mach-O,
complete with an LC_ENCRYPTION_INFO_64 (cryptid=1, i.e. "still FairPlay
encrypted") plus enough header padding for dylib injection. Lets us verify
parsing / cryptid flipping / LC injection / repacking without touching a real
App Store binary.
"""
import os
import plistlib
import struct
import sys
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_DYLIB = 0xC

FIRST_SECTION_OFF = 0x1000


def build_macho(cryptid=1, existing_dylib=None):
    cmds = []

    # __TEXT segment + __text section
    seg = bytearray(72 + 80)
    struct.pack_into("<II", seg, 0, LC_SEGMENT_64, len(seg))
    seg[8:24] = b"__TEXT\x00".ljust(16, b"\x00")
    struct.pack_into("<QQQQ", seg, 24, 0x100000000, 0x4000, 0, 0x4000)
    struct.pack_into("<iiII", seg, 56, 5, 5, 1, 0)
    so = 72
    seg[so:so + 16] = b"__text\x00".ljust(16, b"\x00")
    seg[so + 16:so + 32] = b"__TEXT\x00".ljust(16, b"\x00")
    struct.pack_into("<QQ", seg, so + 32, 0x100001000, FIRST_SECTION_OFF * 2)
    struct.pack_into("<IIIII", seg, so + 48, FIRST_SECTION_OFF, 4, 0, 0, 0x80000400)
    cmds.append(bytes(seg))

    # LC_ENCRYPTION_INFO_64
    enc = struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, FIRST_SECTION_OFF, FIRST_SECTION_OFF, cryptid, 0)
    cmds.append(enc)

    if existing_dylib:
        payload = existing_dylib.encode() + b"\x00"
        size = (24 + len(payload) + 7) & ~7
        lc = bytearray(size)
        struct.pack_into("<IIIIII", lc, 0, LC_LOAD_DYLIB, size, 24, 2, 0x10000, 0x10000)
        lc[24:24 + len(payload)] = payload
        cmds.append(bytes(lc))

    blob = b"".join(cmds)
    header = struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 2, len(cmds), len(blob), 0, 0)
    out = bytearray(FIRST_SECTION_OFF * 2)
    out[0:len(header)] = header
    out[32:32 + len(blob)] = blob
    # some fake code so the section isn't empty
    for i in range(64):
        out[FIRST_SECTION_OFF + i] = (0x90 + i) & 0xFF
    return bytes(out)


def build_ipa(path, bundle_id="com.lemon.lvoverseas", cryptid=1):
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleName": "CapCut",
        "CFBundleDisplayName": "CapCut",
        "CFBundleExecutable": "CapCut",
        "CFBundleShortVersionString": "13.5.0",
        "CFBundleVersion": "13.5.0",
        "MinimumOSVersion": "15.0",
        "UIDeviceFamily": [1, 2],
    }
    app = "Payload/CapCut.app"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{app}/Info.plist", plistlib.dumps(info))
        z.writestr(f"{app}/CapCut", build_macho(cryptid=cryptid))
        z.writestr(f"{app}/PkgInfo", b"APPL????")
        z.writestr(f"{app}/Assets.car", b"\x00" * 512)
        z.writestr(f"{app}/Frameworks/libswiftCore.dylib", build_macho(cryptid=0))
        z.writestr(f"{app}/_CodeSignature/CodeResources", b"<plist/>")
        z.writestr(f"{app}/SC_Info/CapCut.sinf", b"\x00" * 128)
    return path


if __name__ == "__main__":
    outp = sys.argv[1] if len(sys.argv) > 1 else "fixture.ipa"
    build_ipa(outp)
    print(f"wrote {outp} ({os.path.getsize(outp)} bytes)")
