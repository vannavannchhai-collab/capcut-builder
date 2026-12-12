#!/usr/bin/env python3
"""
capcrack — iOS IPA crack / repack pipeline (pure stdlib)

Reads an .ipa, tells you what it is, and rewrites it:
  * bundle id / display name / version / min-iOS
  * strip FairPlay SC_Info + code signature + provisioning leftovers
  * inject a dylib (tweak / Frida gadget) as LC_LOAD_DYLIB + Frameworks copy
  * thin fat binaries down to arm64
  * repack in place without exploding the whole 500 MB archive
  * ad-hoc / ldid / codesign re-sign when a signer is available

Subcommands: info | patch | inject | thin | sign | verify | guide | repack
"""
import argparse
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from macho import MachOFile  # noqa: E402

MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

SIGNER = None


def log(msg, quiet=False):
    if not quiet:
        print(msg, flush=True)


# --------------------------------------------------------------------------
# IPA container: operate directly on the zip, only rewriting touched entries
# --------------------------------------------------------------------------

class IPA:
    def __init__(self, path):
        self.path = path
        self.zip = zipfile.ZipFile(path, "r")
        self.infos = {i.filename: i for i in self.zip.infolist()}
        self.replacements = {}   # name -> bytes
        self.additions = {}      # name -> (bytes, mode)
        self.deletions = set()
        apps = sorted({n.split("/")[1] for n in self.infos
                       if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
        if not apps:
            raise SystemExit("no Payload/*.app found - not an IPA")
        # primary app = the one with Info.plist and the shallowest path
        apps.sort(key=lambda a: (a.count("/"), len(a)))
        self.apps = apps
        self.app = apps[0]

    # -- helpers --
    def read(self, name):
        if name in self.replacements:
            return self.replacements[name]
        return self.zip.read(name)

    def has(self, name):
        return (name in self.infos and name not in self.deletions) or name in self.additions

    def replace(self, name, data, mode=None):
        if mode is not None:
            self.additions[name] = (data, mode)
            self.deletions.discard(name)
        else:
            self.replacements[name] = data

    def add(self, name, data, mode=0o644):
        self.additions[name] = (data, mode)
        self.deletions.discard(name)

    def delete(self, name):
        self.deletions.add(name)
        self.replacements.pop(name, None)
        self.additions.pop(name, None)

    def entries(self):
        return list(self.infos)

    def app_files(self, app=None, under=""):
        app = app or self.app
        pre = f"Payload/{app}/{under}"
        return [n for n in self.infos if n.startswith(pre) and not n.endswith("/")
                and n not in self.deletions]

    def is_macho(self, name):
        try:
            with self.zip.open(name) as f:
                head = f.read(4)
        except KeyError:
            return False
        return head in MACHO_MAGICS

    def info_plist(self, app=None):
        app = app or self.app
        return plistlib.loads(self.read(f"Payload/{app}/Info.plist"))

    def set_info_plist(self, plist, app=None):
        app = app or self.app
        self.replace(f"Payload/{app}/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))

    def save(self, out, fast=True):
        """Rewrite the archive. Untouched entries are streamed, and already-compressed
        ones are stored raw instead of being re-deflated (a 700 MB IPA repacks in
        seconds instead of minutes)."""
        tmp = out + ".tmp"
        total = len(self.infos)
        done = 0
        with zipfile.ZipFile(tmp, "w", allowZip64=True) as z:
            # Payload first: some installers are picky about ordering
            names = sorted(self.entries(), key=lambda n: (not n.startswith("Payload/"), n))
            for name in names:
                if name in self.deletions or name.endswith("/"):
                    continue
                src = self.infos[name]
                zi = zipfile.ZipInfo(name, date_time=src.date_time)
                zi.external_attr = src.external_attr
                if name in self.replacements:
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    z.writestr(zi, self.replacements[name])
                elif name in self.additions:
                    data, mode = self.additions[name]
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zi.external_attr = (0o100000 | mode) << 16
                    z.writestr(zi, data)
                else:
                    # skip re-deflating data that is already compressed
                    already_compressed = src.compress_type == zipfile.ZIP_STORED or \
                        src.compress_size < src.file_size * 0.98
                    if fast and already_compressed:
                        zi.compress_type = zipfile.ZIP_STORED
                    else:
                        zi.compress_type = src.compress_type
                    with self.zip.open(name) as srcf, z.open(zi, "w", force_zip64=True) as dstf:
                        shutil.copyfileobj(srcf, dstf, 1 << 20)
                done += 1
                if done % 500 == 0:
                    log(f"  repacking {done}/{total} ...", quiet=True)
            for name, (data, mode) in sorted(self.additions.items()):
                if name in self.infos or name in self.deletions:
                    continue
                zi = zipfile.ZipInfo(name)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = (0o100000 | mode) << 16
                z.writestr(zi, data)
        os.replace(tmp, out)
        return out


# --------------------------------------------------------------------------
# binary discovery
# --------------------------------------------------------------------------

def binary_list(ipa):
    """All Mach-O files worth rewriting: main exec, appex execs, frameworks, dylibs."""
    out = []
    for app in ipa.apps:
        try:
            plist = ipa.info_plist(app)
            exe = plist.get("CFBundleExecutable")
        except Exception:
            exe = None
        if exe:
            p = f"Payload/{app}/{exe}"
            if ipa.has(p) and ipa.is_macho(p):
                out.append((p, "exec"))
        for n in ipa.app_files(app):
            base = n.rsplit("/", 1)[-1]
            if n.lower().endswith(".dylib"):
                if ipa.is_macho(n):
                    out.append((n, "dylib"))
            elif "/Frameworks/" in n and "." not in base:
                if ipa.is_macho(n):
                    out.append((n, "framework"))
    seen, uniq = set(), []
    for p, kind in out:
        if p not in seen:
            seen.add(p)
            uniq.append((p, kind))
    return uniq


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def cmd_info(args):
    ipa = IPA(args.ipa)
    plist = ipa.info_plist()
    print(f"IPA      : {args.ipa}  ({os.path.getsize(args.ipa)/1048576:.1f} MB)")
    print(f"App      : {ipa.app}")
    print(f"Bundle   : {plist.get('CFBundleIdentifier')}")
    print(f"Version  : {plist.get('CFBundleShortVersionString')} ({plist.get('CFBundleVersion')})")
    print(f"Min iOS  : {plist.get('MinimumOSVersion')}")
    print(f"Devices  : {plist.get('UIDeviceFamily')}")
    print(f"Bundles  : {', '.join(ipa.apps)}")
    print()
    encrypted = []
    rows = []
    for path, kind in binary_list(ipa):
        data = ipa.read(path)
        try:
            m = MachOFile(data=data)
        except Exception as e:
            rows.append((path, kind, f"parse error: {e}", ""))
            continue
        inf = m.info()
        cryptids = [c for s in inf["slices"] for c in s["cryptid"]]
        enc = "ENCRYPTED (FairPlay)" if inf["encrypted"] else "decrypted / plain"
        if inf["encrypted"]:
            encrypted.append(path)
        arches = ",".join(s["arch"] for s in inf["slices"])
        rows.append((path, kind, f"{arches} cryptid={cryptids}", enc))
    width = max((len(r[0]) for r in rows), default=10)
    for path, kind, arch, enc in rows:
        print(f"{path.ljust(width)}  {kind:9s}  {arch:38s}  {enc}")
    print()
    # injected / suspicious dylibs on the main exec
    main = f"Payload/{ipa.app}/{plist.get('CFBundleExecutable')}"
    if ipa.has(main):
        m = MachOFile(data=ipa.read(main))
        dylibs = m.slices[0].dylibs()
        if dylibs:
            print("dylibs loaded by main executable:")
            for d in dylibs:
                print(f"  {d}")
    print()
    print(f"SC_Info present          : {any(n.startswith(f'Payload/{ipa.app}/SC_Info/') for n in ipa.entries())}")
    print(f"_CodeSignature present   : {any(n.startswith(f'Payload/{ipa.app}/_CodeSignature/') for n in ipa.entries())}")
    print(f"embedded.mobileprovision : {ipa.has(f'Payload/{ipa.app}/embedded.mobileprovision')}")
    if encrypted:
        print()
        print("!! STILL ENCRYPTED - this IPA cannot be patched/installed as-is.")
        print("   Run:  capcrack.py guide      (how to get a decrypted dump)")
    return 0


def cmd_patch(args):
    ipa = IPA(args.ipa)
    changed = []
    enc_still = []

    # 1. cryptid
    for path, kind in binary_list(ipa):
        data = ipa.read(path)
        try:
            m = MachOFile(data=data)
        except Exception:
            continue
        if m.is_encrypted:
            if args.force_cryptid:
                m.clear_cryptid()
                ipa.replace(path, bytes(m.data))
                changed.append(f"cryptid->0 (forced, bytes may be garbage): {path}")
            else:
                enc_still.append(path)
        elif args.force_cryptid:
            pass

    if enc_still and not args.force_cryptid:
        print("!! these binaries are still FairPlay-encrypted:")
        for p in enc_still:
            print(f"   {p}")
        print("   Flip the flag anyway with --force-cryptid-zero, but the code section is still")
        print("   ciphertext -> the app will crash. Get a decrypted dump first (capcrack.py guide).")
        if not args.ignore_encrypted:
            return 2

    # 2. Info.plist rewrite
    for app in ipa.apps:
        try:
            plist = ipa.info_plist(app)
        except Exception:
            continue
        before = dict(plist)
        if app == ipa.app:
            if args.bundle_id:
                plist["CFBundleIdentifier"] = args.bundle_id
                # extensions keep their own ids; only the main app is renamed
            if args.name:
                plist["CFBundleDisplayName"] = args.name
                plist["CFBundleName"] = args.name
            if args.version:
                plist["CFBundleShortVersionString"] = args.version
            if args.build:
                plist["CFBundleVersion"] = args.build
            if args.min_ios:
                plist["MinimumOSVersion"] = args.min_ios
            if args.file_sharing:
                plist["UIFileSharingEnabled"] = True
                plist["LSSupportsOpeningDocumentsInPlace"] = True
            for key in (args.del_key or []):
                plist.pop(key, None)
        if plist != before:
            ipa.set_info_plist(plist, app)
            changed.append(f"Info.plist rewritten: {app}")

    # 3. strip signing / FairPlay leftovers
    for app in ipa.apps:
        for n in list(ipa.entries()):
            if not n.startswith(f"Payload/{app}/"):
                continue
            rel = n[len(f"Payload/{app}/"):]
            drop = False
            if rel.startswith("_CodeSignature/"):
                drop = True
            elif rel.startswith("SC_Info/") and not args.keep_sc_info:
                drop = True
            elif rel == "embedded.mobileprovision" and args.strip_profile:
                drop = True
            elif args.strip_plugins and rel.startswith("PlugIns/"):
                drop = True
            if drop:
                ipa.delete(n)
                changed.append(f"removed {n}")

    out = args.output or args.ipa.replace(".ipa", "-patched.ipa")
    ipa.save(out)
    print(f"\nwrote {out} ({os.path.getsize(out)/1048576:.1f} MB)")
    print(f"changes: {len(changed)}")
    for c in changed[:40]:
        print(f"  - {c}")
    if len(changed) > 40:
        print(f"  ... and {len(changed)-40} more")
    return 0


def cmd_inject(args):
    ipa = IPA(args.ipa)
    plist = ipa.info_plist()
    exe = plist.get("CFBundleExecutable")
    main = f"Payload/{ipa.app}/{exe}"
    if not ipa.has(main):
        raise SystemExit(f"main executable not found: {main}")

    dylib_path = args.dylib
    dylib_name = os.path.basename(dylib_path)
    with open(dylib_path, "rb") as f:
        dylib_bytes = f.read()
    if not dylib_bytes[:4] in MACHO_MAGICS:
        raise SystemExit(f"{dylib_path} is not a Mach-O dylib")

    if args.dest == "root":
        dest = f"Payload/{ipa.app}/{dylib_name}"
        load_path = f"@executable_path/{dylib_name}"
    else:
        dest = f"Payload/{ipa.app}/Frameworks/{dylib_name}"
        load_path = f"@executable_path/Frameworks/{dylib_name}"
    ipa.add(dest, dylib_bytes, 0o755)

    targets = [(main, "exec")] + [(p, k) for p, k in binary_list(ipa) if p.endswith(".appex/" + p.rsplit("/", 1)[-1])]
    injected = 0
    for path, _kind in targets:
        m = MachOFile(data=ipa.read(path))
        if load_path in [d for s in m.slices for d in s.dylibs()] and not args.force:
            print(f"already present in {path}, skipping")
            continue
        if not m.add_dylib(load_path, weak=args.weak):
            print(f"!! no header padding left in {path} - can't inject")
            continue
        ipa.replace(path, bytes(m.data))
        injected += 1
        print(f"injected into {path}  ->  {load_path}")

    if not injected:
        return 3
    out = args.output or args.ipa.replace(".ipa", "-inject.ipa")
    ipa.save(out)
    print(f"wrote {out} ({os.path.getsize(out)/1048576:.1f} MB)")
    return 0


def cmd_thin(args):
    ipa = IPA(args.ipa)
    want = args.arch
    n_thinned = 0
    for path, kind in binary_list(ipa):
        m = MachOFile(data=ipa.read(path))
        if not m.is_fat:
            continue
        keep = [s for s in m.slices if s.arch == want]
        if not keep:
            print(f"no {want} slice in {path} (have {[s.arch for s in m.slices]})")
            continue
        if len(keep) == len(m.slices):
            continue
        s = keep[0]
        ipa.replace(path, bytes(m.data[s.off:s.off + s.size]))
        n_thinned += 1
        print(f"thinned {path} -> {want}")
    out = args.output or args.ipa.replace(".ipa", f"-{want}.ipa")
    ipa.save(out)
    print(f"wrote {out} ({n_thinned} binaries thinned)")
    return 0


def find_signer():
    for cand in (["ldid"], ["codesign"], ["ldid_macos"]):
        p = shutil.which(cand[0])
        if p:
            return p
    return None


def cmd_sign(args):
    signer = find_signer()
    if not signer:
        print("no signer on this machine (need macOS: `brew install ldid` or Xcode codesign).")
        print("sideload tools (Sideloadly / AltStore / TrollStore) will re-sign on install anyway.")
        return 1
    work = tempfile.mkdtemp(prefix="ipasign-")
    try:
        with zipfile.ZipFile(args.ipa) as z:
            z.extractall(work)
        payload = os.path.join(work, "Payload")
        ent = args.entitlements or ""
        # inside-out: dylibs/frameworks first, then executables, then bundles
        machos = []
        for root, _dirs, files in os.walk(payload):
            for f in files:
                p = os.path.join(root, f)
                try:
                    with open(p, "rb") as fh:
                        if fh.read(4) not in MACHO_MAGICS:
                            continue
                except OSError:
                    continue
                machos.append(p)
        machos.sort(key=lambda p: -p.count(os.sep))
        for p in machos:
            if "ldid" in signer:
                cmd = [signer, "-S" + ent] if ent else [signer, "-S"]
                cmd.append(p)
                subprocess.run(cmd, check=False, capture_output=True)
            else:
                subprocess.run(["codesign", "-f", "-s", "-", "--timestamp=none",
                                ("--entitlements", ent) if ent else (), p],
                               check=False, capture_output=True)
        # sign the .app bundles
        for app in os.listdir(payload):
            if app.endswith(".app") or app.endswith(".appex"):
                p = os.path.join(payload, app)
                if "ldid" in signer:
                    subprocess.run([signer, "-S"] + ([ent] if ent else []) + [p], check=False, capture_output=True)
                else:
                    subprocess.run(["codesign", "-f", "-s", "-", "--timestamp=none", p],
                                   check=False, capture_output=True)
        out = args.output or args.ipa.replace(".ipa", "-signed.ipa")
        if os.path.exists(out):
            os.remove(out)
        subprocess.run(["zip", "-qry", out, "Payload"], cwd=work, check=True)
        print(f"wrote {out} ({os.path.getsize(out)/1048576:.1f} MB) signed with {os.path.basename(signer)}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_verify(args):
    ipa = IPA(args.ipa)
    ok = True
    for path, _kind in binary_list(ipa):
        m = MachOFile(data=ipa.read(path))
        enc = m.is_encrypted
        if enc:
            ok = False
        print(f"{'FAIL' if enc else ' OK '}  {path}  {[s.arch for s in m.slices]}  cryptid={[c for s in m.slices for c in s.info()['cryptid']]}")
    plist = ipa.info_plist()
    print(f"\nbundle {plist.get('CFBundleIdentifier')}  v{plist.get('CFBundleShortVersionString')}")
    return 0 if ok else 2


def cmd_repack(args):
    ipa = IPA(args.ipa)
    ipa.save(args.output)
    print(f"rewrote {args.output} ({os.path.getsize(args.output)/1048576:.1f} MB)")
    return 0


def cmd_guide(args):
    print(GUIDE)
    return 0


GUIDE = r"""
  HOW TO GET A DECRYPTED CapCut IPA
  =================================
  The App Store IPA is FairPlay-encrypted: only the device that downloaded it
  can decrypt it, with its own hardware key. There is no Linux/CI trick.

  PATH 1 - TrollStore (iOS 14.0 - 17.0, no jailbreak, permanent)
    1. install TrollStore (via trollinstaller / misaka on supported versions)
    2. install "TrollDecrypt" or "DumpDecrypter" .tipa from TrollStore
    3. install CapCut from the App Store as normal
    4. open TrollDecrypt -> pick CapCut -> Decrypt -> share the .ipa out
  PATH 2 - Jailbreak (palera1n / Dopamine / unc0ver)
    1. jailbreak, open Sileo -> install frida
    2. from a computer:  pip install frida-tools
                         frida-ps -U | grep -i capcut
                         python3 dump.py CapCut        # frida-ios-dump
    3. you get CapCut_decrypted.ipa (cryptid already 0)
  PATH 3 - ipatool (downloads the encrypted ipa only - still needs 1 or 2)
    ipatool auth login && ipatool download -b com.lemon.lvoverseas

  Then:
    python3 capcrack.py info   CapCut_decrypted.ipa
    python3 capcrack.py patch  CapCut_decrypted.ipa -o CapCut-cracked.ipa --bundle-id com.you.capcut --name "CapCut Pro"
    python3 capcrack.py inject CapCut-cracked.ipa --dylib build/CapCutUnlock.dylib -o final.ipa
    python3 capcrack.py sign   final.ipa                 # on macOS only
"""


def main():
    ap = argparse.ArgumentParser(prog="capcrack", description="iOS IPA crack/repack pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="inspect an IPA")
    p.add_argument("ipa")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("patch", help="rename / strip signing / flip cryptid")
    p.add_argument("ipa")
    p.add_argument("-o", "--output")
    p.add_argument("--bundle-id")
    p.add_argument("--name")
    p.add_argument("--version")
    p.add_argument("--build")
    p.add_argument("--min-ios")
    p.add_argument("--file-sharing", action="store_true")
    p.add_argument("--del-key", action="append", help="remove an Info.plist key (repeatable)")
    p.add_argument("--strip-profile", action="store_true", help="drop embedded.mobileprovision")
    p.add_argument("--strip-plugins", action="store_true", help="drop PlugIns/* (app extensions)")
    p.add_argument("--keep-sc-info", action="store_true")
    p.add_argument("--force-cryptid", action="store_true", help="zero the flag even if still encrypted (will crash)")
    p.add_argument("--ignore-encrypted", action="store_true")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("inject", help="inject a dylib into the main executable")
    p.add_argument("ipa")
    p.add_argument("--dylib", required=True)
    p.add_argument("-o", "--output")
    p.add_argument("--dest", choices=["frameworks", "root"], default="frameworks")
    p.add_argument("--weak", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_inject)

    p = sub.add_parser("thin", help="keep only one architecture")
    p.add_argument("ipa")
    p.add_argument("--arch", default="arm64")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_thin)

    p = sub.add_parser("sign", help="ad-hoc / ldid re-sign (macOS)")
    p.add_argument("ipa")
    p.add_argument("-o", "--output")
    p.add_argument("--entitlements")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="check every binary is decrypted")
    p.add_argument("ipa")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("repack", help="rewrite the zip")
    p.add_argument("ipa")
    p.add_argument("-o", "--output", required=True)
    p.set_defaults(func=cmd_repack)

    p = sub.add_parser("guide", help="how to dump a decrypted IPA from a device")
    p.set_defaults(func=cmd_guide)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
