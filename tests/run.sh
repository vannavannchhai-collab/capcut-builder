#!/usr/bin/env bash
# Offline self-test: builds a synthetic IPA and runs the whole pipeline.
set -euo pipefail
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
python3 - "$TMP" <<'PY'
import sys
sys.path.insert(0, "tests")
from make_fixture import build_ipa, build_macho
t = sys.argv[1]
build_ipa(f"{t}/dec.ipa", cryptid=0)
build_ipa(f"{t}/enc.ipa", cryptid=1)
open(f"{t}/fake.dylib", "wb").write(build_macho(cryptid=0))
PY
echo "--- info (decrypted)"
python3 capcrack.py info "$TMP/dec.ipa"
echo "--- info (encrypted, expect refusal)"
python3 capcrack.py info "$TMP/enc.ipa" | grep -q "STILL ENCRYPTED" && echo "PASS: encrypted detected"
echo "--- patch"
python3 capcrack.py patch "$TMP/dec.ipa" -o "$TMP/s1.ipa" --bundle-id com.test.x --name "Test Pro" --version 99.0
echo "--- inject"
python3 capcrack.py inject "$TMP/s1.ipa" --dylib "$TMP/fake.dylib" -o "$TMP/s2.ipa"
echo "--- verify"
python3 capcrack.py verify "$TMP/s2.ipa"
python3 capcrack.py info "$TMP/s2.ipa" | grep -q "fake.dylib" && echo "PASS: dylib load command present"
rm -rf "$TMP"
echo "ALL TESTS PASSED"
