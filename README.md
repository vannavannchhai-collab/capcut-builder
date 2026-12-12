# capcrack — CapCut IPA crack / repack pipeline

ឧបករណ៍ crack + repack IPA សម្រាប់ CapCut (`com.lemon.lvoverseas`) ដែលដំណើរការលើ
Linux / macOS / Windows — គ្មាន dependency ខាងក្រៅ គឺ Python 3 standard library សុទ្ធ។
រួមទាំង Theos tweak (unlock layer), Frida probe និង GitHub Actions workflow
ដែល build ចេញ `.ipa` នៅ cloud ដោយស្វ័យប្រវត្តិ។

---

## ⚠️ អានមុនគេ — ដែនកំណត់ពិត

IPA ដែល download ពី App Store គឺ **FairPlay-encrypted** (`cryptid=1`)។
Code section របស់វាត្រូវបានអ៊ិនគ្រីបដោយ key របស់ **ឧបករណ៍ដែល download វា** ។

- ❌ គ្មានវិធី decrypt វានៅលើ server, Linux, ឬ GitHub runner បានទេ
- ❌ ការ flip `cryptid` ទៅ 0 ជា byte-level មិនធ្វើឱ្យ code អាចអានបាន — app នឹង crash
- ✅ ត្រូវការ **decrypted dump** ពីឧបករណ៍ពិត (TrollStore / jailbreak)

ដូច្នេះ pipeline នេះធ្វើការបែបនេះ៖

```
[iPhone របស់អ្នក]  dump decrypted IPA
        ↓
[capcrack.py]       patch + inject tweak + repack
        ↓
[GitHub Actions]    build tweak → inject → ចេញ .ipa ស្រេច
        ↓
[sideload]          TrollStore / AltStore / Sideloadly
```

---

## ជំហានទី 1 — យក decrypted IPA

### ផ្លូវ A — TrollStore (iOS 14.0–17.0, គ្មាន jailbreak, អចិន្ត្រៃយ៍)

1. ដំឡើង TrollStore (តាម trollinstaller / misaka សម្រាប់ iOS version របស់អ្នក)
2. ដំឡើង **TrollDecrypt** ឬ **DumpDecrypter** (`.tipa`) តាម TrollStore
3. ដំឡើង CapCut ពី App Store ធម្មតា
4. បើក TrollDecrypt → ជ្រើស CapCut → **Decrypt** → share ចេញជា `.ipa`

### ផ្លូវ B — Jailbreak (palera1n / Dopamine / unc0ver)

```bash
# នៅលើឧបករណ៍: Sileo → ដំឡើង frida
pip install frida-tools
frida-ps -U | grep -i capcut

git clone https://github.com/AloneMonkey/frida-ios-dump
cd frida-ios-dump && pip install -r requirements.txt
python3 dump.py CapCut          # → CapCut_decrypted.ipa (cryptid=0)
```

### ផ្លូវ C — គ្រាន់តែយក IPA ដើម (នៅ encrypted ដដែល)

```bash
ipatool auth login
ipatool download -b com.lemon.lvoverseas    # encrypted — ត្រូវការ A ឬ B ដើម្បី decrypt
```

---

## ជំហានទី 2 — ពិនិត្យ IPA

```bash
python3 capcrack.py info CapCut_decrypted.ipa
```

រំពឹងឃើញ `cryptid=[0]` និង `decrypted / plain`។
បើឃើញ `!! STILL ENCRYPTED` → ត្រឡប់ទៅជំហានទី 1។

---

## ជំហានទី 3 — Crack

```bash
# ប្តូរឈ្មោះ / bundle id / version + លុប signature + SC_Info
python3 capcrack.py patch CapCut_decrypted.ipa \
    --bundle-id com.you.capcut \
    --name "CapCut Pro" \
    --version 99.0.0 \
    --strip-profile \
    -o step1.ipa

# បញ្ចូល tweak
python3 capcrack.py inject step1.ipa \
    --dylib build/CapCutUnlock.dylib \
    -o CapCut-unlocked.ipa

# ត្រួតពិនិត្យ
python3 capcrack.py verify CapCut-unlocked.ipa
```

---

## Commands

| Command | ធ្វើអ្វី |
|---|---|
| `info <ipa>` | បង្ហាញ bundle id, version, arch, cryptid, dylib ដែល load, SC_Info, signature |
| `patch <ipa>` | ប្តូរ bundle id / name / version / min-iOS, លុប `_CodeSignature`, `SC_Info`, profile |
| `inject <ipa> --dylib x.dylib` | បន្ថែម `LC_LOAD_DYLIB` + copy dylib ចូល `Frameworks/` |
| `thin <ipa> --arch arm64` | យកតែ arm64 slice ចេញពី fat binary |
| `sign <ipa>` | ad-hoc / ldid / codesign (ត្រូវការ macOS ឬ ldid) |
| `verify <ipa>` | ពិនិត្យគ្រប់ binary ថា `cryptid=0` |
| `repack <ipa> -o out.ipa` | rewrite zip (stream តែ entry ដែលប៉ះ) |
| `guide` | របៀប dump decrypted IPA |

### Flags សំខាន់

```
--bundle-id STR      bundle identifier ថ្មី
--name STR           ឈ្មោះបង្ហាញ (springboard)
--version STR        CFBundleShortVersionString
--build STR          CFBundleVersion
--min-ios STR        MinimumOSVersion
--file-sharing       បើក UIFileSharingEnabled (មើលឯកសារតាម Files.app)
--del-key KEY        លុប Info.plist key (ដាក់ច្រើនបាន)
--strip-profile      លុប embedded.mobileprovision
--strip-plugins      លុប PlugIns/ (app extensions — ធ្វើឱ្យ sign ងាយ)
--keep-sc-info       រក្សា SC_Info/
--force-cryptid      flip cryptid=0 ទោះនៅ encrypted (នឹង crash — សម្រាប់តែ test)
```

---

## Tweak — `tweaks/CapCutUnlock/`

CapCut ជា app របស់ ByteDance — class name ត្រូវ obfuscate និងផ្លាស់ប្តូររាល់ version។
ដូច្នេះ tweak នេះ **មិន hardcode class** ទេ វា enumerate ObjC runtime ហើយ
force `YES` លើគ្រប់ method ដែលត្រឡប់ BOOL និងមានឈ្មោះត្រូវ pattern៖

```objc
"isvip", "ispro", "ispremium", "haspurchased", "issubscribed",
"isunlocked", "nowatermark", "isunlimited", ...
```

បន្ថែម StoreKit hooks (transaction state = purchased) និង NSUserDefaults
boolean spoof សម្រាប់ key ដែលមាន vip/pro/premium។

### Build

```bash
export THEOS=~/theos
cd tweaks/CapCutUnlock
make                    # → .theos/obj/arm64/CapCutUnlock.dylib
```

### Retune ដោយមិន rebuild

ដាក់ `capcutunlock.plist` ក្នុង Documents របស់ app៖

```xml
<dict>
  <key>patterns</key>
  <array>
    <string>ischeckoutfree</string>
    <string>isyourvip</string>
  </array>
</dict>
```

Log នៅ `/tmp/capcutunlock.log`។

---

## Frida probe — `tweaks/capcut-probe.js`

ដើម្បីដឹងថា class ពិតៗឈ្មោះអ្វី (សម្រាប់ដាក់ចូល `DefaultPatterns()`)៖

```bash
frida -U -f com.lemon.lvoverseas -l tweaks/capcut-probe.js --no-pause
```

| mode | ធ្វើអ្វី |
|---|---|
| `scan` | រាយ candidate class/method (read-only, សុវត្ថិភាព) |
| `trace` | scan + log រាល់ការហៅ ពេលអ្នក tap ចូល paywall |
| `unlock` | scan + force `YES` live (មិនអចិន្ត្រៃយ៍ — ត្រូវការ tweak ដើម្បីនៅជាប់) |

វា print `===== SUGGESTED PATTERNS =====` — copy បន្ទាត់នោះដាក់ក្នុង
`Tweak.x → DefaultPatterns()` ហើយ rebuild = បាន dylib អចិន្ត្រៃយ៍។

---

## GitHub Actions — build IPA នៅ cloud

1. Push repo នេះទៅ GitHub
2. Actions → **Build CapCut IPA** → Run workflow
3. បំពេញ៖
   - `ipa_url` — direct link ទៅ decrypted IPA របស់អ្នក (ឬដាក់ `input/CapCut.ipa` ក្នុង repo)
   - `bundle_id` — `com.you.capcut`
   - `display_name` — `CapCut Pro`
   - `tweak` — ✅ ដើម្បី inject unlock dylib
4. រង់ចាំ ~10 នាទី → download artifact **CapCut-unlocked-ipa**

Workflow ធ្វើ៖ Theos install → build dylib → fetch IPA → ពិនិត្យ cryptid →
patch → inject → ad-hoc sign → verify → upload។

⚠️ បើ IPA នៅ encrypted workflow នឹង **fail ដោយចេតនា** ជាមួយ error
`still FairPlay-encrypted` — មិនមែន bug ទេ គឺការពិតខាងផ្នែក crypto។

---

## ដំឡើង IPA ដែលបាន

| វិធី | ត្រូវការ |
|---|---|
| **TrollStore** | iOS 14.0–17.0, គ្មាន jailbreak, អចិន្ត្រៃយ៍ |
| **AltStore / Sidekiq** | Apple ID ឥតគិតថ្លៃ, re-sign រាល់ 7 ថ្ងៃ |
| **Sideloadly** | PC/Mac + Apple ID |
| **Jailbreak** | AppSync Unified ដំឡើងផ្ទាល់ |

បើដំឡើងហើយបើកមិនចេញ → 90% ជា signing។ Sideload tools នឹង re-sign
ដោយខ្លួនឯង ដូច្នេះមិនចាំបាច់ sign នៅក្នុង pipeline ក៏បាន។

---

## Troubleshooting

**`no Payload/*.app found`** — មិនមែន IPA។ App Store ចាស់ជាង iOS 9 ប្រើ `.app` ដោយផ្ទាល់។

**`STILL ENCRYPTED`** — ត្រូវការ decrypted dump។ មើល `capcrack.py guide`។

**`no header padding left - can't inject`** — binary គ្មាន slack ក្នុង Mach-O header។
ដោះស្រាយ៖ `--strip-plugins` ដើម្បីបន្ថយ load commands, ឬប្រើ
`optool` / `insert_dylib` ដែលបន្ថែម segment ថ្មី។

**App crash ពេលបើក** — មើល `/tmp/capcutunlock.log`។ បើ hook ត្រូវ method ខុស
(ឧ. `isValid` ត្រូវ force YES) app នឹងវង្វេង។ បន្ថែមទៅ `DenyList()`។

**Repack យឺត** — `save()` រក្សា entry ដែល compressed រួចជា stored ដដែល
ដូច្នេះ 800 MB repack ចេញក្នុងរយៈពេលប៉ុន្មានវិនាទី មិនមែននាទី។

---

## រចនាសម្ព័ន្ធ

```
capcut-crack/
├── capcrack.py                       CLI (info/patch/inject/thin/sign/verify/repack/guide)
├── macho.py                          Mach-O reader/patcher (thin + fat, pure stdlib)
├── tests/make_fixture.py             synthetic IPA generator (offline testing)
├── tweaks/
│   ├── CapCutUnlock/
│   │   ├── Tweak.x                   runtime hook engine + StoreKit + UserDefaults
│   │   ├── Makefile                  Theos build
│   │   └── CapCutUnlock.plist        bundle filter
│   └── capcut-probe.js               Frida discovery / live unlock
└── .github/workflows/build.yml       cloud build → IPA artifact
```

---

## ចំណាំច្បាប់

ឧបករណ៍នេះសម្រាប់អ្នកដែលមានសិទ្ធិលើ app និងឧបករណ៍របស់ខ្លួន —
security research, ការសិក្សា, និងការប្រើប្រាស់ឯកជន។
ការចែកចាយ app ដែលបាន crack ជា public គឺផ្ទុយនឹងលក្ខខណ្ឌរបស់ Apple និង
ច្បាប់ក្នុងប្រទេសជាច្រើន។ អ្នកទទួលខុសត្រូវលើការប្រើប្រាស់របស់ខ្លួន។
