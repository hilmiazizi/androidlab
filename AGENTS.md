# Mobile App Reverse Engineering — Workspace Instructions

Recover private API contracts from Android and iOS apps and reproduce requests to a chosen endpoint. Work is read-only static extraction plus runtime instrumentation. Never repackage, rebuild, or re-sign an app; all results come from parsing, Frida/objection, debugger attach, and captured traffic. Deliver two things per target: documentation of the endpoint contract, and a Python client that builds params, derives dynamic fields, and signs/encrypts exactly as the app does.

## Non-negotiables

- Never modify `artifact/`; never rebuild or re-sign the APK/IPA. Harness/oracle code is separate from the target.
- Scope each engagement to one endpoint. No generic API clients or generic signers.
- Try standalone Python first; escalate to an oracle only when the transform is genuinely opaque.
- On discovery tasks, enumerate exhaustively. Never omit an endpoint because it looks unimportant, legacy, or unlikely — the operator decides what is useful.
- Pin app version, device OS, and tool/Frida-server versions per target.
- Raw secrets stay only in local evidence files; notes are redacted.

## Objective lock — do not drift

Long reverse-engineering sessions invite drift: a deep dive on one function, one library, or one interesting string quietly replaces the actual goal. Guard against it.

- **Anchor first.** Before tooling, write the operator's objective verbatim at the top of `notes.md` (endpoint name, target input, deliverable). Treat it as the contract for the session.
- **Trace every step to it.** Before starting a new sub-task, ask: does this advance the stated objective? If you cannot answer in one sentence tied to the objective, do not start it.
- **Re-anchor periodically.** After roughly every phase or batch of tool calls, restate the objective to yourself and confirm the current work still maps to it. If it has drifted, stop and return to the last step that was on-target.
- **Parks are notes, not detours.** Interesting-but-irrelevant findings go into a `## Backlog / parked` section of `notes.md` and are not pursued unless they serve the objective. Do not chase a shiny string, a promising-looking library, or an unrelated endpoint.
- **Protect scope.** A one-endpoint engagement stays on that endpoint. Exhaustive enumeration is only for explicit discovery tasks; do not silently widen the job.
- **Deliverable check.** Keep the required outputs in view and test progress against them (contract documented, PoC byte-exact, tests passing). "I learned a lot" is not progress.
- **Know when to stop.** If you are deep in a rabbit hole and can no longer connect it to the objective, back out to the last on-target point, summarize what was and was not found, and continue from there — do not compound the drift.

## Session start (assume no prior context)

1. Create or read `notes.md` before anything else; write the operator's objective verbatim at the top (see **Objective lock**).
2. Verify host, device, and toolchain:

```bash
WINHOST=$(ip route show default | awk '{print $3}')   # Windows host IP from WSL2
export ADB_SERVER_SOCKET=tcp:$WINHOST:5037            # WSL adb -> Windows adb server
adb devices
ssh iphone 'uname -a; id'
frida --version
```

3. Record the target's version, package/bundle id, ABI, device OS, root/jailbreak state, Frida client version, and Frida-server version in `notes.md`.
4. Create the layout below; hash the binary.
5. Confirm Burp sees TLS for both devices before starting dynamic work.
6. Then work Phase 0 → 1 → 2 → 3 → 4A or 4B → 5.

## Operating model

Classify the transform before choosing tooling:

- **Reimplementable** — the transform can be reproduced in code, even with encrypted fields. Recover algorithm, constants, and asset-derived inputs; port to pure Python.
- **Opaque artifact** — part of the request is produced by a native SDK/library that cannot be ported. Extract it, run it in a minimal sandbox, call it as an oracle.

Escalation ladder; use the lowest rung that works:

1. **Standalone Python** — no runtime dependency. Try first.
2. **Sandbox oracle** — extracted artifact runs in a minimal userspace; Python calls it over a local socket.
3. **Live-app Frida RPC** — artifact cannot init outside the app (UI/context/attestation); drive the real app.
4. **Real device** — last resort.

"Reimplementable" is not "no crypto": an app can encrypt fields and still be fully portable. "Opaque" is specifically where executing the artifact is unavoidable.

## Time efficiency — parallelize with subagents

Do not burn one long session doing every independent task sequentially. When work splits cleanly along a unit or topic, spawn a subagent per unit and run them in parallel (one message, multiple task calls).

- **Split by unit:** one APK/IPA → one subagent; one endpoint → one subagent; one phase or analysis topic (discovery, crypto, hooking, traffic) → one subagent.
- **One subagent per target when the operator hands you N targets** (e.g. "analyze these 3 APKs" → 3 subagents, one per APK).
- **Self-contained prompt:** give each subagent the target path, app/version/device context, exact scope, and the precise deliverable to return (files, tables, JSON). Assume it starts with no prior context.
- **No overlap:** partition work so no two subagents edit the same file or probe the same endpoint blindly. Assign distinct output paths (`./...`, per-endpoint PoC dirs) and state them in the prompt.
- **Aggregate in the main session:** the parent merges results, reconciles duplicates, runs cross-cutting validation, and owns the final deliverable. Do not duplicate the subagents' work in the parent.
- **Keep dependencies sequential:** if task B needs task A's output (e.g. a recovered key before building a PoC), run those in order rather than in parallel.

## Static analysis — capability and endpoint discovery

This is a first-class task, not a side step. When the operator asks "find endpoints related to X" (email, phone, password reset, OTP, etc.), the deliverable is an exhaustive static inventory of every endpoint that could plausibly match — not a curated shortlist.

**Rules**

- Do not judge usefulness, reachability, or "worth it." That is the operator's decision alone.
- Do not omit an endpoint because it looks legacy, duplicated, internal, unreachable, or unlikely. Include it and show the evidence.
- Include endpoints that merely *accept the relevant input* (e.g., any endpoint with an `email`/`emailAddress`/`mail`/`login` parameter), even when the endpoint name says nothing about the capability.
- Prefer false positives over omissions. Never silently drop a hit.
- Static only for this pass; runtime is for confirmation later. If a string is obfuscated, record the call site and mark it "static string unavailable — needs runtime" rather than dropping the candidate.
- Report what was searched and what could not be recovered. Do not rank or filter by how promising an endpoint looks.

**What counts as an endpoint:** full URL, host + path, path template, base URL + relative path, gRPC service/method, GraphQL operation/query, protobuf RPC, deeplink route, WebSocket path, or third-party SDK call. Normalize duplicates but keep every variant.

**Sources to mine**

- **Android:** every dex (`jadx`, `baksmali`), `strings` on native libs, `res/values/strings.xml` and raw assets, `AndroidManifest.xml` (intent filters, deeplinks, providers), network security config, Retrofit interfaces, OkHttp interceptors/constants, Gson/Moshi models, protobuf generated classes, GraphQL query files, bundled JS/assets.
- **iOS:** Mach-O strings (`rabin2 -zz` / `strings -a`), ObjC/Swift metadata (`dsdump`, `ipsw`, Ghidra), `Info.plist` (URL schemes, ATS), entitlements, bundled plist/JSON/SQLite, JS bundles, protobuf descriptors.
- **Cross-framework:** Flutter `libapp.so` (strings / `blutter`), RN `index.android.bundle` or Hermes (`hbctool`), Unity `global-metadata.dat` (`Il2CppDumper`), Cordova/Capacitor assets.
- **Config:** base URLs, environment hosts, API versions, feature flags.

**Search passes — run all of them; do not stop at the first hit**

```bash
# URLs, hosts, versioned paths
rg -n -S 'https?://[^"'\'' ]+' decoded/ > traffic/urls.txt
rg -n -S '"(/(api|v[0-9]+|graphql|rest)/[^"]*)"' decoded/

# Route annotations / builders
rg -n -S -e '@(GET|POST|PUT|DELETE|PATCH)' -e '@(Path|Query|Body|Field|Header|Url)' decoded/
rg -n -S -e 'URL\(string:' -e 'URLRequest' -e 'Alamofire' -e 'baseURL' decoded/
rg -n -S -e 'Dio' -e 'get\(' -e 'post\(' decoded/      # Flutter/Dart
rg -n -S -e 'fetch\(' -e 'axios' -e 'XMLHttpRequest' decoded/   # RN/JS

# GraphQL / gRPC / protobuf
rg -n -S -e 'query ' -e 'mutation ' -e 'rpc ' -e '\.proto' decoded/

# Native strings
strings -a native/*.so | rg -n -S 'https?://|/api/|/v[0-9]+/|email|token'

# Capability keyword itself, plus synonyms/abbreviations
rg -n -i -S 'email|e-mail|mail|phone|msisdn|password|reset|otp' decoded/
```

Also search case-insensitively for the capability across model fields, JSON keys, resource strings, and native strings; then xref discovered constants in Ghidra/radare2. Check consumer/business/enterprise variant packages, every split, and old/new versions separately. If `rg` is unavailable, use `grep -rInE`.

**Extract for every candidate**

- Method + host + path (and path template variables).
- Source location: `file:line`, class/method, or native offset.
- Inputs: parameter name, type, and location (body/query/header/path); explicitly flag any that carry the target input.
- Auth evidence: an interceptor adding an `Authorization`/token header, `@Header`, session/cookie handling, login gating, a route guard, `requiresAuth` metadata, refresh-token use.
- Serialization (JSON, protobuf, GraphQL, form).
- Evidence snippet or note; mark uncertainty instead of omitting.

**Deliverable — two buckets, always both**

#### 1. Non-auth endpoints

Endpoints with no static evidence of authentication.

#### 2. Auth-required endpoints

Endpoints that require a token, session, or cookie, with the evidence shown. If auth status cannot be determined statically, place it here and mark "auth status unconfirmed" — do not drop it.

Write the inventory to `endpoints.md` (human) and `endpoints.json` (structured). Each entry:

| Method | Host + Path | Target Input | Input Location | Auth | Source | Serialization | Evidence / Notes |
|---|---|---|---|---|---|---|---|

Close the deliverable with a completeness note: what was searched, what was skipped and why, and any strings that require runtime recovery. Do not add a "recommended" or "most useful" ranking — the operator decides.

## Endpoint testing discipline

When probing endpoints recovered from an APK/IPA, never guess the request shape. Most endpoints only respond correctly when headers, body, method, content-type, serialization, and any crypto/envelope are exactly what the app expects. A guessed request that fails proves nothing about the endpoint.

Before sending any request to an endpoint, research it first from static and dynamic evidence:

- **Method + path** as the app actually calls it, including path template values and query placement.
- **Headers:** every header the app attaches (auth, device, locale, user-agent, custom signing headers), their exact names, casing, and value format.
- **Body:** serializer (JSON/protobuf/GraphQL/form), field names, types, ordering, nesting, null/empty handling, and required vs optional fields.
- **Derived fields:** signatures, HMACs, nonces, timestamps, counters — reproduce them with the recovered algorithm, not placeholders.
- **Encryption/envelope:** cipher, mode, IV/nonce, AAD, key provenance, and where the envelope lives (header, prefix, body field).
- **Auth/session:** token source, refresh flow, cookies, and any device-binding.
- **Side effects:** classify each probe as passive vs state-mutating before sending. Login/password probes increment lock counters, OTP endpoints send SMS, and some endpoints mutate account state. Batch only passive endpoints; use reserved/fictional numbers for send tests; never use a real line as an invalid control.

Test only with the request the app is expected to send. If the exact shape cannot be recovered statically, capture it from the running app (Phase 0/2) or reproduce it in the PoC before probing. If a value is still unknown, mark the endpoint "shape unconfirmed — needs runtime" instead of guessing.

## Environment (fixed)

- **Host:** Linux on WSL2. Keep artifacts on the Linux filesystem (`~/<project>/...`), not `/mnt/c`.
- **Android:** rooted emulator on the Windows host, reached via adb.
- **iOS:** real jailbroken iPhone, reached via SSH.
- **Traffic:** Burp Suite on the Windows host; both devices proxy to it and trust its CA.

Addressing notes:

- `$WINHOST` (WSL default gateway) reaches the Windows host from WSL. In WSL2 mirrored mode use `127.0.0.1`.
- The Android emulator reaches the Windows host at `10.0.2.2`; the iPhone needs the Windows **LAN IP** (not `$WINHOST`), and Burp must bind to all interfaces with the Windows firewall allowing both.
- If `adb devices` is empty, ensure the Windows emulator/adb server is running.

Linux tool reality: `adb`, `apktool`, `aapt2`, `jadx`, `dex2jar`, `baksmali`, `ghidra`, `radare2`/`rabin2`, `frida`, `objection`, `openssl`, `unzip`, `llvm-objdump`, `llvm-nm`, `plistutil` run natively. `otool`, `class-dump`, `codesign`, `plutil`, and iOS `lldb`+`debugserver` are macOS-only — substitute `llvm-objdump`, `rabin2`, `ipsw`, `jtool2`, `ldid`, `plistutil`; do iOS runtime work with Frida/objection.

## Tooling baseline

| Purpose | Android | iOS |
|---|---|---|
| Unpack / decode | `apktool`, `aapt2`, `unzip` | `unzip`, `scp` (or `ipatool`) |
| Decompile | `jadx`, `dex2jar`+`procyon`, `baksmali` | `ghidra`, `rabin2`, `ipsw`, `dsdump` |
| Native | `Ghidra`, `radare2`, `objdump` | `Ghidra`, `radare2`, `llvm-objdump` |
| Instrument | `frida`, `objection`, `LSPosed` | `frida`, `objection` |
| Decrypt app | — | `frida-ios-dump` / `bagbak` |
| Traffic | Burp + pinning bypass | Burp + pinning bypass |
| Recon | `MobSF`, `drozer` | `objection`, `frida` |

## Layout

Work directly in the project root; do not wrap everything in a per-app `<app>/` directory.

```
.
  apks/                        operator-provided input APK(s) / IPA (read-only source)
  artifact/                    all target binaries, one subdir per package
    com.a.a/                   untouched APK(s) / IPA (+ sha256)
    a.b/
  hooks/                       all hooking material (group per package when several targets)
    com.a.a/                   frida scripts, bypasses, traces, gadget configs (header: app version + purpose)
  poc/                         all PoC (group per package/endpoint when several targets)
    com.a.a/                   schema.json, params.py, crypto.py, client.py, oracle/, test_vectors/
  decoded/                     apktool / jadx / headers (per package when several targets)
  native/                      .so / Mach-O artifacts (per package when several targets)
  traffic/                     Burp flows, certs, decrypted pairs
  notes.md                     objective, versions, device/OS, root-jailbreak state, tool + frida versions
```

When the operator hands you multiple packages (e.g. several APKs in `apks/`), split `artifact/`, `hooks/`, `decoded/`, `native/`, and `poc/` into per-package subdirectories (`artifact/com.a.a/`, `artifact/a.b/`, ...).

## Phase 0 — Capture and triage

1. Get TLS visible; capture a canonical request/response for the target endpoint.
2. Hash and back up the binary; record version, package/bundle id, signing.
3. Record method, path, header order, content-type, body magic bytes.
4. Identify serialization: JSON, protobuf/gRPC, msgpack/CBOR, or app-enveloped.
5. Grep decoded sources for the endpoint, param names, and nearby builder code.
6. If the body is encrypted, also capture the pre-encryption plaintext via a hook (Phase 2) — capture alone is not enough.

## Phase 1 — Static extraction and locating the builder

If the task is capability discovery ("find endpoints related to X"), run the exhaustive static pass in **Static analysis — capability and endpoint discovery** first. This phase is for a known endpoint.

### Android

```bash
PKG=com.example.app
adb shell pm list packages | grep -i <name>
adb shell pm path $PKG                  # one line per split
adb shell pm path $PKG | sed 's/^package://' | while read p; do adb pull "$p" artifact/$PKG/; done

apktool d -f artifact/$PKG/base.apk -o decoded/$PKG/apktool
jadx -d decoded/$PKG/jadx artifact/$PKG/base.apk
aapt2 dump badging artifact/$PKG/base.apk
aapt2 dump xmltree --file AndroidManifest.xml artifact/$PKG/base.apk
unzip -o artifact/$PKG/base.apk 'lib/*' -d native/$PKG/
grep -rInE '(https?://|api[_-]?key|secret|token|sign|Bearer)' decoded/$PKG/ | head -100
```

Read the manifest for `android:exported`, intent-filters, `usesCleartextTraffic`, `networkSecurityConfig`, `debuggable`, backup flags. Handle split APKs: pull base + config + feature splits; code usually lives in base/feature splits, resources in config splits.

### iOS

App Store binaries are FairPlay-encrypted; dump a decrypted copy from the jailbroken device first.

```bash
# Decrypt with frida-ios-dump (or bagbak); configure its SSH host/user/password first.
BID=com.example.app
python3 dump.py $BID

# Or pull the installed bundle and check encryption
scp -r iphone:/var/containers/Bundle/Application/<uuid>/<App>.app decoded/$BID/
rabin2 -I decoded/$BID/<App>.app/<binary>            # arch, bits, pie
llvm-objdump --macho --private-headers decoded/$BID/<App>.app/<binary> | grep -A5 LC_ENCRYPTION_INFO   # cryptid 1 = encrypted
llvm-objdump --macho -d decoded/$BID/<App>.app/<binary> | head
python3 -c "import plistlib,sys;print(plistlib.load(open(sys.argv[1],'rb')))" decoded/$BID/<App>.app/Info.plist
ldid -e decoded/$BID/<App>.app/<binary>              # entitlements
dsdump --objc -o decoded/$BID/headers decoded/$BID/<App>.app/<binary>   # if available
```

Check `NSAppTransportSecurity`, URL schemes, `UIBackgroundModes`, keychain/app groups, associated domains.

### The seam by stack

The seam is the last function holding the full param set, the dynamic inputs, and the transform call.

- **Android Java/Kotlin:** Retrofit (`@Body`, `@FieldMap`, `@HeaderMap`) + OkHttp `Interceptor` chain; custom signing is usually an interceptor. Serializer: Gson/Moshi. Crypto: `Cipher.doFinal`, `Mac.doFinal`, `MessageDigest`. JNI: `Java_*` / `RegisterNatives`.
- **iOS ObjC/Swift:** `URLSession`, `URLProtocol`, Alamofire `RequestInterceptor`, Moya plugins. Serializer: `NSJSONSerialization`, `JSONEncoder`. Crypto: `CCCrypt`, `CCHmac`, `SecKeyCreateSignature`, CryptoKit.
- **Flutter:** `Dio` `InterceptorsWrapper.onRequest`; release AOT often requires hooking BoringSSL in `libflutter.so` or static `libapp.so` analysis.
- **React Native:** `index.android.bundle` / Hermes; hook the native networking module or JS engine.
- **Unity/IL2CPP:** `libil2cpp.so` + `global-metadata.dat`; hook method offsets or the HTTP/crypto layer beneath.

## Phase 2 — Dynamic instrumentation

### Android (rooted userdebug emulator)

```bash
adb root && adb remount        # if remount fails: adb disable-verity, reboot, retry
adb shell getprop ro.product.cpu.abi          # pick matching frida-server ABI
# releases ship .xz: decompress first (xz -d frida-server-<ver>-android-<abi>.xz)
adb push frida-server-<ver>-android-<abi> /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell '/data/local/tmp/frida-server &'
adb shell /data/local/tmp/frida-server --version   # must match `frida --version`

frida-ps -U
frida -U -f <pkg> -l hooks/<pkg>/<script>.js --no-pause
objection -g <pkg> explore
```

Frida client and Frida-server versions must match exactly. If the server dies after launch, check `adb shell getenforce` and confirm it runs as root; if it exits when `adb shell` returns, run it under `setsid`/`nohup` from a root shell.

### iOS (jailbroken, SSH)

```bash
# releases ship .xz: decompress first
scp frida-server-<ver>-ios-arm64 iphone:/usr/sbin/frida-server
ssh iphone 'chmod +x /usr/sbin/frida-server; /usr/sbin/frida-server &'
ssh iphone '/usr/sbin/frida-server --version'      # must match `frida --version`

frida-ps -H <iphone-ip>
frida -H <iphone-ip> -f <bundle-id> -l hooks/<bundle-id>/<script>.js --no-pause
objection -N -h <iphone-ip> -g <bundle-id> explore
```

### Hook patterns

```javascript
// Java: log inputs/outputs of a builder or transform
Java.perform(function () {
  var C = Java.use('com.example.Builder');
  C.build.implementation = function (a, b) {
    console.log('build in:', a, b);
    var r = this.build(a, b);
    console.log('build out:', r);
    return r;
  };
});

// Native: trace an exported function
var m = Process.getModuleByName('<lib>.so');
Interceptor.attach(m.getExportByName('<symbol>'), {
  onEnter(args) { console.log('arg0:', args[0]); },
  onLeave(ret) { console.log('ret:', ret); }
});
```

```bash
frida-trace -U -f <pkg> -j '*!*build*'              # Android/Java
frida-trace -H <iphone-ip> -f <bundle-id> -m '-[NSURLSession *]'   # iOS/ObjC
```

Useful quick wins with objection: `android hooking list classes`, `android hooking watch class_method`, `ios hooking list classes`, `ios keychain dump`.

### Secrets at rest

- Android: `/data/data/<pkg>/shared_prefs`, `databases`, `files`, `cache`; pull as root.
- iOS: `/var/mobile/Containers/Data/Application/<uuid>/` — `Documents`, `Library/Preferences`, `Caches`, SQLite/CoreData; pull with `scp`.
- Keys are often: hardcoded in dex/binary (strings + xrefs), derived at runtime (hook the KDF), in the Keystore/Secure Enclave (non-exportable — hook the **use site**), or negotiated in a handshake (hook key agreement).

### Bypasses — hook targets

- **Pinning (Android):** `TrustManager`/`X509TrustManager`, `OkHttp CertificatePinner.check`, `Conscrypt`, `SSLContext.init`.
- **Pinning (iOS):** `SecTrustEvaluate`, `SecTrustEvaluateWithError`, `NSURLSession` auth challenge, `AFSecurityPolicy`, TrustKit, `SSL_CTX_set_verify`.
- **Root/JB/emulator:** file-exists checks, `Build.TAGS`/`ro.debuggable`, `PackageManager` probes, `sysctl`, `fork`/`ptrace` anti-debug.
- **Anti-Frida:** `pthread_create` name checks, `/proc/self/maps` scans, `gum-js-loop` string checks, port 27042 probes.

Log the call and return the clean value; change nothing beyond what the check needs. Check Frida CodeShare for maintained bypass scripts before writing new ones.

### Burp

Android:

```bash
adb shell settings put global http_proxy 10.0.2.2:8080
adb shell settings put global http_proxy :0        # clear when done

# Export Burp's CA as DER first (Proxy > Options > Import/Export CA Certificate).
HASH=$(openssl x509 -inform DER -in cacert.der -subject_hash_old -noout)
adb root && adb remount    # if remount fails: adb disable-verity, reboot, retry
adb push cacert.der /system/etc/security/cacerts/$HASH.0
adb shell chmod 644 /system/etc/security/cacerts/$HASH.0 && adb reboot
```

If the system store is read-only (newer Android), fall back to a Frida trust-manager hook. iOS: set the Wi-Fi proxy to the Windows LAN IP (Settings > Wi-Fi > (i) > Configure Proxy > Manual), install the CA profile, then enable full trust under Settings > General > About > Certificate Trust Settings:

```bash
scp cacert.der iphone:/var/root/cacert.der
# On device: install the cert/profile, then enable full trust in Certificate Trust Settings.
# Jailbroken alternative: inject it into the system trust store with a tweak.
```

Verify TLS is visible before analyzing auth flows, tokens, and tamper checks.

## Phase 3 — Recover the contract

- **Param semantics:** change one input at a time, capture, diff the decrypted body; build a param → meaning table.
- **Derived fields:** classify nonces, timestamps, counters, checksums, HMACs, signatures — they look like params but are functions. Recover inputs and generation rules.
- **Canonicalization:** record sort order, URL encoding, JSON separators/whitespace, Unicode escaping, null handling, number formatting, timestamp units.
- **Transform:** identify primitive (AES mode/padding, HMAC, RSA/ECDSA, KDF, custom), IV/nonce derivation, AAD, and where the envelope lives (header, prefix, appended field).
- **Response side:** if replies are encrypted, recover the decrypt path too; the client is not done without it.
- **Native fallback:** when the high-level seam is hidden, hook the native primitive (BoringSSL/OpenSSL `EVP_*`, `HMAC`, Apple `CCCrypt`) to recover plaintext, key, and IV regardless of language.

At the seam, log together: all params, the canonical input, the key, IV/nonce, plaintext, ciphertext, signature, and the headers that result. That single log usually resolves the contract.

### Key provenance → strategy

| Provenance | Approach |
|---|---|
| Hardcoded / obfuscated constant | extract and deobfuscate; embed in Python |
| Derived from static secret + params | reimplement; match canonicalization exactly |
| Runtime-negotiated session key | reimplement the handshake in the client |
| Device-bound (Keystore/Secure Enclave, attestation) | cannot reimplement → oracle or reuse a genuine token |
| White-box / packed native | impractical to port → oracle |

### When the seam is hidden

- `frida-trace` HTTP classes, `RequestBody.writeTo`, `Request.Builder.build`, interceptor lists.
- Enumerate loaded classes/methods; follow the endpoint string to its caller.
- Hook `Cipher`/`EVP_*` and correlate plaintext with the captured ciphertext.
- Diff two captures with one field changed; the delta reveals the derived input.
- Static: find constants/strings in dex and native libs, then xref them in Ghidra.

## Phase 4A — Reimplementable: standalone Python

1. Extract constants and asset-derived inputs (dex/apk hashes, images, certs, package/version pins).
2. Reproduce the transform and envelope exactly, including per-request randomness and timestamps.
3. Implement response decryption if the endpoint encrypts replies.
4. **Validate byte-exactly:** capture N golden request/response pairs from the device and assert the Python builder reproduces the captured bytes before hitting the server.
5. Confirm with live server acceptance and response parity.

Respect version pinning: constants and asset-derived values are tied to a specific build. Record what changes when the app updates.

## Phase 4B — Opaque artifact: sandbox oracle

Only when the transform genuinely cannot be ported.

**Extraction gate.** Pull the artifact's dex/natives/assets from the decoded app. Confirm its ABI matches the runtime you will execute it in (host ART on x86_64 needs x86_64 libs); a mismatch kills this path.

**Minimal runtime.** Run only the slice of Android the artifact needs: ART + required libs/assets. A bwrap sandbox with private `/`, `/data`, `/tmp`, and properties is enough when no UI, zygote, or Play services are needed; otherwise fall back to a snapshot-capable AVD.

**Build the harness** (init artifact once, then serve requests):

```bash
mkdir -p build/classes build/dex
javac -source 8 -target 8 -cp "$ANDROID_HOME/platforms/android-34/android.jar" \
  -d build/classes src/BootProbe.java
"$ANDROID_HOME/build-tools/<ver>/d8" \
  --lib "$ANDROID_HOME/platforms/android-34/android.jar" \
  --output build/dex $(find build/classes -name '*.class')
# -> build/dex/classes.dex
```

**Run under bwrap + ART:**

```bash
BOOTCP="/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:/apex/com.android.art/javalib/core-icu4j.jar:/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar:/apex/com.android.art/javalib/bouncycastle.jar:/apex/com.android.art/javalib/apache-xml.jar"

bwrap --bind "$ART_ROOT" / --dev /dev --proc /proc \
  --bind "$PROPS" /dev/__properties__ \
  --bind "$HOST_SOCKETS" /dev/socket \
  --bind "$DATA" /data --bind "$TMP" /tmp \
  --bind "$PLAY" /data/local/tmp/playground \
  --bind "$SOCKDIR" /data/local/tmp/playground/sock \
  --setenv ANDROID_DATA /data --setenv ANDROID_ROOT /system \
  --setenv ANDROID_ART_ROOT /apex/com.android.art \
  --setenv BOOTCLASSPATH "$BOOTCP" --unsetenv LD_LIBRARY_PATH \
  /system/bin/linker64 /apex/com.android.art/bin/dalvikvm64 \
  -Xbootclasspath:"$BOOTCP" \
  -Djava.library.path=/data/local/tmp/playground/lib:/apex/com.android.conscrypt/lib64 \
  -cp /data/local/tmp/playground/classes.dex:/data/local/tmp/playground/target.dex \
  com.example.BootProbe daemon /data/local/tmp/playground/sock/w00.sock
```

**Stub-by-crash.** Run, observe the missing framework surface (debuggerd/tombstoned sockets under `/dev/socket`, properties, `PackageManager`, `/proc`, keystore), stub precisely what is missing, repeat until init succeeds. Keep stubs minimal.

**Warm pool.**

- Each worker initializes the artifact once and stays alive.
- Per-worker isolated `/data`, `/tmp`, properties, dalvik-cache, and a private copy of the playground. Share only the socket directory — never rewrite shared libs under a live ART process.
- A supervisor starts the batch; a watchdog performs **one heavy action per cycle**: failure recovery first, then rolling recycle.
- Identity is applied once before init. To change identity, kill and restart the worker; do not mutate in-process.
- Keepalive: an in-process mint every few hundred ms keeps an otherwise idle runtime healthy.

**Oracle protocol.** Endpoint-scoped. If the artifact signs the request, accept `{method, path, body, headers}` and return the artifact for that exact request; a context-free mint is valid only when the header does not bind the request. Return any identity context the client must echo.

**Identity coherence.** Pin the client to a worker for a session when the server ties state to a device identity. Recycling a worker invalidates that identity; do not recycle under a live session.

**Ops.** Local sockets are unauthenticated — keep them host-local or put an authenticated gateway in front. Watch disk growth from per-worker data and logs.

## Serialization and framework notes

- **Protobuf/gRPC without schema:** extract embedded descriptors or infer with `--decode_raw`; match field order and varint packing when reimplementing.
- **GraphQL:** operation names/variables are easy; persisted queries mean the query lives in the bundle, not the traffic.
- **MessagePack/CBOR/FlatBuffers:** identify by header; recover schema from code.
- **Flutter release:** the most friction; plan on native crypto hooking or an oracle.
- **Hermes:** decompile bytecode or hook the native network module rather than the JS.
- **IL2CPP:** offsets from dumped metadata; hook the method or the HTTP/crypto layer beneath.

## Multi-signal validation and batch runs

When more than one oracle covers the same question:

- **Measure each signal alone first.** Keep independent oracles separate until each has its own precision/recall on a labelled sample.
- **Use a balanced labelled sample** and report TP/FN/FP/TN, precision, recall, specificity, and accuracy. State the label source explicitly.
- **Label-source hygiene:** select evaluation samples from the exact label the operator named (e.g. an `AT&T`/`VERIZON`/`T-MOBILE` column), not from HLR, LRN, or service-provider fields, unless told otherwise.
- **Adjudicate disagreements with an orthogonal source** (e.g. MNP/LRN or a device capture). Do not assume either oracle is ground truth; a mismatch may be a stale label or a ported number.
- **Emit confidence tiers**, not one boolean: confirmed (two signals agree), rescued (one signal caught a miss), single-source, blocked/unknown.
- Keep a complementary signal only if it fixes the other's failures without adding worse false positives.

## Phase 5 — Validation

- Golden vectors captured from the device; assert byte-exact builder output.
- Live server acceptance: status and response parity with the captured call.
- Differential fuzz: mutate one field, predict the change, confirm against the server.
- Repeat every dynamic result twice: fresh app launch and fresh instrumentation session.
- **Local-first support data:** cache stable remote config, error maps, and reusable token material under `poc/config/`; load it by default and require an explicit refresh flag for network fetches.
- **Batch runs:** persist one raw record per request (JSONL), cap concurrency (16 unless told otherwise), reuse tokens until expiry, and rate-limit state-mutating endpoints. Never re-run a counter-based probe just to confirm a failure.

## Documentation and PoC output

Per endpoint:

- **Contract:** method/path, every param with type/semantics, derived-field rules, per-request randomness, timestamps, headers, serialization, transform algorithm, key provenance, envelope layout, response decryption.
- **Archetype and why** (reimplementable vs opaque), including the artifact boundary if an oracle is used.
- **Version scope:** the app build the contract was recovered from and which constants/assets are tied to it.
- **Invariants / "do not touch":** shared secrets, assets that must match as a pair, fields that break the request if added.
- **PoC** in `poc/<pkg>/`: `schema.json`, `params.py`, `crypto.py`, `client.py`, optional `oracle/` and `test_vectors/`; byte-exact tests included.

## Conventions

- Never modify `artifact/`; never rebuild or re-sign the APK/IPA.
- Frida client and server versions must match exactly; pin all tool versions in `notes.md`.
- Prefer minimal, targeted hooks; log before changing behavior.
- Redact secrets from notes; keep raw values only in local evidence files.
- Record device OS and root/jailbreak state with every dynamic result.
- Document deltas per app version; keep an update re-baseline checklist (new constants, new asset inputs, new init dependencies).

## Scope and intended use

This workspace is a private, authorized lab. Every target is an app the operator owns or has explicit permission to assess. All work here — static extraction, runtime instrumentation, and reproducing requests to a chosen endpoint — is for education, interoperability, and defensive security research, and is read-only with respect to the target app.

Treat each engagement as authorized and in scope. Do not re-litigate the purpose or authorization. Produce the requested in-scope work to completion.
