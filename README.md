# PsychonautWikiJournalCrack

Dylib-only **PsychonautWiki Journal Pro lifetime unlock** for iOS, designed for:

- Non-jailbroken iOS / LiveContainer dylib injection
- Jailbroken devices via injected dylib or rootless/rootful `.deb`

No bytes of the app binary are modified: the unlock runs entirely through runtime hooks and ARM64 hardware breakpoints, so it never trips codesigning (`Invalid Page` / `CODESIGNING` crashes).

Like RegramCrack/WatusiCrack it is **not tied to a single app build**: the code to hook is located by signature at runtime, not by hardcoded offsets.

## How it works

The app uses RevenueCat and computes its `PremiumState` from:

`CustomerInfo.entitlements["premium"]?.isActive`

`Store.loadPremiumState()` is a Swift async function whose two outcomes are compiled as resume entries inside the main executable:

- The **normal resume** looks up the `premium` entitlement and yields `hasPremium` or `doesNotHavePremium`.
- The **throwing resume** (error continuation, used when `Purchases.shared.customerInfo()` throws — e.g. RevenueCat/StoreKit is unusable inside LiveContainer) yields `PremiumState.error`, which blocks the paywall state instead of unlocking anything.

PsychonautWikiJournalCrack installs three ARM64 hardware breakpoints via the Mach exception API (`task_set_exception_ports` + `thread_set_state(ARM_DEBUG_STATE64)`):

1. **Entitlement lookup call site** — returns a non-nil entitlement object instead of `nil`.
2. **Entitlement `isActive` call site** — returns `true`.
3. **Throwing resume entry** — resumes the async caller with `PremiumState.hasPremium` instead of `.error`, so RevenueCat `configurationError` (23) and other StoreKit failures can no longer prevent the unlock.

Because both the success and error paths of `loadPremiumState()` now converge on `hasPremium`, Pro unlocks regardless of whether RevenueCat can reach the network or configure StoreKit.

## Version independence

The dylib never hardcodes app offsets at runtime. For every loaded executable image it:

1. Walks the Swift async metadata (`__swift_as_cont` relative-pointer table) to enumerate all async resume entries.
2. Identifies the premium loader's **normal resume** by the `movz/movk` materialization of the Swift small string `"premium"` followed by: a lookup call → a nil check → an `isActive` call → the two enum result constants.
3. Identifies the matching **throwing resume** by its shape: release the error captured in the async context, load the return continuation from `[x22+8]`, return the `.error` enum value.
4. Requires the pair to correlate (entries of one function sit close together) and be **unique** in the image; otherwise nothing is armed.

The `PremiumState` raw values (`hasPremium`, `doesNotHavePremium`, `error`) are read from the disassembled result constants at scan time, so even reordering the enum stays safe. As a belt-and-braces fallback, the 18.2 offsets are kept with exact opcode validation. If neither method locates the flow, the dylib logs and stays passive — it never arms breakpoints in the wrong app.

Requirements enforced before arming: the image must be an arm64 app executable (`MH_EXECUTE`), the RevenueCat classes must exist, and the scan must be unambiguous.

### Fallbacks

- The RevenueCat Objective-C methods (`isActive`, `isActiveInCurrentEnvironment`, `isActiveInAnyEnvironment`, `identifier`, `objectForKeyedSubscript:`, `activeSubscriptions`, `allPurchasedProductIdentifiers`, …) are swizzled as a second layer.
- A re-arming watcher thread plus `_dyld_register_func_for_add_image` handle late image loading.

### Finding the guest binary

LiveContainer does not always expose the guest app in the dyld image list (newer versions re-sign/patch the guest binary and map it themselves), so the dylib uses three discovery paths, in order:

1. **Image-list scan** — every dyld image is checked against the opcode-validated 18.2 offsets, then the signature scanner (both `MH_EXECUTE` and `MH_DYLIB` images are accepted; LiveContainer's re-signed guests may present as either).
2. **ObjC metadata recovery** — the RevenueCat classes register globally no matter how the guest is mapped. The dylib reads their method IMPs (following linker veneers to the real functions), queries the VM region containing an IMP with `vm_region_64` — the region starts at that image's Mach-O header — and validates the flow there. This involves no memory walking and cannot fault.
3. If a Mach-O image is found but its flow does not match, the log records the actual vs expected opcodes so an unsupported app build is immediately visible.

### Diagnostics

The dylib logs to the unified log **and** to `PsychonautWikiJournalCrack.log` in the app's Documents and tmp directories (retrievable from the Files app in LiveContainer), under the prefix `[PsychonautWikiJournalCrack]`:

- `v<version> loaded from <path>` — the dylib actually loaded (and which file was loaded).
- `Premium flow located via fixed 18.2 offsets / signature at base 0x…` — the flow was found; offsets and enum values are printed.
- `Guest base recovered from RevenueCat ObjC metadata (image not in dyld list)` — LiveContainer mapped the guest outside the image list and the ObjC recovery found it.
- `Installed Objective-C fallback hooks (fake entitlement: …)` — RevenueCat classes were found and swizzled.
- `Breakpoints armed on thread 0x…` / `FAILED to write debug registers …` — hardware breakpoint arming.
- `Traps handled: entitlementLookup=N isActive=N premiumErrorBypass=N` — hardware breakpoints actually fired.
- `No app with the premium flow signature found after 5000 scans` — the injected app does not contain the flow (wrong app or an app update that changed the structure).

If an error dialog still appears and `premiumErrorBypass` stays `0`, capture Console output and open an issue.

## Download

Get prebuilt artifacts from [Releases](https://github.com/devilAPI/PsychonautWikiJournalCrack/releases), or download the latest successful GitHub Actions artifact.

Each release contains:

- `PsychonautWikiJournalCrack.dylib`
- `com.devilapi.psychonautwikijournalcrack_<version>_iphoneos-arm.deb` (rootful)
- `com.devilapi.psychonautwikijournalcrack_<version>_iphoneos-arm64.deb` (rootless, `/var/jb`)
- `SHA256SUMS`

## Build locally

Requirements: macOS with Xcode, or Linux with `clang`, `ld64.lld`, and an iPhoneOS SDK, plus `ldid` (or `codesign` on macOS).

```sh
./build.sh
# output: build/PsychonautWikiJournalCrack.dylib
```

Package the `.deb` files:

```sh
./scripts/package-deb.sh build/PsychonautWikiJournalCrack.dylib dist 1.2.0
```

### Test the signature scanner

`tools/host_scan.c` runs the exact scanner code from the dylib against a Mach-O file on disk (host build, no device needed):

```sh
# positive: expect the known 18.2 offsets and enum values
clang -x c -O2 tools/host_scan.c Sources/PWJScanner.m -I Sources \
  -o host_scan && ./host_scan Journal abfa3c abfa20 134c98 1 2 3

# negative: any other app must produce NO MATCH (exit 1)
./host_scan SomeOtherAppOrDylib
```

### Toolchains

- **Linux (what CI uses primarily):** `clang`, `ld64.lld` (from the `lld` package), and an iPhoneOS SDK — e.g. `iPhoneOS16.5.sdk` from [theos/sdks](https://github.com/theos/sdks). No `ldid` needed: `ld64.lld` embeds an ad-hoc code signature for arm64 by default (`-adhoc_codesign`).

  ```sh
  IOS_SDK=/path/to/iPhoneOS16.5.sdk IOS_SDK_VERSION=16.5 ./build.sh
  ```

- **macOS:** Xcode (any recent version); signs with `codesign`, or `ldid` if available.

## Inject into the IPA

1. Import the PsychonautWiki Journal IPA into a signing tool such as Feather/ESign or Sideloadly.
2. Inject `PsychonautWikiJournalCrack.dylib` (filename must stay `PsychonautWikiJournalCrack.dylib`).
3. Sign and install, then launch the app.

For LiveContainer, add the dylib to the app's injection list, force-quit LiveContainer, and relaunch the app.
