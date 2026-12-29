# PsychonautWikiJournalCrack

Dylib-only **PsychonautWiki Journal Pro lifetime unlock** for the latest iOS app release (18.2, arm64), designed for:

- Non-jailbroken iOS / LiveContainer dylib injection
- Jailbroken devices via injected dylib or rootless/rootful `.deb`

No bytes of the app binary are modified: the unlock runs entirely through runtime hooks and ARM64 hardware breakpoints, so it never trips codesigning (`Invalid Page` / `CODESIGNING` crashes).

## How it works

The app uses RevenueCat and computes its `PremiumState` from:

`CustomerInfo.entitlements["premium"]?.isActive`

In Journal 18.2, `Store.loadPremiumState()` is an async function whose two outcomes are compiled as resume entries inside the main executable:

- The **success continuation** reads `CustomerInfo.entitlements["premium"]?.isActive` and yields `hasPremium` (1) or `doesNotHavePremium` (2).
- The **error continuation** (used when `Purchases.shared.customerInfo()` throws — e.g. RevenueCat/StoreKit is unusable inside LiveContainer) yields `PremiumState.error` (3), which blocks the paywall state instead of unlocking anything.

PsychonautWikiJournalCrack installs three ARM64 hardware breakpoints via the Mach exception API (`task_set_exception_ports` + `thread_set_state(ARM_DEBUG_STATE64)`), validated against the Journal 18.2 arm64 opcode signature before arming:

1. **Entitlement lookup thunk** — returns a non-nil entitlement object instead of `nil`.
2. **Entitlement `isActive` thunk** — returns `true`.
3. **Premium error continuation** — resumes the async caller with `PremiumState.hasPremium` (1) instead of `.error` (3), so RevenueCat `configurationError` (23) and other StoreKit failures can no longer prevent the unlock.

Because both the success and error paths of `loadPremiumState()` now converge on `hasPremium`, Pro unlocks regardless of whether RevenueCat can reach the network or configure StoreKit.

### Fallbacks

- The RevenueCat Objective-C methods (`isActive`, `isActiveInCurrentEnvironment`, `isActiveInAnyEnvironment`, `identifier`, `objectForKeyedSubscript:`, `activeSubscriptions`, `allPurchasedProductIdentifiers`, …) are swizzled as a second layer.
- The dylib scans **every loaded dyld image** for the validated 18.2 signature instead of assuming it is image 0, registers `_dyld_register_func_for_add_image`, and runs a re-arming watcher thread — so it works in LiveContainer, where the guest app is `dlopen`-ed as an additional image.

### Diagnostics

The dylib logs to the unified log under the prefix `[PsychonautWikiJournalCrack]`:

- `Located Journal 18.2 image at 0x…` — the app binary was found and validated.
- `Installed Objective-C fallback hooks (fake entitlement: …)` — RevenueCat classes were found and swizzled.
- `Traps handled: entitlementLookup=N isActive=N premiumErrorBypass=N` — hardware breakpoints actually fired. If an error dialog still appears and `premiumErrorBypass` stays `0`, capture Console output and open an issue.

## Download

Get prebuilt artifacts from [Releases](https://github.com/devilAPI/PsychonautWikiJournalCrack/releases), or download the latest successful GitHub Actions artifact.

Each release contains:

- `PsychonautWikiJournalCrack.dylib`
- `com.devilapi.psychonautwikijournalcrack_<version>_iphoneos-arm.deb` (rootful)
- `com.devilapi.psychonautwikijournalcrack_<version>_iphoneos-arm64.deb` (rootless, `/var/jb`)
- `SHA256SUMS`

The unlock is validated for Journal **18.2**; other versions are ignored on purpose (the opcode check fails and nothing is armed).

## Build locally

Requirements: macOS with Xcode, or Linux with `clang`, `ld64.lld`, and an iPhoneOS SDK, plus `ldid` (or `codesign` on macOS).

```sh
./build.sh
# output: build/PsychonautWikiJournalCrack.dylib
```

Package the `.deb` files:

```sh
./scripts/package-deb.sh build/PsychonautWikiJournalCrack.dylib dist 1.1.0
```

## Inject into the IPA

1. Import the PsychonautWiki Journal `18.2` IPA into a signing tool such as Feather/ESign or Sideloadly.
2. Inject `PsychonautWikiJournalCrack.dylib` (filename must stay `PsychonautWikiJournalCrack.dylib`).
3. Sign and install, then launch the app.

For LiveContainer, add the dylib to the app's injection list, force-quit LiveContainer, and relaunch the app.
