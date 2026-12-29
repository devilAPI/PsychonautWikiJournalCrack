# PsychonautWikiJournalCrack

Dylib-only **PsychonautWiki Journal Pro lifetime unlock** for the latest iOS app release (18.2, arm64), designed for:

- Non-jailbroken iOS / LiveContainer dylib injection
- Jailbroken devices via injected dylib or rootless/rootful `.deb`

## How it works

The app uses RevenueCat and computes its `PremiumState` from:

`CustomerInfo.entitlements["premium"]?.isActive`

PsychonautWikiJournalCrack installs two ARM64 hardware breakpoints via the Mach exception API so no executable page is modified:

- Entitlement lookup (`RCEntitlementInfos` subscript thunk) returns a non-nil entitlement object.
- Entitlement `isActive` thunk returns `true`.

The RevenueCat Objective-C fallback methods (`isActive`, `isActiveInCurrentEnvironment`, `isActiveInAnyEnvironment`, `objectForKeyedSubscript:`, `activeSubscriptions`, `allPurchasedProductIdentifiers`) are also swizzled as a fallback.

The hardware bypass is validated against the Journal 18.2 arm64 binary before installation.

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
./scripts/package-deb.sh build/PsychonautWikiJournalCrack.dylib dist 1.0.0
```

## Inject into the IPA

1. Import the PsychonautWiki Journal `18.2` IPA into a signing tool such as Feather/ESign or Sideloadly.
2. Inject `PsychonautWikiJournalCrack.dylib` (filename must stay `PsychonautWikiJournalCrack.dylib`).
3. Sign and install, then launch the app.

For LiveContainer, add the dylib to the app's injection list, force-quit LiveContainer, and relaunch the app.
