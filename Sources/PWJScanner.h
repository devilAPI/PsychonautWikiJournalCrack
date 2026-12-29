#import <stdint.h>
#import <stdbool.h>

// Located premium-flow sites, as offsets from the Mach-O image base.
typedef struct {
    uint64_t lookupOffset;       // entitlements["premium"] lookup call site
    uint64_t isActiveOffset;     // entitlement isActive call site
    uint64_t errorContOffset;    // throwing resume entry returning PremiumState.error
    uint64_t successContOffset;  // normal resume entry computing has/doesNotHave
    uint32_t hasPremiumValue;    // PremiumState.hasPremium raw value
    uint32_t doesNotHaveValue;   // PremiumState.doesNotHavePremium raw value
    uint32_t errorValue;         // PremiumState.error raw value
} PWJPremiumSites;

// Scans a mapped arm64 Mach-O image for the PsychonautWiki Journal /
// RevenueCat premium-state flow by signature instead of fixed offsets.
// Returns true and fills *outSites exactly when a single unambiguous
// premium flow is found. Never writes to the image.
bool PWJScanImageForPremiumFlow(uintptr_t base, PWJPremiumSites *outSites);
