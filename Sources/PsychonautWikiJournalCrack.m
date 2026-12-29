#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <mach-o/ldsyms.h>
#import <mach-o/dyld.h>
#import <mach/machine.h>
#import <mach/mach.h>
#import <mach/message.h>
#import <mach/ndr.h>
#import <mach/thread_act.h>
#import <mach/thread_status.h>
#import <mach/exception_types.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <dispatch/dispatch.h>
#import <pthread.h>
#import <unistd.h>
#import <stdint.h>
#import <stdbool.h>
#import <stdarg.h>
#import <stddef.h>
#import <stdlib.h>
#import <string.h>

#import "PWJScanner.h"

#pragma pack(push, 4)
typedef struct {
    mach_msg_header_t Head;
    mach_msg_body_t msgh_body;
    mach_msg_port_descriptor_t thread;
    mach_msg_port_descriptor_t task;
    NDR_record_t NDR;
    exception_type_t exception;
    mach_msg_type_number_t codeCnt;
    integer_t code[2];
} PWJExceptionRequest;

typedef struct {
    mach_msg_header_t Head;
    NDR_record_t NDR;
    kern_return_t RetCode;
} PWJExceptionReply;
#pragma pack(pop)

#define PWJ_EXCEPTION_RAISE_ID 2401
#define PWJ_DEBUG_BREAKPOINT_CTRL 0x1e5u

// Fallback offsets for PsychonautWiki Journal 18.2 (arm64), used only when
// the signature scanner cannot find the premium flow in a matching image.
#define PWJ_FIXED_LOOKUP_OFFSET 0xabfa3cu
#define PWJ_FIXED_IS_ACTIVE_OFFSET 0xabfa20u
#define PWJ_FIXED_ERROR_CONT_OFFSET 0x134c98u
#define PWJ_FIXED_ERROR_RESULT_OFFSET 0x134cb8u
#define PWJ_FIXED_LOOKUP_OPCODE 0xa9be4ff4u
#define PWJ_FIXED_IS_ACTIVE_OPCODE 0x17fff6cau
#define PWJ_FIXED_ERROR_CONT_OPCODE 0xb24403bdu
#define PWJ_FIXED_ERROR_RESULT_OPCODE 0x52800060u
#define PWJ_FIXED_HAS_PREMIUM_VALUE 1u
#define PWJ_FIXED_DOES_NOT_HAVE_VALUE 2u
#define PWJ_FIXED_ERROR_VALUE 3u
#define PWJ_FIXED_REQUIRED_TEXT_SIZE (PWJ_FIXED_ERROR_RESULT_OFFSET + 4u)

#define PWJ_KNOWN_BUNDLE_ID @"isaak.PsychonautWiki-Journal"
#define PWJ_VERSION_STRING "1.4.0"

#define PWJ_BREAKPOINT_LOOKUP 0
#define PWJ_BREAKPOINT_IS_ACTIVE 1
#define PWJ_BREAKPOINT_ERROR_CONTINUATION 2
#define PWJ_BREAKPOINT_COUNT 3

static mach_port_t PWJExceptionPort = MACH_PORT_NULL;
static volatile uintptr_t PWJMainBase = 0;
static PWJPremiumSites PWJSites;
static volatile bool PWJSitesValid = false;
static uintptr_t PWJFakeEntitlementBits = 0;
static volatile bool PWJServiceStarted = false;

static volatile bool PWJLoggedObjCHooks = false;
static volatile bool PWJLoggedMissingJournal = false;
static volatile bool PWJLoggedFirstScan = false;
static volatile bool PWJLoggedArming = false;
static volatile bool PWJRecoveredFromObjC = false;
static volatile unsigned int PWJLookupTrapCount = 0;
static volatile unsigned int PWJIsActiveTrapCount = 0;
static volatile unsigned int PWJErrorBypassCount = 0;

static pthread_mutex_t PWJHookMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t PWJBreakpointMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t PWJLogMutex = PTHREAD_MUTEX_INITIALIZER;

// Logs to the unified log AND appends to PsychonautWikiJournalCrack.log in
// the app's Documents and tmp directories, so failures can be diagnosed
// without Console on a computer.
static void PWJLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void PWJLog(NSString *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);

    NSLog(@"%@", message);

    pthread_mutex_lock(&PWJLogMutex);
    @try {
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n",
                          [NSDate date], message];
        NSMutableArray<NSString *> *directories = [NSMutableArray array];
        NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
            NSUserDomainMask, YES) firstObject];
        if (documents != nil) {
            [directories addObject:documents];
        }
        NSString *temporary = NSTemporaryDirectory();
        if (temporary != nil) {
            [directories addObject:temporary];
        }
        for (NSString *directory in directories) {
            NSString *path = [directory stringByAppendingPathComponent:
                              @"PsychonautWikiJournalCrack.log"];
            FILE *file = fopen(path.fileSystemRepresentation, "a");
            if (file != NULL) {
                fputs(line.UTF8String, file);
                fclose(file);
            }
        }
    } @catch (NSException *exception) {
        // Logging must never take the unlock down.
    }
    pthread_mutex_unlock(&PWJLogMutex);
}

static uintptr_t PWJLoadBase(void) {
    return __atomic_load_n(&PWJMainBase, __ATOMIC_ACQUIRE);
}

static id PWJLoadFakeEntitlement(void) {
    return (id)(uintptr_t)__atomic_load_n(&PWJFakeEntitlementBits, __ATOMIC_ACQUIRE);
}

static void PWJStoreFakeEntitlement(id object) {
    __atomic_store_n(&PWJFakeEntitlementBits, (uintptr_t)(void *)object, __ATOMIC_RELEASE);
}

static id PWJReturnFakeEntitlement(id self, SEL command, id key) {
    (void)self;
    (void)command;
    (void)key;
    id fake = PWJLoadFakeEntitlement();
    return fake != nil ? [fake retain] : nil;
}

static BOOL PWJReturnYes(id self, SEL command) {
    (void)self;
    (void)command;
    return YES;
}

static BOOL PWJReturnNo(id self, SEL command) {
    (void)self;
    (void)command;
    return NO;
}

static id PWJReturnNil(id self, SEL command) {
    (void)self;
    (void)command;
    return nil;
}

static NSInteger PWJReturnZeroInteger(id self, SEL command) {
    (void)self;
    (void)command;
    return 0;
}

static NSString *PWJReturnPremiumString(id self, SEL command) {
    (void)self;
    (void)command;
    return @"premium";
}

static NSDictionary *PWJReturnEmptyDictionary(id self, SEL command) {
    (void)self;
    (void)command;
    return @{};
}

static NSString *PWJReturnEntitlementDescription(id self, SEL command) {
    (void)self;
    (void)command;
    return @"<RCEntitlementInfo: premium active>";
}

static BOOL PWJEntitlementIsEqual(id self, SEL command, id other) {
    (void)command;
    return self == other;
}

static NSUInteger PWJEntitlementHash(id self, SEL command) {
    (void)command;
    return (NSUInteger)(uintptr_t)self;
}

static NSSet *PWJReturnPremiumSet(id self, SEL command) {
    (void)self;
    (void)command;
    return [NSSet setWithObjects:@"premium", @"pro", @"lifetime", nil];
}

// Only modifies methods declared directly on cls. This avoids accidentally
// replacing an inherited NSObject method through class_getInstanceMethod().
static bool PWJSetOwnMethodImplementation(Class cls, const char *selectorName, IMP replacement) {
    if (cls == Nil || selectorName == NULL || replacement == NULL) {
        return false;
    }
    SEL selector = sel_registerName(selectorName);
    unsigned int methodCount = 0;
    Method *methods = class_copyMethodList(cls, &methodCount);
    if (methods == NULL) {
        return false;
    }
    bool changed = false;
    for (unsigned int index = 0; index < methodCount; index++) {
        Method method = methods[index];
        if (sel_isEqual(method_getName(method), selector)) {
            if (method_getImplementation(method) != replacement) {
                method_setImplementation(method, replacement);
                changed = true;
            }
            break;
        }
    }
    free(methods);
    return changed;
}

static void PWJInstallObjCFallbackHooksLocked(void) {
    bool installedNow = false;

    Class infoClass = objc_getClass("RCEntitlementInfo");
    if (infoClass != Nil) {
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "isActive", (IMP)PWJReturnYes);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "isActiveInCurrentEnvironment", (IMP)PWJReturnYes);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "isActiveInAnyEnvironment", (IMP)PWJReturnYes);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "identifier", (IMP)PWJReturnPremiumString);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "productIdentifier", (IMP)PWJReturnPremiumString);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "productPlanIdentifier", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "willRenew", (IMP)PWJReturnNo);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "isSandbox", (IMP)PWJReturnNo);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "periodType", (IMP)PWJReturnZeroInteger);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "store", (IMP)PWJReturnZeroInteger);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "latestPurchaseDate", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "originalPurchaseDate", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "expirationDate", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "unsubscribeDetectedAt", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "billingIssueDetectedAt", (IMP)PWJReturnNil);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "ownershipType", (IMP)PWJReturnZeroInteger);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "rawData", (IMP)PWJReturnEmptyDictionary);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "description", (IMP)PWJReturnEntitlementDescription);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "isEqual:", (IMP)PWJEntitlementIsEqual);
        installedNow |= PWJSetOwnMethodImplementation(infoClass, "hash", (IMP)PWJEntitlementHash);
    }

    Class infosClass = objc_getClass("RCEntitlementInfos");
    if (infosClass != Nil) {
        installedNow |= PWJSetOwnMethodImplementation(infosClass, "objectForKeyedSubscript:",
            (IMP)PWJReturnFakeEntitlement);
    }

    Class customerInfoClass = objc_getClass("RCCustomerInfo");
    if (customerInfoClass != Nil) {
        installedNow |= PWJSetOwnMethodImplementation(customerInfoClass, "activeSubscriptions",
            (IMP)PWJReturnPremiumSet);
        installedNow |= PWJSetOwnMethodImplementation(customerInfoClass, "allPurchasedProductIdentifiers",
            (IMP)PWJReturnPremiumSet);
    }

    if (installedNow && !__atomic_exchange_n(&PWJLoggedObjCHooks, true, __ATOMIC_ACQ_REL)) {
        id fake = PWJLoadFakeEntitlement();
        const char *fakeClass = fake != nil ? class_getName(object_getClass(fake)) : "nil";
        PWJLog(@"[PsychonautWikiJournalCrack] Installed Objective-C fallback hooks (fake entitlement: %s)",
              fakeClass);
    }
}

static void PWJEnsureFakeEntitlementClassLocked(void) {
    Class infoClass = objc_getClass("RCEntitlementInfo");
    if (infoClass == Nil) {
        return;
    }

    id current = PWJLoadFakeEntitlement();
    if (current != nil && object_getClass(current) == infoClass) {
        return;
    }

    id instance = class_createInstance(infoClass, 0);
    if (instance != nil) {
        // The initial +1 retain is intentionally kept forever. Every lookup
        // returns another +1 retain, which balances the caller's release.
        PWJStoreFakeEntitlement(instance);
    }
}

// --- Re-signed-app document picker fix ---
//
// Apps re-signed with a different identity (Feather/ESign/Sideloadly) can
// silently lose working document-picker access: tapping a file does nothing,
// because the picker's host validation and security-scoped access are tied to
// the original signing identity. This mirrors the standard workaround made
// popular by LiveContainer's DocumentPicker hooks:
//
//   1. Present pickers in copy mode (asCopy:YES) so the system copies the
//      picked file into the app's own container — no security scope needed.
//   2. Report startAccessingSecurityScopedResource as succeeding (the
//      original still runs first), which app code usually requires.
//   3. Make the picker's host configuration claim the app's own bundle
//      identifier instead of the re-signed application-identifier.

static IMP PWJOrigPickerInitContentTypesAsCopy = NULL;
static IMP PWJOrigPickerInitDocumentTypesInMode = NULL;
static IMP PWJOrigStartAccessingSecurityScoped = NULL;
static IMP PWJOrigSetHostIdentifier = NULL;

static id PWJPickerInitForOpeningContentTypesAsCopy(id self, SEL command, NSArray *contentTypes, BOOL asCopy) {
    if (PWJOrigPickerInitContentTypesAsCopy == NULL) {
        return nil;
    }
    (void)asCopy; // force copy mode so the picked file lands in our sandbox
    return ((id (*)(id, SEL, NSArray *, BOOL))PWJOrigPickerInitContentTypesAsCopy)(self, command, contentTypes, YES);
}

static id PWJPickerInitWithDocumentTypesInMode(id self, SEL command, NSArray *documentTypes, NSUInteger mode) {
    (void)command;
    (void)mode;
    // Forward to the UTType-based initializer through its swizzled version,
    // which forces copy mode.
    return ((id (*)(id, SEL, NSArray *, BOOL))objc_msgSend)(
        self, sel_registerName("initForOpeningContentTypes:asCopy:"), documentTypes, YES);
}

static BOOL PWJStartAccessingSecurityScopedResourceHook(id self, SEL command) {
    if (PWJOrigStartAccessingSecurityScoped != NULL) {
        ((BOOL (*)(id, SEL))PWJOrigStartAccessingSecurityScoped)(self, command);
    }
    // The original may legitimately return NO for copied files, but the
    // calling app treats NO as "Permission Denied" and skips the import, so
    // always report success. The file itself is readable either way.
    return YES;
}

static void PWJSetHostIdentifierHook(id self, SEL command, NSString *identifier) {
    NSString *replacement = [[NSBundle mainBundle] bundleIdentifier] ?: identifier;
    if (PWJOrigSetHostIdentifier != NULL) {
        ((void (*)(id, SEL, NSString *))PWJOrigSetHostIdentifier)(self, command, replacement);
    }
}

static void PWJInstallDocumentPickerFixLocked(void) {
    static bool PWJLoggedPickerFix = false;
    static bool PWJLoggedHostIdentifierFix = false;
    bool installedNow = false;

    Class pickerClass = objc_getClass("UIDocumentPickerViewController");
    if (pickerClass != Nil) {
        if (PWJOrigPickerInitContentTypesAsCopy == NULL) {
            Method method = class_getInstanceMethod(pickerClass,
                sel_registerName("initForOpeningContentTypes:asCopy:"));
            if (method != NULL) {
                PWJOrigPickerInitContentTypesAsCopy = method_getImplementation(method);
                method_setImplementation(method, (IMP)PWJPickerInitForOpeningContentTypesAsCopy);
                installedNow = true;
            }
        }
        if (PWJOrigPickerInitDocumentTypesInMode == NULL) {
            Method method = class_getInstanceMethod(pickerClass,
                sel_registerName("initWithDocumentTypes:inMode:"));
            if (method != NULL) {
                PWJOrigPickerInitDocumentTypesInMode = method_getImplementation(method);
                method_setImplementation(method, (IMP)PWJPickerInitWithDocumentTypesInMode);
                installedNow = true;
            }
        }
    }

    Class urlClass = objc_getClass("NSURL");
    if (urlClass != Nil && PWJOrigStartAccessingSecurityScoped == NULL) {
        Method method = class_getInstanceMethod(urlClass,
            sel_registerName("startAccessingSecurityScopedResource"));
        if (method != NULL) {
            PWJOrigStartAccessingSecurityScoped = method_getImplementation(method);
            method_setImplementation(method, (IMP)PWJStartAccessingSecurityScopedResourceHook);
            installedNow = true;
        }
    }

    if (installedNow && !PWJLoggedPickerFix) {
        PWJLoggedPickerFix = true;
        PWJLog(@"[PsychonautWikiJournalCrack] Document picker compatibility fix installed (copy mode + security-scoped access always granted)");
    }

    // DOCConfiguration lives in a private framework that may not be loaded
    // until a picker is first presented; load it explicitly and let the
    // watcher retry if it is still unavailable.
    Class docConfigClass = objc_getClass("DOCConfiguration");
    if (docConfigClass == Nil) {
        dlopen("/System/Library/PrivateFrameworks/DocumentManager.framework/DocumentManager", RTLD_LAZY);
        docConfigClass = objc_getClass("DOCConfiguration");
    }
    if (docConfigClass != Nil && PWJOrigSetHostIdentifier == NULL) {
        Method method = class_getInstanceMethod(docConfigClass,
            sel_registerName("setHostIdentifier:"));
        if (method != NULL) {
            PWJOrigSetHostIdentifier = method_getImplementation(method);
            method_setImplementation(method, (IMP)PWJSetHostIdentifierHook);
            if (!PWJLoggedHostIdentifierFix) {
                PWJLoggedHostIdentifierFix = true;
                PWJLog(@"[PsychonautWikiJournalCrack] Picker host identifier fix installed");
            }
        }
    }
}

static void PWJRefreshRuntimeHooks(void) {
    pthread_mutex_lock(&PWJHookMutex);
    PWJEnsureFakeEntitlementClassLocked();
    PWJInstallObjCFallbackHooksLocked();
    PWJInstallDocumentPickerFixLocked();
    pthread_mutex_unlock(&PWJHookMutex);
}

static void PWJReplyToException(PWJExceptionRequest *request, kern_return_t code) {
    if (request == NULL) {
        return;
    }
    PWJExceptionReply reply;
    memset(&reply, 0, sizeof(reply));
    reply.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(request->Head.msgh_bits), 0);
    reply.Head.msgh_remote_port = request->Head.msgh_remote_port;
    reply.Head.msgh_local_port = MACH_PORT_NULL;
    reply.Head.msgh_size = sizeof(reply);
    reply.Head.msgh_id = request->Head.msgh_id + 100;
    reply.NDR = request->NDR;
    reply.RetCode = code;
    mach_msg(&reply.Head, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

static void *PWJExceptionHandlerThread(void *argument) {
    (void)argument;
    for (;;) {
        uint8_t buffer[512] __attribute__((aligned(8)));
        memset(buffer, 0, sizeof(buffer));
        mach_msg_header_t *header = (mach_msg_header_t *)buffer;
        kern_return_t receiveResult = mach_msg(header,
            MACH_RCV_MSG | MACH_RCV_LARGE,
            0,
            sizeof(buffer),
            PWJExceptionPort,
            MACH_MSG_TIMEOUT_NONE,
            MACH_PORT_NULL);
        if (receiveResult != MACH_MSG_SUCCESS) {
            continue;
        }

        if (header->msgh_id != PWJ_EXCEPTION_RAISE_ID ||
            (header->msgh_bits & MACH_MSGH_BITS_COMPLEX) == 0 ||
            header->msgh_size < sizeof(PWJExceptionRequest)) {
            PWJExceptionRequest fallback;
            memset(&fallback, 0, sizeof(fallback));
            memcpy(&fallback.Head, header, sizeof(mach_msg_header_t));
            PWJReplyToException(&fallback, KERN_FAILURE);
            continue;
        }

        PWJExceptionRequest *request = (PWJExceptionRequest *)buffer;
        kern_return_t replyCode = KERN_FAILURE;

        if (request->exception == EXC_BREAKPOINT && request->thread.name != MACH_PORT_NULL) {
            thread_t thread = (thread_t)request->thread.name;
            arm_thread_state64_t state;
            mach_msg_type_number_t stateCount = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, &stateCount) == KERN_SUCCESS) {
                uintptr_t base = PWJLoadBase();
                uint64_t pc = state.__pc;

                if (base != 0 && __atomic_load_n(&PWJSitesValid, __ATOMIC_ACQUIRE)) {
                    PWJPremiumSites sites = PWJSites;
                    uint64_t lookupSite = base + sites.lookupOffset;
                    uint64_t isActiveSite = base + sites.isActiveOffset;
                    uint64_t errorContSite = base + sites.errorContOffset;

                    if (pc == lookupSite) {
                        id fake = PWJLoadFakeEntitlement();
                        if (fake != nil) {
                            fake = [fake retain];
                        }
                        state.__x[0] = (uint64_t)(uintptr_t)fake;
                        state.__pc = state.__lr;
                        if (thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS) {
                            __atomic_fetch_add(&PWJLookupTrapCount, 1u, __ATOMIC_RELAXED);
                            replyCode = KERN_SUCCESS;
                        }
                    } else if (pc == isActiveSite) {
                        state.__x[0] = 1;
                        state.__pc = state.__lr;
                        if (thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS) {
                            __atomic_fetch_add(&PWJIsActiveTrapCount, 1u, __ATOMIC_RELAXED);
                            replyCode = KERN_SUCCESS;
                        }
                    } else if (pc == errorContSite) {
                        // Store.loadPremiumState's throwing resume entry would
                        // return PremiumState.error. Resume the caller with
                        // PremiumState.hasPremium instead so RevenueCat
                        // configuration/StoreKit failures in LiveContainer
                        // cannot block the unlocked premium state. The raw
                        // enum value is derived from the success path at
                        // scan time, so enum reordering stays safe.
                        uint64_t asyncContext = state.__x[22];
                        if (asyncContext != 0 && (asyncContext & 7u) == 0) {
                            uint64_t resumeFunction = *(volatile uint64_t *)(asyncContext + 8);
                            if (resumeFunction != 0) {
                                state.__x[0] = sites.hasPremiumValue;
                                state.__x[1] = resumeFunction;
                                state.__pc = resumeFunction;
                                if (thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS) {
                                    __atomic_fetch_add(&PWJErrorBypassCount, 1u, __ATOMIC_RELAXED);
                                    replyCode = KERN_SUCCESS;
                                }
                            }
                        }
                    }
                }
            }
        }

        PWJReplyToException(request, replyCode);
        if (request->thread.name != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), request->thread.name);
        }
        if (request->task.name != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), request->task.name);
        }
    }
    return NULL;
}

static void PWJApplyBreakpointsToThreadUnlocked(thread_t thread) {
    uintptr_t base = PWJLoadBase();
    if (base == 0 || !__atomic_load_n(&PWJSitesValid, __ATOMIC_ACQUIRE)) {
        return;
    }

    bool isCurrent = (thread == pthread_mach_thread_np(pthread_self()));
    bool suspended = false;
    if (!isCurrent && thread_suspend(thread) == KERN_SUCCESS) {
        suspended = true;
    }

    arm_debug_state64_t debugState;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    if (thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&debugState, &count) != KERN_SUCCESS) {
        if (suspended) {
            thread_resume(thread);
        }
        return;
    }

    PWJPremiumSites sites = PWJSites;
    uint64_t addresses[PWJ_BREAKPOINT_COUNT];
    addresses[PWJ_BREAKPOINT_LOOKUP] = (uint64_t)(base + sites.lookupOffset);
    addresses[PWJ_BREAKPOINT_IS_ACTIVE] = (uint64_t)(base + sites.isActiveOffset);
    addresses[PWJ_BREAKPOINT_ERROR_CONTINUATION] = (uint64_t)(base + sites.errorContOffset);

    bool alreadyApplied = true;
    for (size_t index = 0; index < PWJ_BREAKPOINT_COUNT; index++) {
        if ((debugState.__bcr[index] & 1u) == 0 || debugState.__bvr[index] != addresses[index]) {
            alreadyApplied = false;
            break;
        }
    }
    if (alreadyApplied) {
        if (suspended) {
            thread_resume(thread);
        }
        return;
    }

    arm_debug_state64_t newState;
    memset(&newState, 0, sizeof(newState));
    for (size_t index = 0; index < PWJ_BREAKPOINT_COUNT; index++) {
        newState.__bvr[index] = addresses[index];
        newState.__bcr[index] = PWJ_DEBUG_BREAKPOINT_CTRL;
    }
    kern_return_t armResult = thread_set_state(thread, ARM_DEBUG_STATE64,
        (thread_state_t)&newState, ARM_DEBUG_STATE64_COUNT);
    if (armResult != KERN_SUCCESS) {
        static volatile bool PWJLoggedArmFailure = false;
        if (!__atomic_exchange_n(&PWJLoggedArmFailure, true, __ATOMIC_ACQ_REL)) {
            PWJLog(@"[PsychonautWikiJournalCrack] FAILED to write debug registers on thread 0x%x: kern_return_t=%d "
                   @"(hardware breakpoints are unavailable in this process)",
                   thread, armResult);
        }
    } else if (!__atomic_exchange_n(&PWJLoggedArming, true, __ATOMIC_ACQ_REL)) {
        PWJLog(@"[PsychonautWikiJournalCrack] Breakpoints armed on thread 0x%x: lookup=0x%llx isActive=0x%llx errorCont=0x%llx",
              thread,
              (unsigned long long)addresses[PWJ_BREAKPOINT_LOOKUP],
              (unsigned long long)addresses[PWJ_BREAKPOINT_IS_ACTIVE],
              (unsigned long long)addresses[PWJ_BREAKPOINT_ERROR_CONTINUATION]);
    }

    // Belt and braces: also claim the per-thread breakpoint exception port so
    // a task-level port reset by other code cannot strand the traps.
    kern_return_t portResult = thread_set_exception_ports(thread,
        EXC_MASK_BREAKPOINT,
        PWJExceptionPort,
        EXCEPTION_DEFAULT,
        ARM_THREAD_STATE64);
    if (portResult != KERN_SUCCESS) {
        static volatile bool PWJLoggedThreadPortFailure = false;
        if (!__atomic_exchange_n(&PWJLoggedThreadPortFailure, true, __ATOMIC_ACQ_REL)) {
            PWJLog(@"[PsychonautWikiJournalCrack] Note: thread exception port not set on thread 0x%x: kern_return_t=%d",
                   thread, portResult);
        }
    }

    if (suspended) {
        thread_resume(thread);
    }
}

static void PWJApplyBreakpointsToCurrentThread(void) {
    pthread_mutex_lock(&PWJBreakpointMutex);
    PWJApplyBreakpointsToThreadUnlocked(pthread_mach_thread_np(pthread_self()));
    pthread_mutex_unlock(&PWJBreakpointMutex);
}

static void PWJApplyBreakpointsToAllThreads(void) {
    if (PWJLoadBase() == 0) {
        return;
    }
    pthread_mutex_lock(&PWJBreakpointMutex);
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t threadCount = 0;
    if (task_threads(mach_task_self(), &threads, &threadCount) == KERN_SUCCESS && threads != NULL) {
        for (mach_msg_type_number_t index = 0; index < threadCount; index++) {
            PWJApplyBreakpointsToThreadUnlocked(threads[index]);
        }
        for (mach_msg_type_number_t index = 0; index < threadCount; index++) {
            mach_port_deallocate(mach_task_self(), threads[index]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)threads, (vm_size_t)threadCount * sizeof(thread_act_t));
    }
    pthread_mutex_unlock(&PWJBreakpointMutex);
}

// Fixed-offset fallback for Journal 18.2: validates the exact opcodes before
// trusting the hardcoded sites. The Mach-O filetype is intentionally not
// checked here: LiveContainer re-signs/patches the guest and the opcodes are
// the real identity check.
static bool PWJValidateFixedOffsets(uintptr_t base, PWJPremiumSites *outSites) {
    if (base == 0) {
        return false;
    }

    const struct mach_header_64 *header = (const struct mach_header_64 *)base;
    if (header->magic != MH_MAGIC_64 || header->cputype != CPU_TYPE_ARM64 ||
        (header->filetype != MH_EXECUTE && header->filetype != MH_DYLIB)) {
        return false;
    }

    uint64_t textFileSize = 0;
    const uint8_t *commandsEnd = (const uint8_t *)header + sizeof(struct mach_header_64) + header->sizeofcmds;
    const struct load_command *command = (const struct load_command *)(header + 1);
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if ((const uint8_t *)command + sizeof(struct load_command) > commandsEnd ||
            command->cmdsize < sizeof(struct load_command) ||
            (const uint8_t *)command + command->cmdsize > commandsEnd) {
            break;
        }
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
            if (strncmp(segment->segname, "__TEXT", sizeof(segment->segname)) == 0) {
                textFileSize = segment->filesize;
                break;
            }
        }
        command = (const struct load_command *)((const uint8_t *)command + command->cmdsize);
    }

    if (textFileSize < (uint64_t)PWJ_FIXED_REQUIRED_TEXT_SIZE) {
        return false;
    }

    const volatile uint32_t *words = (const volatile uint32_t *)base;
    if (words[PWJ_FIXED_LOOKUP_OFFSET / 4] != PWJ_FIXED_LOOKUP_OPCODE ||
        words[PWJ_FIXED_IS_ACTIVE_OFFSET / 4] != PWJ_FIXED_IS_ACTIVE_OPCODE ||
        words[PWJ_FIXED_ERROR_CONT_OFFSET / 4] != PWJ_FIXED_ERROR_CONT_OPCODE ||
        words[PWJ_FIXED_ERROR_RESULT_OFFSET / 4] != PWJ_FIXED_ERROR_RESULT_OPCODE) {
        return false;
    }

    outSites->lookupOffset = PWJ_FIXED_LOOKUP_OFFSET;
    outSites->isActiveOffset = PWJ_FIXED_IS_ACTIVE_OFFSET;
    outSites->errorContOffset = PWJ_FIXED_ERROR_CONT_OFFSET;
    outSites->successContOffset = 0;
    outSites->hasPremiumValue = PWJ_FIXED_HAS_PREMIUM_VALUE;
    outSites->doesNotHaveValue = PWJ_FIXED_DOES_NOT_HAVE_VALUE;
    outSites->errorValue = PWJ_FIXED_ERROR_VALUE;
    return true;
}

// Cheap pre-filter so the (few milliseconds) signature scan only runs on
// candidate app images. LiveContainer is known to re-sign/patch the guest
// binary, so the Mach-O filetype is NOT a reliable filter — both executable
// and dylib types are accepted; the opcode/scanner validation below is the
// real identity check.
static bool PWJIsAppLikeImage(uintptr_t base) {
    if (base == 0) {
        return false;
    }
    const struct mach_header_64 *header = (const struct mach_header_64 *)base;
    if (header->magic != MH_MAGIC_64 || header->cputype != CPU_TYPE_ARM64) {
        return false;
    }
    return header->filetype == MH_EXECUTE || header->filetype == MH_DYLIB;
}

// Locates the premium flow in an image. The opcode-validated fixed offsets
// are the proven path for the tested 18.2 release and are tried first so the
// known-good behavior never depends on the scanner; the signature scan
// covers other and future app versions.
static const char *PWJLocateSites(uintptr_t base, PWJPremiumSites *outSites) {
    if (PWJValidateFixedOffsets(base, outSites)) {
        return "fixed 18.2 offsets";
    }
    if (PWJScanImageForPremiumFlow(base, outSites)) {
        return "signature";
    }
    return NULL;
}

static const char *PWJImageNameForBase(uintptr_t base) {
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t index = 0; index < imageCount; index++) {
        if ((uintptr_t)_dyld_get_image_header(index) == base) {
            return _dyld_get_image_name(index);
        }
    }
    return NULL;
}

static void PWJTryActivate(uintptr_t base) {
    if (base == 0 || !PWJIsAppLikeImage(base)) {
        return;
    }

    PWJPremiumSites sites;
    const char *how = PWJLocateSites(base, &sites);
    if (how == NULL) {
        return;
    }

    // Reserve the base first: losing the CAS means another image (or thread)
    // already activated, and this image's sites must never be published.
    uintptr_t expected = 0;
    if (!__atomic_compare_exchange_n(&PWJMainBase, &expected, base, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }

    // Publish sites only after winning the base; readers gate on
    // PWJSitesValid (acquire) after loading the base.
    PWJSites = sites;
    __atomic_store_n(&PWJSitesValid, true, __ATOMIC_RELEASE);

    task_set_exception_ports(mach_task_self(),
        EXC_MASK_BREAKPOINT,
        PWJExceptionPort,
        EXCEPTION_DEFAULT,
        ARM_THREAD_STATE64);

    PWJLog(@"[PsychonautWikiJournalCrack] Premium flow located via %s at base 0x%lx (%s): "
          @"lookup=+0x%llx isActive=+0x%llx errorCont=+0x%llx successCont=+0x%llx "
          @"hasPremium=%u doesNotHave=%u error=%u",
          how, (unsigned long)base,
          PWJImageNameForBase(base) != NULL ? PWJImageNameForBase(base) : "unknown image",
          (unsigned long long)sites.lookupOffset,
          (unsigned long long)sites.isActiveOffset,
          (unsigned long long)sites.errorContOffset,
          (unsigned long long)sites.successContOffset,
          sites.hasPremiumValue, sites.doesNotHaveValue, sites.errorValue);
}

// Scans every loaded image for a supported guest app and activates the first
// match. In LiveContainer the guest binary is an additional dyld image loaded
// via dlopen, so no assumption about the image index is made.
static void PWJScanAndActivate(void) {
    uint32_t imageCount = _dyld_image_count();
    bool firstPass = !__atomic_exchange_n(&PWJLoggedFirstScan, true, __ATOMIC_ACQ_REL);
    for (uint32_t index = 0; index < imageCount; index++) {
        uintptr_t base = (uintptr_t)_dyld_get_image_header(index);
        if (!PWJIsAppLikeImage(base)) {
            continue;
        }
        PWJTryActivate(base);
        if (PWJLoadBase() != 0) {
            return;
        }
        if (firstPass) {
            const char *name = _dyld_get_image_name(index);
            PWJLog(@"[PsychonautWikiJournalCrack] Scanned executable image %u (%s): no premium flow",
                  index, name != NULL ? name : "unknown");
        }
    }
}

// Follows unconditional branch veneers (linker branch islands) to the real
// function entry. Reads only mapped __TEXT words; stops after a few hops.
static int32_t PWJSignExtendBranch(uint32_t imm26) {
    uint32_t shift = 32 - 26;
    return ((int32_t)(imm26 << shift) >> shift) * 4;
}

static uintptr_t PWJFollowVeneers(uintptr_t address) {
    for (int hop = 0; hop < 3; hop++) {
        uint32_t instruction = *(const volatile uint32_t *)address;
        if ((instruction & 0x7C000000u) != 0x14000000u) {
            break; // not an unconditional B
        }
        address += (uintptr_t)PWJSignExtendBranch(instruction & 0x03FFFFFFu);
    }
    return address;
}

// Recovers the guest image base from the Objective-C runtime: RevenueCat
// classes register globally even when the guest binary is not exposed in the
// dyld image list (LiveContainer maps the guest itself). Any method IMP
// points into the guest's __TEXT, and the containing VM region STARTS at the
// image's Mach-O header — so a single mach_vm_region query replaces walking,
// and no unmapped page is ever touched.
static uintptr_t PWJRecoverBaseFromObjC(void) {
    static const struct { const char *className; const char *selectorName; } anchors[] = {
        {"RCEntitlementInfos", "objectForKeyedSubscript:"},
        {"RCEntitlementInfo", "isActive"},
        {"RCEntitlementInfo", "isActiveInCurrentEnvironment"},
        {"RCCustomerInfo", "activeSubscriptions"},
    };

    static volatile bool PWJLoggedRecoveryMiss = false;

    for (size_t anchor = 0; anchor < sizeof(anchors) / sizeof(anchors[0]); anchor++) {
        Class cls = objc_getClass(anchors[anchor].className);
        if (cls == Nil) {
            continue;
        }
        Method method = class_getInstanceMethod(cls, sel_registerName(anchors[anchor].selectorName));
        if (method == NULL) {
            continue;
        }
        IMP imp = method_getImplementation(method);
        if (imp == NULL) {
            continue;
        }

        uintptr_t address = PWJFollowVeneers((uintptr_t)imp);

        vm_address_t regionAddress = (vm_address_t)address;
        vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t regionInfo;
        mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t objectName = MACH_PORT_NULL;
        kern_return_t regionResult = vm_region_64(mach_task_self(),
            &regionAddress,
            &regionSize,
            VM_REGION_BASIC_INFO_64,
            (vm_region_info_t)&regionInfo,
            &infoCount,
            &objectName);
        if (regionResult != KERN_SUCCESS) {
            continue;
        }
        if (objectName != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), objectName);
        }

        // The region containing the IMP starts at the image's Mach-O header.
        uintptr_t candidate = (uintptr_t)regionAddress;
        if (!PWJIsAppLikeImage(candidate)) {
            continue;
        }

        PWJPremiumSites recovered;
        const char *how = PWJLocateSites(candidate, &recovered);
        if (how != NULL) {
            __atomic_store_n(&PWJRecoveredFromObjC, true, __ATOMIC_RELEASE);
            return candidate;
        }

        if (!__atomic_exchange_n(&PWJLoggedRecoveryMiss, true, __ATOMIC_ACQ_REL)) {
            const struct mach_header_64 *candidateHeader = (const struct mach_header_64 *)candidate;
            const volatile uint32_t *words = (const volatile uint32_t *)candidate;
            PWJLog(@"[PsychonautWikiJournalCrack] Found a Mach-O image via RevenueCat metadata at 0x%lx "
                   @"(filetype=%u, image=%s) but the premium flow did not match: "
                   @"opcodes lookup=%08x isActive=%08x errCont=%08x errResult=%08x "
                   @"(expected lookup=%08x isActive=%08x errCont=%08x errResult=%08x). "
                   @"This app build is not supported yet.",
                   (unsigned long)candidate,
                   candidateHeader->filetype,
                   PWJImageNameForBase(candidate) != NULL ? PWJImageNameForBase(candidate) : "unknown",
                   words[PWJ_FIXED_LOOKUP_OFFSET / 4],
                   words[PWJ_FIXED_IS_ACTIVE_OFFSET / 4],
                   words[PWJ_FIXED_ERROR_CONT_OFFSET / 4],
                   words[PWJ_FIXED_ERROR_RESULT_OFFSET / 4],
                   PWJ_FIXED_LOOKUP_OPCODE,
                   PWJ_FIXED_IS_ACTIVE_OPCODE,
                   PWJ_FIXED_ERROR_CONT_OPCODE,
                   PWJ_FIXED_ERROR_RESULT_OPCODE);
        }
        return 0;
    }
    return 0;
}

static void PWJImageAddedCallback(const struct mach_header *header, intptr_t slide) {
    (void)slide;
    if (PWJExceptionPort == MACH_PORT_NULL || PWJLoadBase() != 0) {
        return;
    }
    uintptr_t base = (uintptr_t)header;
    PWJTryActivate(base);
    if (PWJLoadBase() == base) {
        // Arm the loading thread immediately; the watcher will cover the rest.
        PWJApplyBreakpointsToCurrentThread();
    }
}

static void *PWJWatcherThread(void *argument) {
    (void)argument;
    unsigned activeIterations = 0;
    unsigned missingScans = 0;
    unsigned lastLookup = 0;
    unsigned lastActive = 0;
    unsigned lastError = 0;

    for (;;) {
        uintptr_t base = PWJLoadBase();
        if (base == 0) {
            PWJScanAndActivate();
            base = PWJLoadBase();
            if (base == 0) {
                // The guest may not be exposed in the dyld image list (newer
                // LiveContainer maps it directly); recover it through the
                // globally registered RevenueCat classes instead.
                base = PWJRecoverBaseFromObjC();
                if (base != 0) {
                    PWJTryActivate(base);
                    base = PWJLoadBase();
                    if (base != 0) {
                        PWJLog(@"[PsychonautWikiJournalCrack] Guest base recovered from RevenueCat ObjC metadata (image not in dyld list)");
                    }
                }
            }
            if (base == 0) {
                missingScans++;
                if (missingScans == 5000 &&
                    !__atomic_exchange_n(&PWJLoggedMissingJournal, true, __ATOMIC_ACQ_REL)) {
                    PWJLog(@"[PsychonautWikiJournalCrack] No app with the premium flow signature found after %u scans (%u dyld images loaded)",
                          missingScans, _dyld_image_count());
                }
                usleep(1000);
                continue;
            }
        }

        PWJRefreshRuntimeHooks();
        task_set_exception_ports(mach_task_self(),
            EXC_MASK_BREAKPOINT,
            PWJExceptionPort,
            EXCEPTION_DEFAULT,
            ARM_THREAD_STATE64);
        PWJApplyBreakpointsToAllThreads();

        unsigned lookupCount = __atomic_load_n(&PWJLookupTrapCount, __ATOMIC_RELAXED);
        unsigned activeCount = __atomic_load_n(&PWJIsActiveTrapCount, __ATOMIC_RELAXED);
        unsigned errorCount = __atomic_load_n(&PWJErrorBypassCount, __ATOMIC_RELAXED);
        if (lookupCount != lastLookup || activeCount != lastActive || errorCount != lastError) {
            PWJLog(@"[PsychonautWikiJournalCrack] Traps handled: entitlementLookup=%u isActive=%u premiumErrorBypass=%u",
                  lookupCount, activeCount, errorCount);
            lastLookup = lookupCount;
            lastActive = activeCount;
            lastError = errorCount;
        } else if (lookupCount + activeCount + errorCount == 0 && activeIterations % 50 == 0) {
            // Heartbeat while nothing has trapped yet, so "armed but not
            // firing" is visible in the on-device log file.
            PWJLog(@"[PsychonautWikiJournalCrack] Heartbeat: unlocked state active, waiting for traps (base=0x%lx, iterations=%u)",
                  (unsigned long)base, activeIterations);
        }

        activeIterations++;
        usleep(activeIterations < 40 ? 25000 : 100000);
    }
    return NULL;
}

static bool PWJStartService(void) {
    if (PWJServiceStarted) {
        return true;
    }

    mach_port_t port = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS) {
        return false;
    }
    if (mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        return false;
    }
    PWJExceptionPort = port;

    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    pthread_t handlerThread;
    if (pthread_create(&handlerThread, &attributes, PWJExceptionHandlerThread, NULL) != 0) {
        pthread_attr_destroy(&attributes);
        mach_port_deallocate(mach_task_self(), PWJExceptionPort);
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        PWJExceptionPort = MACH_PORT_NULL;
        return false;
    }
    pthread_t watcherThread;
    if (pthread_create(&watcherThread, &attributes, PWJWatcherThread, NULL) != 0) {
        pthread_attr_destroy(&attributes);
        // The handler thread is already running and reads PWJExceptionPort on
        // every mach_msg, so the port must stay valid. Keep the service up:
        // the constructor scan and the add-image callback still arm threads.
        PWJLog(@"[PsychonautWikiJournalCrack] Failed to start watcher thread");
        return false;
    }
    pthread_attr_destroy(&attributes);
    PWJServiceStarted = true;

    task_set_exception_ports(mach_task_self(),
        EXC_MASK_BREAKPOINT,
        PWJExceptionPort,
        EXCEPTION_DEFAULT,
        ARM_THREAD_STATE64);
    return true;
}

__attribute__((constructor)) static void PsychonautWikiJournalCrackInitialize(void) {
    id dummy = [[NSObject alloc] init];
    PWJStoreFakeEntitlement(dummy);

    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier];
    Dl_info ownInfo;
    const char *ownPath = (dladdr((void *)&PWJLog, &ownInfo) && ownInfo.dli_fname != NULL)
        ? ownInfo.dli_fname : "(unknown)";
    PWJLog(@"[PsychonautWikiJournalCrack] v%s loaded from %s (bundle %@)",
          PWJ_VERSION_STRING, ownPath, bundleId != nil ? bundleId : @"(unknown)");
    if (bundleId == nil || ![bundleId isEqualToString:PWJ_KNOWN_BUNDLE_ID]) {
        PWJLog(@"[PsychonautWikiJournalCrack] Warning: injected into %@ (expected %@)",
              bundleId != nil ? bundleId : @"(unknown bundle)", PWJ_KNOWN_BUNDLE_ID);
    }

    if (!PWJStartService()) {
        PWJLog(@"[PsychonautWikiJournalCrack] Failed to start Mach exception service");
        return;
    }

    // In normal sideload/jailbreak launches Journal is image 0. In
    // LiveContainer the Journal binary is an additional dyld image loaded via
    // dlopen, so scan every loaded image for the premium flow signature.
    PWJScanAndActivate();
    uintptr_t base = PWJLoadBase();
    if (base == 0) {
        // Newer LiveContainer versions map the guest binary without exposing
        // it in the dyld image list; recover the base from the RevenueCat
        // Objective-C metadata instead.
        base = PWJRecoverBaseFromObjC();
        if (base != 0) {
            PWJTryActivate(base);
            base = PWJLoadBase();
            if (base != 0) {
                PWJLog(@"[PsychonautWikiJournalCrack] Guest base recovered from RevenueCat ObjC metadata (image not in dyld list)");
            }
        }
    }
    if (base != 0) {
        PWJRefreshRuntimeHooks();
        // The current thread is the guest's loading/main thread in both
        // normal launches and LiveContainer. Arm it before returning from
        // the constructor; the watcher covers all other threads.
        PWJApplyBreakpointsToCurrentThread();
        task_set_exception_ports(mach_task_self(),
            EXC_MASK_BREAKPOINT,
            PWJExceptionPort,
            EXCEPTION_DEFAULT,
            ARM_THREAD_STATE64);
    }

    _dyld_register_func_for_add_image(PWJImageAddedCallback);
}
