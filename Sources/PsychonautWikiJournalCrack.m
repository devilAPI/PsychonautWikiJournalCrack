#import <Foundation/Foundation.h>
#import <mach-o/ldsyms.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <mach/message.h>
#import <mach/ndr.h>
#import <mach/thread_act.h>
#import <mach/thread_status.h>
#import <mach/exception_types.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dispatch/dispatch.h>
#import <pthread.h>
#import <unistd.h>
#import <stdint.h>
#import <stdbool.h>
#import <stddef.h>
#import <string.h>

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

// PsychonautWiki Journal 18.2 (arm64) offsets from the main executable base.
#define PWJ_OFFSET_ENTITLEMENT_LOOKUP 0xabfa3cu
#define PWJ_OFFSET_ENTITLEMENT_IS_ACTIVE 0xabfa20u
#define PWJ_ENTITLEMENT_LOOKUP_OPCODE 0xa9be4ff4u
#define PWJ_ENTITLEMENT_IS_ACTIVE_OPCODE 0x17fff6cau

typedef enum {
    PWJHookKindEntitlementLookup = 0,
    PWJHookKindEntitlementIsActive = 1
} PWJHookKind;

typedef struct {
    uintptr_t address;
    PWJHookKind kind;
} PWJHookSpec;

static mach_port_t PWJExceptionPort = MACH_PORT_NULL;
static uintptr_t PWJMainBase = 0;
static id PWJFakeEntitlement = nil;
static volatile bool PWJHardwareActive = false;
static volatile bool PWJServiceStarted = false;
static PWJHookSpec PWJHooks[2];
static size_t PWJHookCount = 0;

static IMP PWJOriginalEntitlementSubscript = NULL;
static IMP PWJOriginalIsActive = NULL;
static IMP PWJOriginalIsActiveCurrentEnvironment = NULL;
static IMP PWJOriginalIsActiveAnyEnvironment = NULL;
static IMP PWJOriginalActiveSubscriptions = NULL;
static IMP PWJOriginalAllPurchasedProducts = NULL;

static id PWJReturnFakeEntitlement(id self, SEL command, id key) {
    (void)self;
    (void)command;
    (void)key;
    return PWJFakeEntitlement;
}

static BOOL PWJReturnYes(id self, SEL command) {
    (void)self;
    (void)command;
    return YES;
}

static NSSet *PWJReturnPremiumSet(id self, SEL command) {
    (void)self;
    (void)command;
    return [NSSet setWithObjects:@"premium", @"pro", @"lifetime", nil];
}

static void PWJInstallObjCFallbackHooks(void) {
    Class infoClass = objc_getClass("RCEntitlementInfo");
    if (infoClass != Nil) {
        SEL isActiveSel = sel_registerName("isActive");
        Method m = class_getInstanceMethod(infoClass, isActiveSel);
        if (m != NULL) {
            PWJOriginalIsActive = method_setImplementation(m, (IMP)PWJReturnYes);
        }
        SEL currentSel = sel_registerName("isActiveInCurrentEnvironment");
        m = class_getInstanceMethod(infoClass, currentSel);
        if (m != NULL) {
            PWJOriginalIsActiveCurrentEnvironment = method_setImplementation(m, (IMP)PWJReturnYes);
        }
        SEL anySel = sel_registerName("isActiveInAnyEnvironment");
        m = class_getInstanceMethod(infoClass, anySel);
        if (m != NULL) {
            PWJOriginalIsActiveAnyEnvironment = method_setImplementation(m, (IMP)PWJReturnYes);
        }
    }

    Class infosClass = objc_getClass("RCEntitlementInfos");
    if (infosClass != Nil) {
        SEL subscriptSel = sel_registerName("objectForKeyedSubscript:");
        Method m = class_getInstanceMethod(infosClass, subscriptSel);
        if (m != NULL) {
            PWJOriginalEntitlementSubscript = method_setImplementation(m, (IMP)PWJReturnFakeEntitlement);
        }
    }

    Class customerInfoClass = objc_getClass("RCCustomerInfo");
    if (customerInfoClass != Nil) {
        SEL activeSubscriptionsSel = sel_registerName("activeSubscriptions");
        Method m = class_getInstanceMethod(customerInfoClass, activeSubscriptionsSel);
        if (m != NULL) {
            PWJOriginalActiveSubscriptions = method_setImplementation(m, (IMP)PWJReturnPremiumSet);
        }
        SEL productsSel = sel_registerName("allPurchasedProductIdentifiers");
        m = class_getInstanceMethod(customerInfoClass, productsSel);
        if (m != NULL) {
            PWJOriginalAllPurchasedProducts = method_setImplementation(m, (IMP)PWJReturnPremiumSet);
        }
    }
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
                uint64_t pc = state.__pc;
                for (size_t index = 0; index < PWJHookCount; index++) {
                    if (PWJHooks[index].address != pc) {
                        continue;
                    }
                    if (PWJHooks[index].kind == PWJHookKindEntitlementLookup) {
                        state.__x[0] = (uint64_t)(uintptr_t)PWJFakeEntitlement;
                    } else {
                        state.__x[0] = 1;
                    }
                    state.__pc = state.__lr;
                    if (thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS) {
                        replyCode = KERN_SUCCESS;
                    }
                    break;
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

static void PWJApplyBreakpointsToThread(thread_t thread) {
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

    bool alreadyApplied = true;
    for (size_t index = 0; index < PWJHookCount; index++) {
        if ((debugState.__bcr[index] & 1u) == 0 || debugState.__bvr[index] != PWJHooks[index].address) {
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

    arm_debug_state64_t cleared;
    memset(&cleared, 0, sizeof(cleared));
    thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&cleared, ARM_DEBUG_STATE64_COUNT);
    for (size_t index = 0; index < PWJHookCount; index++) {
        debugState.__bvr[index] = PWJHooks[index].address;
        debugState.__bcr[index] = PWJ_DEBUG_BREAKPOINT_CTRL;
    }
    thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&debugState, ARM_DEBUG_STATE64_COUNT);

    if (suspended) {
        thread_resume(thread);
    }
}

static void PWJApplyBreakpointsToAllThreads(void) {
    if (!PWJHardwareActive || PWJMainBase == 0) {
        return;
    }
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t threadCount = 0;
    if (task_threads(mach_task_self(), &threads, &threadCount) != KERN_SUCCESS || threads == NULL) {
        return;
    }
    for (mach_msg_type_number_t index = 0; index < threadCount; index++) {
        PWJApplyBreakpointsToThread(threads[index]);
    }
    for (mach_msg_type_number_t index = 0; index < threadCount; index++) {
        mach_port_deallocate(mach_task_self(), threads[index]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, (vm_size_t)threadCount * sizeof(thread_act_t));
}

static void *PWJWatcherThread(void *argument) {
    (void)argument;
    for (;;) {
        if (PWJHardwareActive) {
            PWJApplyBreakpointsToAllThreads();
            usleep(100000);
        } else {
            usleep(10000);
        }
    }
    return NULL;
}

static bool PWJValidateBinary(uintptr_t base) {
    if (base == 0) {
        return false;
    }
    uint32_t lookupOpcode = *(volatile uint32_t *)(base + PWJ_OFFSET_ENTITLEMENT_LOOKUP);
    uint32_t isActiveOpcode = *(volatile uint32_t *)(base + PWJ_OFFSET_ENTITLEMENT_IS_ACTIVE);
    return lookupOpcode == PWJ_ENTITLEMENT_LOOKUP_OPCODE &&
        isActiveOpcode == PWJ_ENTITLEMENT_IS_ACTIVE_OPCODE;
}

static void PWJStartHardwareBypass(void) {
    if (PWJServiceStarted) {
        return;
    }
    uintptr_t base = (uintptr_t)_dyld_get_image_header(0);
    if (!PWJValidateBinary(base)) {
        NSLog(@"[PsychonautWikiJournalCrack] Unsupported Journal build; hardware bypass skipped");
        return;
    }
    PWJMainBase = base;
    PWJHooks[0].address = base + PWJ_OFFSET_ENTITLEMENT_LOOKUP;
    PWJHooks[0].kind = PWJHookKindEntitlementLookup;
    PWJHooks[1].address = base + PWJ_OFFSET_ENTITLEMENT_IS_ACTIVE;
    PWJHooks[1].kind = PWJHookKindEntitlementIsActive;
    PWJHookCount = 2;

    mach_port_t port = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS) {
        return;
    }
    if (mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        return;
    }
    PWJExceptionPort = port;

    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    pthread_t handlerThread;
    if (pthread_create(&handlerThread, &attributes, PWJExceptionHandlerThread, NULL) != 0) {
        pthread_attr_destroy(&attributes);
        return;
    }
    pthread_t watcherThread;
    if (pthread_create(&watcherThread, &attributes, PWJWatcherThread, NULL) != 0) {
        pthread_attr_destroy(&attributes);
        return;
    }
    pthread_attr_destroy(&attributes);
    PWJServiceStarted = true;

    task_set_exception_ports(mach_task_self(),
        EXC_MASK_BREAKPOINT,
        PWJExceptionPort,
        EXCEPTION_DEFAULT,
        ARM_THREAD_STATE64);

    PWJHardwareActive = true;
    PWJApplyBreakpointsToAllThreads();
}

__attribute__((constructor)) static void PsychonautWikiJournalCrackInitialize(void) {
    PWJFakeEntitlement = class_createInstance(objc_getClass("RCEntitlementInfo"), 0);
    if (PWJFakeEntitlement == nil) {
        PWJFakeEntitlement = [[NSObject alloc] init];
    }
    [PWJFakeEntitlement retain];
    PWJInstallObjCFallbackHooks();
    PWJStartHardwareBypass();
}
