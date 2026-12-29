// Signature scanner for the PsychonautWiki Journal premium flow.
//
// Instead of hardcoding offsets from one app build, the scanner locates the
// code semantically:
//
//   1. Swift async resume entries are enumerated from the __swift_as_cont
//      metadata section (relative pointer table).
//   2. The "normal resume" of the premium loader is identified by the
//      materialization of the Swift small string "premium" followed by a
//      lookup call, a nil check, an isActive call, and the two enum results.
//   3. The "throwing resume" (error continuation) of the same function is
//      identified by its shape: release the error captured in the async
//      context, load the return continuation from [x22+8] and return the
//      .error enum raw value.
//   4. Both must correlate (adjacent resume entries of one function) and be
//      unique in the image.
//
// The enum raw values are read from the code, so the unlock also survives
// reordering of the PremiumState enum. Nothing is written to the image.

#import "PWJScanner.h"
#import <stdint.h>
#import <stdbool.h>
#import <stddef.h>
#import <string.h>
#import <mach-o/loader.h>

// orr x29, x29, #0x1000000000000000 — Swift async frame-pointer tag.
#define PWJ_ASYNC_TAG_ORR 0xB24403BDu
// and x29, x29, #0xEFFFFFFFFFFFFFFF — tag cleared again on return.
#define PWJ_ASYNC_TAG_AND 0x9243FBBDu
// br x1 — indirect tail call to the return continuation.
#define PWJ_BR_X1 0xD61F0020u
// Swift small string "premium": raw bits of the first word ("premium\0").
#define PWJ_PREMIUM_WORD0 0x006D75696D657270ULL
// Discriminator word of the same small string (count 7).
#define PWJ_PREMIUM_WORD1 0xE700000000000000ULL

#define PWJ_MAX_CANDIDATES 16
#define PWJ_CHAIN_SLOTS 16

typedef struct {
    const uint32_t *text;
    uint64_t textCount; // number of 32-bit words in __text
} PWJScanContext;

typedef struct {
    int64_t lookupOffset;   // within __text
    int64_t isActiveOffset; // within __text
    uint32_t hasValue;
    uint32_t doesValue;
    bool strong;
} PWJSuccessMatch;

typedef struct {
    uint32_t errorValue;
    bool strict;
} PWJErrorMatch;

// ---------- instruction decoders ----------

static inline uint32_t PWJWord(const PWJScanContext *ctx, uint64_t index) {
    if (index >= ctx->textCount) {
        return 0; // UDF; matches no decoder
    }
    return ctx->text[index];
}

static inline int32_t PWJSignExtend(uint32_t value, uint32_t bits) {
    uint32_t shift = 32 - bits;
    return (int32_t)(value << shift) >> shift;
}

// B / BL: bits[30:26] == 00101, op = bit 31.
static inline bool PWJDecBranch(uint32_t w, bool *isCall, int32_t *dispBytes) {
    if ((w & 0x7C000000u) != 0x14000000u) {
        return false;
    }
    *isCall = ((w >> 31) & 1u) != 0;
    *dispBytes = PWJSignExtend(w & 0x03FFFFFFu, 26) * 4;
    return true;
}

// CBZ / CBNZ: bits[30:25] == 011010, sf = bit 31, nz = bit 24.
static inline bool PWJDecCBZ(uint32_t w, bool *is64, bool *nonZero, int *rt, int32_t *dispBytes) {
    if ((w & 0x7E000000u) != 0x34000000u) {
        return false;
    }
    *is64 = ((w >> 31) & 1u) != 0;
    *nonZero = ((w >> 24) & 1u) != 0;
    *rt = (int)(w & 0x1Fu);
    *dispBytes = PWJSignExtend((w >> 5) & 0x7FFFFu, 19) * 4;
    return true;
}

// TBZ / TBNZ: bits[30:25] == 011011.
static inline bool PWJDecTBZ(uint32_t w, int *bit, bool *nonZero, int *rt, int32_t *dispBytes) {
    if ((w & 0x7E000000u) != 0x36000000u) {
        return false;
    }
    *bit = (int)((((w >> 31) & 1u) << 5) | ((w >> 19) & 0x1Fu));
    *nonZero = ((w >> 24) & 1u) != 0;
    *rt = (int)(w & 0x1Fu);
    *dispBytes = PWJSignExtend((w >> 5) & 0x3FFFu, 14) * 4;
    return true;
}

// MOVN/MOVZ/MOVK: bits[28:23] == 100101.
static inline bool PWJDecMovImm(uint32_t w, int *opc, bool *is64, int *hw, int *imm16, int *rd) {
    if ((w & 0x1F800000u) != 0x12800000u) {
        return false;
    }
    *opc = (int)((w >> 29) & 3u); // 0 = MOVN, 2 = MOVZ, 3 = MOVK
    *is64 = ((w >> 31) & 1u) != 0;
    *hw = (int)((w >> 21) & 3u);
    *imm16 = (int)((w >> 5) & 0xFFFFu);
    *rd = (int)(w & 0x1Fu);
    return true;
}

// LDR (unsigned offset): 64-bit 0xF9400000, 32-bit 0xB9400000.
static inline bool PWJDecLdrUimm(uint32_t w, bool is64, int *rt, int *rn, int *immBytes) {
    if ((w & 0xFFC00000u) != (is64 ? 0xF9400000u : 0xB9400000u)) {
        return false;
    }
    *rt = (int)(w & 0x1Fu);
    *rn = (int)((w >> 5) & 0x1Fu);
    *immBytes = (int)(((w >> 10) & 0xFFFu) * (is64 ? 8u : 4u));
    return true;
}

// STR (unsigned offset), 64-bit: 0xF9000000.
static inline bool PWJDecStrUimm64(uint32_t w, int *rt, int *rn, int *immBytes) {
    if ((w & 0xFFC00000u) != 0xF9000000u) {
        return false;
    }
    *rt = (int)(w & 0x1Fu);
    *rn = (int)((w >> 5) & 0x1Fu);
    *immBytes = (int)(((w >> 10) & 0xFFFu) * 8u);
    return true;
}

// STP (signed offset), 64-bit: 0xA9000000.
static inline bool PWJDecStp64(uint32_t w, int *rt, int *rt2, int *rn, int *immBytes) {
    if ((w & 0xFFC00000u) != 0xA9000000u) {
        return false;
    }
    *rt = (int)(w & 0x1Fu);
    *rt2 = (int)((w >> 10) & 0x1Fu);
    *rn = (int)((w >> 5) & 0x1Fu);
    *immBytes = PWJSignExtend((w >> 15) & 0x7Fu, 7) * 8;
    return true;
}

// LDP (signed offset), 64-bit: 0xA9400000.
static inline bool PWJDecLdp64(uint32_t w, int *rt, int *rt2, int *rn, int *immBytes) {
    if ((w & 0xFFC00000u) != 0xA9400000u) {
        return false;
    }
    *rt = (int)(w & 0x1Fu);
    *rt2 = (int)((w >> 10) & 0x1Fu);
    *rn = (int)((w >> 5) & 0x1Fu);
    *immBytes = PWJSignExtend((w >> 15) & 0x7Fu, 7) * 8;
    return true;
}

// ADD/SUB (immediate), 64-bit: 0x91000000 / 0xD1000000.
static inline bool PWJDecAddSubImm(uint32_t w, bool isAdd, int *rd, int *rn, int *imm) {
    if ((w & 0xFF000000u) != (isAdd ? 0x91000000u : 0xD1000000u)) {
        return false;
    }
    *rd = (int)(w & 0x1Fu);
    *rn = (int)((w >> 5) & 0x1Fu);
    *imm = (int)((w >> 10) & 0xFFFu);
    if ((w >> 22) & 1u) {
        *imm <<= 12;
    }
    return true;
}

// BR Xn.
static inline bool PWJDecBr(uint32_t w, int *rn) {
    if ((w & 0xFFFFFC1Fu) != 0xD61F0000u) {
        return false;
    }
    *rn = (int)((w >> 5) & 0x1Fu);
    return true;
}

// ---------- section walking ----------

typedef struct {
    uint64_t offset; // from the mach header (image base)
    uint64_t size;
} PWJSectionSpan;

static bool PWJFindSection(uintptr_t base, const char *segmentName, const char *sectionName,
                           PWJSectionSpan *out) {
    const struct mach_header_64 *header = (const struct mach_header_64 *)base;
    if (header == NULL || header->magic != MH_MAGIC_64 || header->cputype != CPU_TYPE_ARM64) {
        return false;
    }
    if (header->filetype != MH_EXECUTE && header->filetype != MH_DYLIB) {
        // LiveContainer re-signs/patches the guest binary, so both executable
        // and dylib types are accepted; the signature match itself is the
        // identity check.
        return false;
    }

    const uint8_t *cursor = (const uint8_t *)(header + 1);
    const uint8_t *commandsEnd = cursor + header->sizeofcmds;
    uint64_t preferredBase = 0;
    bool haveBase = false;

    for (uint32_t index = 0; index < header->ncmds; index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (cursor + sizeof(struct load_command) > commandsEnd ||
            command->cmdsize < sizeof(struct load_command) ||
            cursor + command->cmdsize > commandsEnd) {
            return false;
        }
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
            if (!haveBase && segment->fileoff == 0 && segment->filesize > 0) {
                preferredBase = segment->vmaddr;
                haveBase = true;
            }
            if (strncmp(segment->segname, segmentName, sizeof(segment->segname)) == 0) {
                if (segment->nsects > (command->cmdsize - sizeof(struct segment_command_64)) / sizeof(struct section_64)) {
                    return false;
                }
                const struct section_64 *sections = (const struct section_64 *)(segment + 1);
                for (uint32_t s = 0; s < segment->nsects; s++) {
                    const struct section_64 *section = &sections[s];
                    if (strncmp(section->sectname, sectionName, sizeof(section->sectname)) == 0 &&
                        strncmp(section->segname, segmentName, sizeof(section->segname)) == 0) {
                        if (!haveBase) {
                            return false;
                        }
                        int64_t offset = (int64_t)section->addr - (int64_t)preferredBase;
                        if (offset < 0) {
                            return false;
                        }
                        out->offset = (uint64_t)offset;
                        out->size = section->size;
                        return true;
                    }
                }
            }
        }
        cursor += command->cmdsize;
    }
    return false;
}

// ---------- matchers ----------

// Throwing resume entry: releases the error from the async context, then
// returns the .error raw value through the shared epilogue.
static bool PWJMatchErrorCont(const PWJScanContext *ctx, uint64_t index, PWJErrorMatch *out) {
    if (PWJWord(ctx, index) != PWJ_ASYNC_TAG_ORR) {
        return false;
    }
    int rd, rn, imm;
    if (!PWJDecAddSubImm(PWJWord(ctx, index + 1), false, &rd, &rn, &imm) ||
        rd != 31 || rn != 31) {
        return false;
    }
    int rt, rt2;
    if (!PWJDecStp64(PWJWord(ctx, index + 2), &rt, &rt2, &rn, &imm) ||
        rt != 29 || rt2 != 30 || rn != 31) {
        return false;
    }
    if (!PWJDecStrUimm64(PWJWord(ctx, index + 3), &rt, &rn, &imm) ||
        rt != 22 || rn != 31) {
        return false;
    }
    if (!PWJDecAddSubImm(PWJWord(ctx, index + 4), true, &rd, &rn, &imm) ||
        rd != 29 || rn != 31) {
        return false;
    }

    // Body: ldr x0, [x22, #errSlot]; bl <release>; ldr x1, [x22, #8];
    //       mov w0, #errValue.
    int errorSlot = -1, releaseIndex = -1, returnContIndex = -1, resultIndex = -1;
    uint32_t errorValue = 0;
    for (uint64_t i = index + 5; i < index + 13; i++) {
        uint32_t w = PWJWord(ctx, i);
        int rti, rni, immi;
        if (PWJDecLdrUimm(w, true, &rti, &rni, &immi)) {
            if (rti == 0 && rni == 22 && errorSlot < 0) {
                errorSlot = immi;
                continue;
            }
            if (rti == 1 && rni == 22 && immi == 8 && returnContIndex < 0) {
                returnContIndex = (int)i;
                continue;
            }
        }
        bool isCall;
        int32_t disp;
        if (PWJDecBranch(w, &isCall, &disp) && isCall && releaseIndex < 0) {
            releaseIndex = (int)i;
            continue;
        }
        int opc, hw, imm16;
        bool is64;
        if (PWJDecMovImm(w, &opc, &is64, &hw, &imm16, &rd) &&
            opc == 2 && !is64 && hw == 0 && rd == 0 && resultIndex < 0) {
            errorValue = (uint32_t)imm16;
            resultIndex = (int)i;
            continue;
        }
    }
    if (errorSlot < 0 || releaseIndex < 0 || returnContIndex < 0 || resultIndex < 0) {
        return false;
    }

    // Fixed epilogue: ldp x29, x30, [sp, #a]; and x29, x29, #~tag;
    //                 add sp, sp, #b; br x1.
    uint64_t e = (uint64_t)resultIndex + 1;
    if (!PWJDecLdp64(PWJWord(ctx, e), &rt, &rt2, &rn, &imm) ||
        rt != 29 || rt2 != 30 || rn != 31) {
        return false;
    }
    if (PWJWord(ctx, e + 1) != PWJ_ASYNC_TAG_AND) {
        return false;
    }
    if (!PWJDecAddSubImm(PWJWord(ctx, e + 2), true, &rd, &rn, &imm) ||
        rd != 31 || rn != 31) {
        return false;
    }
    int brn;
    if (!PWJDecBr(PWJWord(ctx, e + 3), &brn) || brn != 1) {
        return false;
    }

    out->errorValue = errorValue;
    out->strict = (errorSlot == 0x30 && releaseIndex == (int)(index + 6) &&
                   returnContIndex == (int)(index + 7) && resultIndex == (int)(index + 8));
    return true;
}

// Normal resume entry of the premium loader: materializes the small string
// "premium", calls the entitlement lookup, nil-checks the result, calls
// isActive and returns the hasPremium/doesNotHavePremium raw values.
static bool PWJMatchSuccessCont(const PWJScanContext *ctx, uint64_t index, PWJSuccessMatch *out) {
    if (PWJWord(ctx, index) != PWJ_ASYNC_TAG_ORR) {
        return false;
    }

    // Find the movz/movk chain building the "premium" small-string word.
    uint64_t chainEnd = 0;
    bool strong = false;
    struct { uint16_t parts[4]; uint8_t seen; } chains[PWJ_CHAIN_SLOTS];
    memset(chains, 0, sizeof(chains));
    const uint64_t window = 0x40;
    for (uint64_t i = index + 1; i < index + window; i++) {
        int opc, hw, imm16, rd;
        bool is64;
        if (!PWJDecMovImm(PWJWord(ctx, i), &opc, &is64, &hw, &imm16, &rd)) {
            continue;
        }
        unsigned slot = (unsigned)(rd % PWJ_CHAIN_SLOTS);
        if (opc != 2 && opc != 3) {
            chains[slot].seen = 0;
            continue;
        }
        if (!is64) {
            continue;
        }
        chains[slot].parts[hw] = (uint16_t)imm16;
        chains[slot].seen |= (uint8_t)(1u << hw);
        if (chains[slot].seen != 0xFu) {
            continue;
        }
        uint64_t word = ((uint64_t)chains[slot].parts[0]) |
                        ((uint64_t)chains[slot].parts[1] << 16) |
                        ((uint64_t)chains[slot].parts[2] << 32) |
                        ((uint64_t)chains[slot].parts[3] << 48);
        chains[slot].seen = 0;
        if (word != PWJ_PREMIUM_WORD0) {
            continue;
        }
        chainEnd = i;
        for (uint64_t j = i + 1; j <= i + 4 && j < index + window; j++) {
            int opc2, hw2, imm162, rd2;
            bool is642;
            if (PWJDecMovImm(PWJWord(ctx, j), &opc2, &is642, &hw2, &imm162, &rd2) &&
                opc2 == 2 && is642 && hw2 == 3 &&
                ((uint64_t)imm162 << 48) == PWJ_PREMIUM_WORD1) {
                strong = true;
            }
        }
        break;
    }
    if (chainEnd == 0) {
        return false;
    }

    // First call after the string is the entitlement lookup.
    uint64_t lookupIndex = 0;
    int32_t lookupDisp = 0;
    for (uint64_t i = chainEnd + 1; i < chainEnd + 8; i++) {
        bool isCall;
        int32_t disp;
        if (PWJDecBranch(PWJWord(ctx, i), &isCall, &disp) && isCall) {
            lookupIndex = i;
            lookupDisp = disp;
            break;
        }
    }
    if (lookupIndex == 0) {
        return false;
    }

    // The lookup result is nil-checked before it is used.
    uint64_t condIndex = 0;
    for (uint64_t i = lookupIndex + 1; i < lookupIndex + 9; i++) {
        bool is64, nonZero;
        int rt, bit;
        int32_t disp;
        if (PWJDecCBZ(PWJWord(ctx, i), &is64, &nonZero, &rt, &disp) ||
            PWJDecTBZ(PWJWord(ctx, i), &bit, &nonZero, &rt, &disp)) {
            condIndex = i;
            break;
        }
    }
    if (condIndex == 0) {
        return false;
    }

    // Second call is the isActive getter.
    uint64_t activeIndex = 0;
    int32_t activeDisp = 0;
    for (uint64_t i = condIndex + 1; i < condIndex + 7; i++) {
        bool isCall;
        int32_t disp;
        if (PWJDecBranch(PWJWord(ctx, i), &isCall, &disp) && isCall) {
            activeIndex = i;
            activeDisp = disp;
            break;
        }
    }
    if (activeIndex == 0 || activeIndex == lookupIndex) {
        return false;
    }

    // Result selection: two movz w0, #value instructions, one per path of the
    // conditional branch testing the isActive result.
    uint64_t valueIndices[4];
    uint32_t valueWords[4];
    int valueCount = 0;
    uint64_t cond2Index = 0;
    int32_t cond2Disp = 0;
    for (uint64_t i = activeIndex + 1; i < activeIndex + 11; i++) {
        uint32_t w = PWJWord(ctx, i);
        int opc, hw, imm16, rd;
        bool is64;
        if (PWJDecMovImm(w, &opc, &is64, &hw, &imm16, &rd) &&
            opc == 2 && !is64 && hw == 0 && rd == 0 && valueCount < 4) {
            valueIndices[valueCount] = i;
            valueWords[valueCount] = (uint32_t)imm16;
            valueCount++;
            continue;
        }
        bool is64b, nonZero;
        int rt, bit;
        int32_t disp;
        if (cond2Index == 0 &&
            (PWJDecTBZ(w, &bit, &nonZero, &rt, &disp) || PWJDecCBZ(w, &is64b, &nonZero, &rt, &disp))) {
            cond2Index = i;
            cond2Disp = disp;
        }
    }
    if (valueCount < 2) {
        return false;
    }

    uint32_t hasValue = 0, doesValue = 0;
    bool branchResolved = false;
    if (cond2Index != 0 && cond2Index < activeIndex + 11) {
        uint64_t target = cond2Index + (uint64_t)(cond2Disp / 4);
        for (int v = 0; v < valueCount; v++) {
            if (valueIndices[v] == target) {
                doesValue = valueWords[v];
            } else if (hasValue == 0) {
                hasValue = valueWords[v];
            }
        }
        branchResolved = (doesValue != 0 && hasValue != 0 && doesValue != hasValue);
    }
    if (!branchResolved) {
        hasValue = valueWords[0];
        doesValue = valueWords[1];
    }
    if (hasValue > 7 || doesValue > 7 || hasValue == doesValue) {
        return false;
    }

    // Shared epilogue must be reachable: ldr x1, [x22, #8]; ... br x1.
    bool epilogue = false;
    for (uint64_t i = activeIndex; i < activeIndex + 14; i++) {
        int rti, rni, immi;
        if (PWJDecLdrUimm(PWJWord(ctx, i), true, &rti, &rni, &immi) &&
            rti == 1 && rni == 22 && immi == 8) {
            for (uint64_t j = i + 1; j < i + 8; j++) {
                int brn;
                if (PWJDecBr(PWJWord(ctx, j), &brn) && brn == 1) {
                    epilogue = true;
                    break;
                }
            }
            break;
        }
    }
    if (!epilogue) {
        return false;
    }

    int64_t lookupTarget = (int64_t)(lookupIndex * 4) + lookupDisp;
    int64_t activeTarget = (int64_t)(activeIndex * 4) + activeDisp;
    if (lookupTarget < 0 || lookupTarget >= (int64_t)ctx->textCount * 4 ||
        activeTarget < 0 || activeTarget >= (int64_t)ctx->textCount * 4 ||
        lookupTarget == activeTarget) {
        return false;
    }

    out->lookupOffset = lookupTarget;
    out->isActiveOffset = activeTarget;
    out->hasValue = hasValue;
    out->doesValue = doesValue;
    out->strong = strong;
    return true;
}

// ---------- top-level scan ----------

typedef struct {
    uint64_t successIndex; // __text word index
    uint64_t errorIndex;
    PWJSuccessMatch sm;
    PWJErrorMatch em;
    bool strong;
} PWJCandidate;

static void PWJAddUnique(uint64_t *indices, PWJErrorMatch *matches, int *count, uint64_t target,
                         const PWJErrorMatch *match) {
    for (int i = 0; i < *count; i++) {
        if (indices[i] == target) {
            return;
        }
    }
    if (*count >= PWJ_MAX_CANDIDATES) {
        return;
    }
    indices[*count] = target;
    matches[*count] = *match;
    (*count)++;
}

static void PWJAddUniqueSuccess(uint64_t *indices, PWJSuccessMatch *matches, int *count,
                                uint64_t target, const PWJSuccessMatch *match) {
    for (int i = 0; i < *count; i++) {
        if (indices[i] == target) {
            return;
        }
    }
    if (*count >= PWJ_MAX_CANDIDATES) {
        return;
    }
    indices[*count] = target;
    matches[*count] = *match;
    (*count)++;
}

bool PWJScanImageForPremiumFlow(uintptr_t base, PWJPremiumSites *outSites) {
    PWJSectionSpan textSpan, contSpan;
    if (!PWJFindSection(base, "__TEXT", "__text", &textSpan) ||
        !PWJFindSection(base, "__TEXT", "__swift_as_cont", &contSpan) ||
        contSpan.size < 8 || (contSpan.size % 4) != 0) {
        return false;
    }

    PWJScanContext ctx;
    ctx.text = (const uint32_t *)(base + textSpan.offset);
    ctx.textCount = textSpan.size / 4;
    if (ctx.text == NULL || ctx.textCount < 64) {
        return false;
    }

    const uint32_t *contWords = (const uint32_t *)(base + contSpan.offset);
    uint64_t contCount = contSpan.size / 4;
    if (contWords == NULL) {
        return false;
    }

    uint64_t successTargets[PWJ_MAX_CANDIDATES];
    PWJSuccessMatch successMatches[PWJ_MAX_CANDIDATES];
    int successCount = 0;
    uint64_t errorTargets[PWJ_MAX_CANDIDATES];
    PWJErrorMatch errorMatches[PWJ_MAX_CANDIDATES];
    int errorCount = 0;
    uint64_t lastTarget = 0;

    // Classify every async resume entry. Most entries fail on the first
    // instruction (async frame tag), so this stays cheap even with thousands
    // of continuations.
    for (uint64_t slot = 0; slot < contCount; slot++) {
        int32_t relative = (int32_t)contWords[slot];
        uint64_t target = contSpan.offset + slot * 4 + (uint64_t)(int64_t)relative;
        if (target == lastTarget) {
            continue; // skip adjacent duplicates
        }
        lastTarget = target;
        if (target < textSpan.offset || target >= textSpan.offset + textSpan.size) {
            continue;
        }
        if ((target - textSpan.offset) % 4 != 0) {
            continue;
        }
        uint64_t index = (target - textSpan.offset) / 4;

        PWJErrorMatch errorMatch;
        if (PWJMatchErrorCont(&ctx, index, &errorMatch)) {
            PWJAddUnique(errorTargets, errorMatches, &errorCount, target, &errorMatch);
        }

        PWJSuccessMatch successMatch;
        if (PWJMatchSuccessCont(&ctx, index, &successMatch)) {
            PWJAddUniqueSuccess(successTargets, successMatches, &successCount, target, &successMatch);
        }
    }

    // Correlate: success and error resume entries of the same async function
    // sit close together in __text.
    PWJCandidate candidates[PWJ_MAX_CANDIDATES];
    int candidateCount = 0;

    for (int s = 0; s < successCount; s++) {
        for (int e = 0; e < errorCount; e++) {
            uint64_t diff = errorTargets[e] > successTargets[s]
                ? errorTargets[e] - successTargets[s]
                : successTargets[s] - errorTargets[e];
            if (diff == 0 || diff > 0x200) {
                continue;
            }
            if (errorMatches[e].errorValue == successMatches[s].hasValue ||
                errorMatches[e].errorValue == successMatches[s].doesValue) {
                continue;
            }
            if (candidateCount >= PWJ_MAX_CANDIDATES) {
                break;
            }
            candidates[candidateCount].successIndex =
                (successTargets[s] - textSpan.offset) / 4;
            candidates[candidateCount].errorIndex = (errorTargets[e] - textSpan.offset) / 4;
            candidates[candidateCount].sm = successMatches[s];
            candidates[candidateCount].em = errorMatches[e];
            candidates[candidateCount].strong = successMatches[s].strong;
            candidateCount++;
        }
    }

    int strongCount = 0, strongIndex = -1;
    for (int i = 0; i < candidateCount; i++) {
        if (candidates[i].strong) {
            strongCount++;
            strongIndex = i;
        }
    }
    if (strongCount == 1) {
        outSites->lookupOffset = textSpan.offset + candidates[strongIndex].sm.lookupOffset;
        outSites->isActiveOffset = textSpan.offset + candidates[strongIndex].sm.isActiveOffset;
        outSites->errorContOffset = textSpan.offset + candidates[strongIndex].errorIndex * 4;
        outSites->successContOffset = textSpan.offset + candidates[strongIndex].successIndex * 4;
        outSites->hasPremiumValue = candidates[strongIndex].sm.hasValue;
        outSites->doesNotHaveValue = candidates[strongIndex].sm.doesValue;
        outSites->errorValue = candidates[strongIndex].em.errorValue;
        return true;
    }
    if (strongCount == 0 && candidateCount == 1) {
        outSites->lookupOffset = textSpan.offset + candidates[0].sm.lookupOffset;
        outSites->isActiveOffset = textSpan.offset + candidates[0].sm.isActiveOffset;
        outSites->errorContOffset = textSpan.offset + candidates[0].errorIndex * 4;
        outSites->successContOffset = textSpan.offset + candidates[0].successIndex * 4;
        outSites->hasPremiumValue = candidates[0].sm.hasValue;
        outSites->doesNotHaveValue = candidates[0].sm.doesValue;
        outSites->errorValue = candidates[0].em.errorValue;
        return true;
    }
    return false;
}
