// Host-side test harness for PWJScanner. Runs the exact scanner code that
// ships in the dylib against a Mach-O file on disk and (optionally) compares
// the result against known offsets:
//
//   host_scan <binary> [<lookupOff> <isActiveOff> <errorContOff> <hasV> <doesV> <errV>]
//
// Exits 0 on match, 1 on no-match/mismatch, 2 on usage/IO errors.

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "PWJScanner.h"

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <macho> [<lookupOff> <isActiveOff> <errorContOff> <hasV> <doesV> <errV>]\n", argv[0]);
        return 2;
    }

    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror("fopen");
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(f);
        return 2;
    }
    long size = ftell(f);
    if (size <= 0) {
        fprintf(stderr, "empty file\n");
        fclose(f);
        return 2;
    }
    rewind(f);
    uint8_t *buffer = malloc((size_t)size);
    if (buffer == NULL) {
        fprintf(stderr, "oom\n");
        fclose(f);
        return 2;
    }
    if (fread(buffer, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "short read\n");
        fclose(f);
        free(buffer);
        return 2;
    }
    fclose(f);

    PWJPremiumSites sites;
    memset(&sites, 0, sizeof(sites));
    if (!PWJScanImageForPremiumFlow((uintptr_t)buffer, &sites)) {
        printf("NO MATCH %s\n", argv[1]);
        free(buffer);
        return 1;
    }

    printf("MATCH %s: lookup=+0x%llx isActive=+0x%llx errorCont=+0x%llx successCont=+0x%llx has=%u does=%u err=%u\n",
           argv[1],
           (unsigned long long)sites.lookupOffset,
           (unsigned long long)sites.isActiveOffset,
           (unsigned long long)sites.errorContOffset,
           (unsigned long long)sites.successContOffset,
           sites.hasPremiumValue, sites.doesNotHaveValue, sites.errorValue);

    if (argc >= 8) {
        unsigned long long expectLookup = strtoull(argv[2], NULL, 16);
        unsigned long long expectActive = strtoull(argv[3], NULL, 16);
        unsigned long long expectError = strtoull(argv[4], NULL, 16);
        unsigned hasV = (unsigned)strtoul(argv[5], NULL, 0);
        unsigned doesV = (unsigned)strtoul(argv[6], NULL, 0);
        unsigned errV = (unsigned)strtoul(argv[7], NULL, 0);
        if (sites.lookupOffset != expectLookup ||
            sites.isActiveOffset != expectActive ||
            sites.errorContOffset != expectError ||
            sites.hasPremiumValue != hasV ||
            sites.doesNotHaveValue != doesV ||
            sites.errorValue != errV) {
            printf("MISMATCH vs expected lookup=+0x%llx isActive=+0x%llx errorCont=+0x%llx has=%u does=%u err=%u\n",
                   expectLookup, expectActive, expectError, hasV, doesV, errV);
            free(buffer);
            return 1;
        }
        printf("EXPECTED VALUES VERIFIED\n");
    }

    free(buffer);
    return 0;
}
