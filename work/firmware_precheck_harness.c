// Host-only model of ZF10 ABL firmware precheck at raw file VA 0x9b904.
// No target code is executed. See FIRMWARE_PRECHECK_HARNESS.md for deviations.
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer)
extern void __asan_poison_memory_region(void const volatile *address, size_t size);
extern void __asan_unpoison_memory_region(void const volatile *address, size_t size);
#endif

#define MODEL_ID UINT32_C(0x8550)
#define OEM_ID UINT32_C(0x29)
#define GUARD_MAPPING_SIZE (UINT64_C(1) << 32)

static uint32_t parse_u32(const char *text, const char *name) {
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 0);
    if (end == text || *end != '\0' || value > UINT32_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (uint32_t)value;
}

// Model [x20, wN, uxtw]: the uint32_t index is zero-extended before the
// 64-bit address addition. Integer address arithmetic avoids adding a large
// out-of-object offset in C pointer arithmetic before ASan gets the access.
__attribute__((noinline)) static uint32_t target_read32(
    const uint8_t *buffer, uint32_t length, uint32_t index, const char *name) {
    uint64_t address = (uint64_t)(uintptr_t)buffer + (uint64_t)index;
    int in_bounds = (uint64_t)index + UINT64_C(4) <= (uint64_t)length;
    printf("READ name=%s index=0x%08" PRIx32 " size=4 in_bounds=%d\n",
           name, index, in_bounds);
    fflush(stdout);
    uint32_t value;
    const void *source = (const void *)(uintptr_t)address;
    memcpy(&value, source, sizeof(value));
    return value;
}

// partition_type is an explicit test input in place of the target's global
// uint32_t selector at 0x2cbeec (loaded at 0x9b99c). derived_only is a
// test-only way to isolate the post-ELF loads; the real function has no such
// mode. Diagnostics and stack-guard instrumentation are modeled only where
// they affect attacker-input memory safety or the boolean return value.
__attribute__((noinline)) static int model_precheck(
    const uint8_t *buffer, uint32_t length, uint32_t partition_type,
    int derived_only) {
    if (!derived_only) {
        uint8_t header[16];
        printf("PROLOGUE index=0x00000000 size=16 in_bounds=%d\n",
               length >= 16);
        fflush(stdout);
        memcpy(header, buffer, sizeof(header));
        if (memcmp(header, "\x7f" "ELF", 4) != 0) {
            printf("RESULT return=0 reason=elf-magic\n");
            return 0;
        }
    } else {
        printf("ASSUME prologue-copy-and-ELF-check-succeeded\n");
    }

    // Exact 32-bit target operations at 0x9b998 and each switch arm.
    uint32_t page = (length - UINT32_C(1)) & UINT32_C(0xfffff000);
    uint32_t oem_index;
    uint32_t model_index;
    switch (partition_type) {
    case 1:
        oem_index = page | UINT32_C(0xc8);
        model_index = page | UINT32_C(0xcc);
        break;
    case 2:
        oem_index = page - UINT32_C(0x2e58);
        model_index = page - UINT32_C(0x2e54);
        break;
    case 3:
        oem_index = page - UINT32_C(0x1e58);
        model_index = page - UINT32_C(0x1e54);
        break;
    case 4:
        oem_index = page - UINT32_C(0x3e58);
        model_index = page - UINT32_C(0x3e54);
        break;
    case 5:
        oem_index = page - UINT32_C(0xf38);
        model_index = page - UINT32_C(0xf34);
        break;
    default:
        printf("DERIVED page=0x%08" PRIx32 " default-no-derived-reads\n", page);
        printf("RESULT return=0 reason=partition-default\n");
        return 0;
    }

    printf("DERIVED page=0x%08" PRIx32 " oem_index=0x%08" PRIx32
           " model_index=0x%08" PRIx32 "\n", page, oem_index, model_index);
    fflush(stdout);

    // Target load order: OEM at 0x9ba2c, then model at 0x9ba30.
    uint32_t oem = target_read32(buffer, length, oem_index, "oem");
    uint32_t model = target_read32(buffer, length, model_index, "model");
    int result = oem == OEM_ID && model == MODEL_ID;
    printf("RESULT return=%d oem=0x%08" PRIx32 " model=0x%08" PRIx32 "\n",
           result, oem, model);
    return result;
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr,
                "usage: %s full|derived TYPE LENGTH elf|bad match|zero\n",
                argv[0]);
        return 2;
    }
    int derived_only;
    if (strcmp(argv[1], "full") == 0) {
        derived_only = 0;
    } else if (strcmp(argv[1], "derived") == 0) {
        derived_only = 1;
    } else {
        fprintf(stderr, "invalid mode: %s\n", argv[1]);
        return 2;
    }
    uint32_t type = parse_u32(argv[2], "partition type");
    uint32_t length = parse_u32(argv[3], "length");
    int shape_elf = strcmp(argv[4], "elf") == 0;
    if (!shape_elf && strcmp(argv[4], "bad") != 0) {
        fprintf(stderr, "invalid ELF shape: %s\n", argv[4]);
        return 2;
    }
    int seed_match = strcmp(argv[5], "match") == 0;
    if (!seed_match && strcmp(argv[5], "zero") != 0) {
        fprintf(stderr, "invalid seed mode: %s\n", argv[5]);
        return 2;
    }

    // Reserve the entire uint32_t index range with PROT_NONE. This is a 4 GiB
    // virtual-address reservation, not a 4 GiB physical allocation. Commit only
    // pages containing the declared input (the test suite stays at 32 KiB or
    // less), then (under ASan) poison the partial-page tail below. This prevents
    // a wrapped index from landing in unrelated valid host memory, which ASan
    // alone cannot attribute to this input object.
    // Length zero has no addressable logical bytes; one page is committed only
    // so setup has a real pointer before the entire logical tail is poisoned.
    size_t allocation = length == 0 ? 1 : (size_t)length;
    long page_size_long = sysconf(_SC_PAGESIZE);
    if (page_size_long <= 0) {
        perror("sysconf");
        return 2;
    }
    size_t page_size = (size_t)page_size_long;
    size_t committed = (allocation + page_size - 1) & ~(page_size - 1);
    if ((uint64_t)committed > GUARD_MAPPING_SIZE) {
        fprintf(stderr, "input too large for guard mapping\n");
        return 2;
    }
    uint8_t *buffer = mmap(NULL, (size_t)GUARD_MAPPING_SIZE, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buffer == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    if (mprotect(buffer, committed, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect");
        munmap(buffer, (size_t)GUARD_MAPPING_SIZE);
        return 2;
    }
    memset(buffer, 0, allocation);
    printf("CASE mode=%s type=%" PRIu32 " length=0x%08" PRIx32
           " allocation=0x%zx committed=0x%zx guard=0x%llx shape=%s seed=%s\n",
           derived_only ? "derived" : "full", type, length, allocation,
           committed, (unsigned long long)GUARD_MAPPING_SIZE,
           shape_elf ? "elf" : "bad", seed_match ? "match" : "zero");

    static const uint8_t magic[4] = {0x7f, 'E', 'L', 'F'};
    if (shape_elf) {
        size_t present = length < 4 ? length : 4;
        if (present != 0) {
            memcpy(buffer, magic, present);
        }
    }

    // Seed only bytes that are actually inside the declared input. This prepares
    // successful control cases without performing an out-of-bounds setup write.
    if (seed_match && length >= 16 && type >= 1 && type <= 5) {
        uint32_t page = (length - UINT32_C(1)) & UINT32_C(0xfffff000);
        uint32_t oem_index = 0, model_index = 0;
        switch (type) {
        case 1: oem_index = page | 0xc8; model_index = page | 0xcc; break;
        case 2: oem_index = page - 0x2e58; model_index = page - 0x2e54; break;
        case 3: oem_index = page - 0x1e58; model_index = page - 0x1e54; break;
        case 4: oem_index = page - 0x3e58; model_index = page - 0x3e54; break;
        case 5: oem_index = page - 0xf38; model_index = page - 0xf34; break;
        }
        if ((uint64_t)oem_index + 4 <= length &&
            (uint64_t)model_index + 4 <= length) {
            memcpy(buffer + oem_index, &(uint32_t){OEM_ID}, 4);
            memcpy(buffer + model_index, &(uint32_t){MODEL_ID}, 4);
        }
    }
#if __has_feature(address_sanitizer)
    if (committed > (size_t)length) {
        __asan_poison_memory_region(buffer + length, committed - (size_t)length);
    }
#endif
    fflush(stdout);

    int result = model_precheck(buffer, length, type, derived_only);
    (void)result; // The printed RESULT is the modeled return value.
#if __has_feature(address_sanitizer)
    __asan_unpoison_memory_region(buffer, committed);
#endif
    munmap(buffer, (size_t)GUARD_MAPPING_SIZE);
    return 0;
}
