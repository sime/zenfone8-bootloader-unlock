/*
 * Instruction-faithful host model of target 0x26a0..0x26b4.
 *
 * The converter intentionally takes no destination capacity.  The normal
 * matrix uses a padded allocation so ASan/UBSan can check the model itself
 * while it observes intra-frame canary and saved-slot changes.  "exact" mode
 * allocates exactly frame_size bytes and is used for the ordinary-maximum
 * tests; the asus-lock maximum is expected to be rejected by ASan.
 *
 * This is not target firmware and does not model a device crash, a RET to a
 * controlled PC, an unlock transition, persistence, or authorization.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "model_layouts.h"

#define GUARD_VALUE UINT64_C(0x00000000c0c0c0c0)
#define INITIAL_LR UINT64_C(0x1122334455667788)
#define FILL_BYTE 0xa5

typedef enum {
    EPILOGUE_RESTORES_LR,
    EPILOGUE_CANARY_FAILURE_BEFORE_LR_LOAD
} EpilogueResult;

typedef struct {
    EpilogueResult result;
    uint64_t restored_lr;
    int saved_lr_load_executed;
} EpilogueObservation;

static void fail(const char *message, const ModelLayout *layout, size_t n) {
    fprintf(stderr, "FAIL: %s (layout=%s, n=%zu)\n", message, layout->key, n);
    exit(2);
}

static uint64_t load_u64(const unsigned char *bytes) {
    uint64_t value;
    memcpy(&value, bytes, sizeof(value));
    return value;
}

static void store_u64(unsigned char *bytes, uint64_t value) {
    memcpy(bytes, &value, sizeof(value));
}

/* STRH is little-endian on the target; explicit byte stores avoid host
 * alignment and endianness assumptions and mirror its two emitted bytes. */
static void store_u16le(unsigned char *destination, uint16_t value) {
    destination[0] = (unsigned char)(value & 0xffU);
    destination[1] = (unsigned char)(value >> 8);
}

static unsigned char *target_0x25d8_loop(unsigned char *destination,
                                         const unsigned char *source) {
    size_t x8 = 0;
    for (;;) {
        uint16_t w9 = source[x8];                 /* LDRB at 0x26a0 */
        if (w9 == 0) {                            /* CBZ at 0x26a4 */
            break;
        }
        store_u16le(destination + 2 * x8, w9);    /* STRH at 0x26a8 */
        ++x8;                                     /* ADD at 0x26ac */
    }
    store_u16le(destination + 2 * x8, 0);          /* STRH at 0x26b4 */
    return destination;
}

static EpilogueObservation observed_epilogue(const unsigned char *frame,
                                              const ModelLayout *layout) {
    EpilogueObservation observation = {
        EPILOGUE_CANARY_FAILURE_BEFORE_LR_LOAD, INITIAL_LR, 0
    };
    const uint64_t saved_canary = load_u64(frame + layout->canary);
    if (saved_canary != GUARD_VALUE) {
        return observation; /* Target calls 0x119c before its saved-LR LDR/LDP. */
    }
    observation.result = EPILOGUE_RESTORES_LR;
    observation.saved_lr_load_executed = 1;
    observation.restored_lr = load_u64(frame + layout->lr);
    return observation;
}

/* Deterministic printable non-NUL ASCII.  The helper stops only on zero. */
static unsigned char source_byte(size_t index) {
    return (unsigned char)(0x21U + (index * 17U) % 90U);
}

static void initialize_frame(unsigned char *frame, size_t allocation_size,
                             const ModelLayout *layout) {
    memset(frame, FILL_BYTE, allocation_size);
    if (layout->canary + sizeof(uint64_t) > allocation_size ||
        layout->lr + sizeof(uint64_t) > allocation_size) {
        fail("invalid generated layout", layout, 0);
    }
    store_u64(frame + layout->canary, GUARD_VALUE);
    store_u64(frame + layout->lr, INITIAL_LR);
}

static unsigned char *make_source(size_t n) {
    unsigned char *source = malloc(n + 1);
    if (source == NULL) {
        fprintf(stderr, "allocation failure\n");
        exit(2);
    }
    for (size_t i = 0; i < n; ++i) {
        source[i] = source_byte(i);
    }
    source[n] = 0;
    return source;
}

static int is_dispatch_maximum(const ModelLayout *layout, size_t n) {
    for (size_t i = 0; i < layout->maximum_suffix_count; ++i) {
        if (layout->maximum_suffixes[i] == n) {
            return 1;
        }
    }
    return 0;
}

static int is_dispatch_reachable(const ModelLayout *layout, size_t n) {
    for (size_t i = 0; i < layout->maximum_suffix_count; ++i) {
        if (n <= layout->maximum_suffixes[i]) {
            return 1;
        }
    }
    return 0;
}

static void verify_case(const ModelLayout *layout, size_t n,
                        size_t allocation_size, int exact_allocation) {
    unsigned char *frame = malloc(allocation_size);
    unsigned char *before = malloc(allocation_size);
    unsigned char *source = make_source(n);
    if (frame == NULL || before == NULL) {
        fprintf(stderr, "allocation failure\n");
        exit(2);
    }
    initialize_frame(frame, allocation_size, layout);
    memcpy(before, frame, allocation_size);

    const size_t output_bytes = 2 * n + 2;
    const size_t output_end = layout->dest + output_bytes;
    if (!exact_allocation && output_end > allocation_size) {
        fail("test allocation is too small", layout, n);
    }

    (void)target_0x25d8_loop(frame + layout->dest, source);

    /* Every converted character is a low nonzero byte followed by zero. */
    for (size_t i = 0; i < n; ++i) {
        if (frame[layout->dest + 2 * i] != source_byte(i) ||
            frame[layout->dest + 2 * i + 1] != 0) {
            free(source);
            free(before);
            free(frame);
            fail("converted character mismatch", layout, n);
        }
    }
    if (frame[layout->dest + 2 * n] != 0 ||
        frame[layout->dest + 2 * n + 1] != 0) {
        fail("missing UTF-16 terminator", layout, n);
    }

    /* Nothing outside the exact 2*n+2-byte output interval may change. */
    for (size_t i = 0; i < allocation_size; ++i) {
        const int in_output = i >= layout->dest && i < output_end;
        if (!in_output && frame[i] != before[i]) {
            fail("write outside expected output interval", layout, n);
        }
    }

    const uint64_t canary = load_u64(frame + layout->canary);
    const uint64_t saved_lr = load_u64(frame + layout->lr);
    const int canary_touched = n >= layout->canary_first_touch;
    const int lr_touched = n >= layout->lr_first_touch;
    const int lr_full = n >= layout->lr_fully_overwritten;
    if ((canary == GUARD_VALUE) == canary_touched) {
        fail("canary boundary/guard mismatch", layout, n);
    }
    if ((saved_lr == INITIAL_LR) == lr_touched) {
        fail("saved-LR boundary mismatch", layout, n);
    }

    if (lr_full) {
        uint64_t constrained = 0;
        for (size_t byte = 0; byte < 8; ++byte) {
            uint64_t value = 0;
            if ((byte & 1U) == 0) {
                value = source_byte(layout->lr_first_touch + byte / 2);
                if (value == 0) {
                    fail("unexpected NUL in constrained LR", layout, n);
                }
            }
            constrained |= value << (8 * byte);
        }
        if (saved_lr != constrained) {
            fail("UTF-16-constrained LR value mismatch", layout, n);
        }
        for (size_t byte = 1; byte < 8; byte += 2) {
            if (frame[layout->lr + byte] != 0) {
                fail("nonzero odd byte in converted LR", layout, n);
            }
        }
    }

    const EpilogueObservation epilogue = observed_epilogue(frame, layout);
    if (canary_touched) {
        if (epilogue.result != EPILOGUE_CANARY_FAILURE_BEFORE_LR_LOAD ||
            epilogue.saved_lr_load_executed) {
            fail("saved LR was loaded after a canary mismatch", layout, n);
        }
    } else if (epilogue.result != EPILOGUE_RESTORES_LR ||
               !epilogue.saved_lr_load_executed ||
               epilogue.restored_lr != INITIAL_LR) {
        fail("unchanged-canary epilogue mismatch", layout, n);
    }

    printf("%s n=%zu dispatch=%s maximum=%s output=%zu canary=0x%016" PRIx64
           " lr=0x%016" PRIx64 " lr_full=%s epilogue=%s allocation=%s\n",
           layout->key, n,
           is_dispatch_reachable(layout, n) ? "reachable" : "synthetic",
           is_dispatch_maximum(layout, n) ? "yes" : "no",
           output_bytes, canary, saved_lr, lr_full ? "yes" : "no",
           epilogue.result == EPILOGUE_RESTORES_LR
               ? "saved-LR-load-eligible" : "0x119c-before-saved-LR-load",
           exact_allocation ? "exact" : "padded");

    free(source);
    free(before);
    free(frame);
}

static const ModelLayout *find_layout(const char *key) {
    for (size_t i = 0; i < MODEL_LAYOUT_COUNT; ++i) {
        if (strcmp(model_layouts[i].key, key) == 0) {
            return &model_layouts[i];
        }
    }
    return NULL;
}

static size_t parse_size(const char *text) {
    char *end = NULL;
    const unsigned long long value = strtoull(text, &end, 0);
    if (end == text || *end != '\0') {
        fprintf(stderr, "invalid decimal/0x size: %s\n", text);
        exit(2);
    }
    return (size_t)value;
}

static int run_matrix(void) {
    for (size_t i = 0; i < MODEL_LAYOUT_COUNT; ++i) {
        const ModelLayout *layout = &model_layouts[i];
        size_t maximum = 0;
        for (size_t j = 0; j < layout->maximum_suffix_count; ++j) {
            if (layout->maximum_suffixes[j] > maximum) {
                maximum = layout->maximum_suffixes[j];
            }
        }

        /* Same boundary set as common.py: maxima, canary/LR thresholds, and
         * the synthetic four-character full-LR case. */
        size_t values[16];
        size_t count = 0;
        const size_t candidates[] = {
            0, 1, maximum ? maximum - 1 : 0, maximum,
            layout->canary_first_touch - 1,
            layout->canary_first_touch,
            layout->canary_first_touch + 1,
            layout->lr_first_touch - 1,
            layout->lr_first_touch,
            layout->lr_first_touch + 1,
            layout->lr_fully_overwritten
        };
        for (size_t j = 0; j < sizeof(candidates) / sizeof(candidates[0]); ++j) {
            int duplicate = 0;
            for (size_t k = 0; k < count; ++k) {
                if (values[k] == candidates[j]) {
                    duplicate = 1;
                }
            }
            if (!duplicate) {
                values[count++] = candidates[j];
            }
        }
        if (layout->maximum_suffix_count == 2) {
            int duplicate = 0;
            for (size_t k = 0; k < count; ++k) {
                if (values[k] == layout->maximum_suffixes[0]) {
                    duplicate = 1;
                }
            }
            if (!duplicate) {
                values[count++] = layout->maximum_suffixes[0];
            }
        }

        const size_t allocation_size = layout->frame_size +
                                       2 * layout->lr_fully_overwritten + 64;
        for (size_t j = 0; j < count; ++j) {
            verify_case(layout, values[j], allocation_size, 0);
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "matrix") == 0) {
        return run_matrix();
    }
    if (argc == 4 && strcmp(argv[1], "exact") == 0) {
        const ModelLayout *layout = find_layout(argv[2]);
        if (layout == NULL) {
            fprintf(stderr, "unknown layout: %s\n", argv[2]);
            return 2;
        }
        verify_case(layout, parse_size(argv[3]), layout->frame_size, 1);
        return 0;
    }
    fprintf(stderr,
            "usage: %s matrix | %s exact LAYOUT N\n"
            "  matrix: padded observation, checked with ASan+UBSan or UBSan\n"
            "  exact:  allocate exactly frame_size; use for maximum-input ASan tests\n",
            argv[0], argv[0]);
    return 2;
}
