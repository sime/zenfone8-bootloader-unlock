// Host-only safety model for the ZF10 .52 sparse/GPT audit.
//
// This is not firmware and is not a proof of target-code memory safety.  It
// independently implements the arithmetic reviewed in sparse worker 0x9a6c8,
// GPT header parser 0x43c80, and the entry-fixup slice of repair 0x447f0.
// unicorn_audit.py executes the corresponding target instructions separately.
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define REPAIR_RESERVATION (UINT64_C(0x100200000))

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static void put32(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

// A byte-wise store below mirrors the actual STRB sequence; no packed store.
static uint32_t crc32_reference(const uint8_t *data, size_t size) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (UINT32_C(0xedb88320) & (0u - (crc & 1u)));
    }
    return ~crc;
}

static uint64_t parse_u64(const char *s) {
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || end == s || *end) {
        fprintf(stderr, "invalid integer: %s\n", s);
        exit(2);
    }
    return (uint64_t)v;
}

static uint8_t *read_file(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    if (fseek(f, 0, SEEK_END) || ftell(f) < 0) { perror("ftell"); exit(2); }
    long n = ftell(f);
    rewind(f);
    uint8_t *p = malloc(n ? (size_t)n : 1);
    if (!p) { perror("malloc"); exit(2); }
    if (n && fread(p, 1, (size_t)n, f) != (size_t)n) {
        perror("fread"); exit(2);
    }
    fclose(f);
    *size = (size_t)n;
    return p;
}

typedef struct {
    uint64_t partition_bytes;
    uint64_t io_block;
    unsigned backend_fail_after;
    unsigned write_count;
    uint64_t source_bytes_read;
    uint64_t ram_bytes_written;
} Effects;

static const char *write_attempt(Effects *fx, uint64_t lba,
                                 const uint8_t *source, uint64_t size) {
    unsigned n = fx->write_count++;
    if (n < 12) {
        printf("WRITE_ATTEMPT ordinal=%u lba=0x%" PRIx64
               " size=0x%" PRIx64 " source=%p mock=attempt-only\n",
               n, lba, size, (const void *)source);
    }
    if (fx->backend_fail_after != UINT32_MAX &&
        n >= fx->backend_fail_after) return "mock-write-error";
    return NULL;
}

// Model the worker's little-endian field reads, source/cursor transitions and
// partition arithmetic.  Recognition of sparse magic belongs to its callers;
// 0x9a6c8 itself does not inspect the magic field.
static const char *model_sparse(const uint8_t *image, size_t size,
                                Effects *fx, uint32_t *entry_size_out) {
    if (size < 28) return "short-image";
    uint16_t file_header_sz = get16(image + 8);
    uint16_t chunk_header_sz = get16(image + 10);
    uint32_t block_sz = get32(image + 12);
    uint32_t total_blks = get32(image + 16);
    uint32_t total_chunks = get32(image + 20);
    if (entry_size_out) *entry_size_out = block_sz;
    if ((uint64_t)total_blks * block_sz > fx->partition_bytes)
        return "partition-size";
    if (file_header_sz != 28) return "header-size";
    if (block_sz == 0) return "block-size";
    if (block_sz % fx->io_block != 0) return "block-alignment";

    size_t cursor = 28;
    uint32_t output_block = 0;
    for (uint32_t chunk_index = 0; chunk_index < total_chunks; ++chunk_index) {
        if ((uint64_t)output_block * block_sz >= fx->partition_bytes)
            return "partition-cursor";
        if (size - cursor < 12) return "short-chunk-header";
        const uint8_t *chunk = image + cursor;
        uint16_t type = get16(chunk);
        uint32_t chunk_blks = get32(chunk + 4);
        uint32_t chunk_total = get32(chunk + 8);
        uint64_t chunk_data = (uint64_t)chunk_blks * block_sz;
        if (chunk_header_sz != 12) return "chunk-header-size";
        uint64_t end_block_bytes =
            ((uint64_t)output_block + chunk_blks) * block_sz;
        if (end_block_bytes > fx->partition_bytes)
            return "chunk-out-of-partition";
        if (type != 0xcac1 && type != 0xcac2 &&
            type != 0xcac3 && type != 0xcac4) return "unknown-chunk";
        size_t next = cursor + 12;
        if (type == 0xcac1) {
            if (chunk_data + 12 != chunk_total) return "raw-chunk-size";
            if (chunk_data > SIZE_MAX - next) return "source-overflow";
            if (chunk_data > size - next) return "raw-truncated";
            const char *err = write_attempt(
                fx, output_block * (block_sz / fx->io_block),
                image + next, chunk_data);
            if (err) return err;
            fx->source_bytes_read += chunk_data;
            if (UINT32_MAX - output_block < chunk_blks)
                return "block-counter-overflow";
            output_block += chunk_blks;
            cursor = next + (size_t)chunk_data;
        } else if (type == 0xcac2) {
            if (chunk_total != 16) return "fill-chunk-size";
            if (size - next < 4) return "fill-truncated";
            uint32_t value = get32(image + next);
            fx->source_bytes_read += 4;
            // The target allocates exactly block_sz after checking the chunk's
            // partition contribution.  The same bound limits this allocation.
            uint8_t *fill = malloc(block_sz);
            if (!fill) return "allocation-failed";
            for (uint64_t i = 0; i < ((uint64_t)block_sz >> 2); ++i)
                put32(fill + i * 4, value);
            fx->ram_bytes_written += (uint64_t)(block_sz & ~UINT32_C(3));
            for (uint32_t block = 0; block < chunk_blks; ++block) {
                uint64_t current = (uint64_t)output_block + block;
                uint64_t bounded = (current + 1) * block_sz;
                if (bounded > fx->partition_bytes) {
                    free(fill);
                    return "fill-out-of-partition";
                }
                uint64_t lba = current * (block_sz / fx->io_block);
                const char *err = write_attempt(fx, lba, fill, block_sz);
                if (err) { free(fill); return err; }
            }
            free(fill);
            if (UINT32_MAX - output_block < chunk_blks)
                return "block-counter-overflow";
            output_block += chunk_blks;
            cursor = next + 4;
        } else if (type == 0xcac3 || type == 0xcac4) {
            // 0x9af30 (DONT_CARE) tests neither total_sz nor source padding.
            // It leaves x23 at the first byte after this 12-byte header.
            // 0x9af4c (CRC32) alone requires total_sz == 12 and advances the
            // source cursor.  Its ADD at 0x9af74 uses w24, uxtw: only the low
            // 32 bits of the 64-bit chunk_data product advance the cursor.
            if (type == 0xcac4 && chunk_total != 12)
                return "crc-chunk-size";
            if (UINT32_MAX - output_block < chunk_blks)
                return "block-counter-overflow";
            output_block += chunk_blks;
            cursor = next;
            if (type == 0xcac4) {
                if (chunk_data > SIZE_MAX - next) return "source-overflow";
                uint32_t advance = (uint32_t)chunk_data;
                if (advance > size - next) return "crc-truncated";
                cursor = next + advance;
            }
        } else {
            return "unknown-chunk";
        }
    }
    if (output_block != total_blks) return "total-blocks-mismatch";
    return "ok";
}

// Standard CRC32 comparison at 0x43c80.  The caller supplies the same header
// shape used by the target; unlike a fuzz driver, this routine always performs
// its explicit bounds checks before touching a field.
static const char *model_gpt_header(const uint8_t *header, size_t size,
                                    uint64_t partition_bytes,
                                    uint32_t media_block,
                                    int repair_enabled) {
    if (size < 92) return "short-header";
    if (get32(header) != UINT32_C(0x20494645) ||
        get32(header + 4) != UINT32_C(0x54524150)) return "magic";
    uint32_t header_size = get32(header + 12);
    if (header_size < 92) return "header-size-small";
    if (header_size > media_block || header_size > size)
        return "header-size-large";
    uint32_t expected_crc = get32(header + 16);
    uint8_t *copy = malloc(header_size);
    if (!copy) return "allocation-failed";
    memcpy(copy, header, header_size);
    memset(copy + 16, 0, 4);
    uint32_t actual_crc = crc32_reference(copy, header_size);
    free(copy);
    if (actual_crc != expected_crc) return "crc";
    uint64_t current_lba = get64(header + 40);
    uint64_t backup_lba = get64(header + 48);
    uint64_t partition_lbas = partition_bytes / media_block;
    if (current_lba > partition_lbas) return "current-lba";
    if (backup_lba > partition_lbas) return "backup-lba";
    if (get32(header + 24) != 1 && !repair_enabled) return "revision";
    if (get32(header + 84) != 128) return "entry-size";
    if (get32(header + 80) > 0x4000 / 128) return "entry-count";
    return "ok";
}

static int run_sparse(int argc, char **argv) {
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "usage: %s sparse FILE PARTITION_BYTES IO_BLOCK [FAIL_AFTER]\n", argv[0]);
        return 2;
    }
    size_t size = 0;
    uint8_t *image = read_file(argv[2], &size);
    Effects fx = {parse_u64(argv[3]), parse_u64(argv[4]), UINT32_MAX, 0, 0, 0};
    if (argc == 6) fx.backend_fail_after = (unsigned)parse_u64(argv[5]);
    if (!fx.io_block) return 2;
    uint32_t block_size = 0;
    const char *reason = model_sparse(image, size, &fx, &block_size);
    printf("RESULT kind=sparse accepted=%d reason=%s writes=%u source_read=%" PRIu64
           " ram_written=%" PRIu64 " persistent=untested\n",
           strcmp(reason, "ok") == 0, reason, fx.write_count,
           fx.source_bytes_read, fx.ram_bytes_written);
    free(image);
    return 0;
}

static int run_gpt_header(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s gpt-header FILE PARTITION_BYTES IO_BLOCK REPAIR_ENABLED\n", argv[0]);
        return 2;
    }
    size_t size = 0;
    uint8_t *image = read_file(argv[2], &size);
    uint64_t partition = parse_u64(argv[3]);
    uint32_t block = (uint32_t)parse_u64(argv[4]);
    int repair = (int)parse_u64(argv[5]);
    if (!block) return 2;
    const char *reason = model_gpt_header(image, size, partition, block, repair);
    printf("RESULT kind=gpt_header accepted=%d reason=%s entry_count=%u entry_size=%u"
           " persistent=not-applicable\n", strcmp(reason, "ok") == 0, reason,
           size >= 84 ? get32(image + 80) : 0,
           size >= 88 ? get32(image + 84) : 0);
    free(image);
    return 0;
}

// Commit just the modeled allocation inside a large PROT_NONE interval.  This
// makes the zero-extended near-4-GiB bad addresses deterministic rather than
// letting them alias unrelated valid host mappings.  It reserves virtual
// address range only; it does not allocate 4 GiB of physical memory.
static uint8_t *guarded_image(const uint8_t *input, size_t size) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) { perror("sysconf"); exit(2); }
    size_t page = (size_t)ps;
    size_t commit = (size + page - 1) & ~(page - 1);
    if (commit == 0) commit = page;
    uint8_t *p = mmap(NULL, (size_t)REPAIR_RESERVATION, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("repair mmap"); exit(2); }
    if (mprotect(p, commit, PROT_READ | PROT_WRITE)) {
        perror("repair mprotect"); exit(2);
    }
    memcpy(p, input, size);
    printf("GUARD base=%p allocation=0x%zx committed=0x%zx reservation=0x%llx\n",
           p, size, commit, (unsigned long long)REPAIR_RESERVATION);
    return p;
}

__attribute__((noinline)) static int model_repair_byte(uintptr_t address,
                                                        uint64_t delta,
                                                        uint8_t value,
                                                        uint64_t image_size,
                                                        unsigned ordinal,
                                                        int unsafe) {
    int in_bounds = delta < image_size;
    printf("RAM_WRITE ordinal=%u address=%p delta=0x%" PRIx64
           " value=0x%02x in_bounds=%d action=%s\n", ordinal,
           (void *)address, delta, value, in_bounds,
           in_bounds || unsafe ? "store" : "guard-skip");
    fflush(stdout);
    if (in_bounds || unsafe) {
        *(volatile uint8_t *)address = value;
        return 1;
    }
    return 0;
}

static int run_gpt_repair(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s gpt-repair FILE PARTITION_BYTES IO_BLOCK safe|unsafe\n", argv[0]);
        return 2;
    }
    size_t size = 0;
    uint8_t *file_image = read_file(argv[2], &size);
    uint64_t partition_bytes = parse_u64(argv[3]);
    uint32_t block = (uint32_t)parse_u64(argv[4]);
    int unsafe = strcmp(argv[5], "unsafe") == 0;
    if (!block || size < 2 * (size_t)block + 128) return 2;
    const char *valid = model_gpt_header(file_image + block,
                                         size - block, partition_bytes, block, 1);
    if (strcmp(valid, "ok")) {
        fprintf(stderr, "repair input has invalid primary header: %s\n", valid);
        return 2;
    }
    uint8_t *image = guarded_image(file_image, size);
    free(file_image);
    uint32_t count = get32(image + block + 80);
    uint32_t product = count * 128u;
    // 0x3d4f4..0x3d50c selects the larger represented form in the target only
    // when the nonzero product occupies at least 0x4000 bytes; otherwise 0x4000.
    uint32_t entry_span = (product >> 14) ? product : 0x4000;
    uint32_t entries_per_device = 0x4500u / block + 1u;
    uint64_t partition_lbas = partition_bytes / block;
    uint64_t repaired_lba = partition_lbas - ((uint64_t)entries_per_device + 1);
    uint8_t *entries = image + 2 * (size_t)block;
    uint32_t index = 0;
    while (index < count) {
        const uint8_t *entry = entries + (uint64_t)index * 128;
        if (get64(entry) != 0 || get64(entry + 8) != 0) ++index;
        else break;
    }
    uint32_t bad_offset = index * 128u - 88u;
    printf("REPAIR count=%u stop_index=%u offset=0x%08x span=0x%08x"
           " lba=0x%016" PRIx64 " initial_bytes=%02x%02x%02x%02x\n",
           count, index, bad_offset, entry_span, repaired_lba,
           entries[0], entries[1], entries[2], entries[3]);
    uint64_t entry_base = (uint64_t)(uintptr_t)entries;
    unsigned ordinal = 0;
    unsigned committed_stores = 0;
    for (unsigned array = 0; array < 2; ++array) {
        uint64_t delta_from_entries = (uint64_t)bad_offset +
                                      (array ? entry_span : 0);
        uint64_t delta = 2 * (uint64_t)block + delta_from_entries;
        uintptr_t address = (uintptr_t)(entry_base + delta_from_entries);
        for (unsigned byte = 0; byte < 8; ++byte) {
            committed_stores += model_repair_byte(
                address + byte, delta + byte,
                (uint8_t)(repaired_lba >> (byte * 8)),
                size, ordinal++, unsafe);
        }
    }
    printf("RESULT kind=gpt_repair accepted=1 reason=%s store_ops=%u"
           " committed_stores=%u oob=%d pc_control=not-demonstrated persistent=untested\n",
           index == 0 ? "zero-index-underflow" : "within-entry-array",
           ordinal, committed_stores, index == 0);
    munmap(image, (size_t)REPAIR_RESERVATION);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s sparse|gpt-header|gpt-repair ...\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "sparse")) return run_sparse(argc, argv);
    if (!strcmp(argv[1], "gpt-header")) return run_gpt_header(argc, argv);
    if (!strcmp(argv[1], "gpt-repair")) return run_gpt_repair(argc, argv);
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
