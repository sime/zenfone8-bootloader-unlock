/*
 * Host-only macOS 26.4+ ASan initialization workaround.
 *
 * Adapted from oven-sh/bun scripts/build/shims/asan-dyld-shim.c at
 * commit 95ef986b053aa894bf2bbfd64c4708060bd41f13.
 * Upstream runtime fix: https://github.com/llvm/llvm-project/pull/188913
 * Deadlock report: https://github.com/llvm/llvm-project/issues/200447
 *
 * This is not linked into or applied to target firmware.  It interposes the
 * allocating macOS dyld iterator so older ASan runtimes can finish startup.
 */
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <string.h>
#include <uuid/uuid.h>

extern const void *_dyld_get_shared_cache_range(size_t *length);

struct dyld_shared_cache_dylib_text_info {
    uint64_t version;
    uint64_t loadAddressUnslid;
    uint64_t textSegmentSize;
    uuid_t dylibUuid;
    const char *path;
    uint64_t textSegmentOffset;
};
typedef void (^dsc_callback)(const struct dyld_shared_cache_dylib_text_info *);

extern int dyld_shared_cache_iterate_text(const uuid_t, dsc_callback);

static int shim_iterate(const uuid_t uuid, dsc_callback cb) {
    typedef const struct mach_header *(*get_hdr_fn)(void);
    get_hdr_fn get_hdr = (get_hdr_fn)dlsym(RTLD_DEFAULT, "_dyld_get_dyld_header");
    const struct mach_header *hdr = get_hdr ? get_hdr() : NULL;
    size_t len;
    const void *cache_start = _dyld_get_shared_cache_range(&len);
    if (!hdr || !cache_start) {
        return dyld_shared_cache_iterate_text(uuid, cb);
    }
    if (!cb) {
        return -1;
    }

    struct dyld_shared_cache_dylib_text_info info;
    memset(&info, 0, sizeof(info));
    info.version = 2;
    info.textSegmentOffset = (uint64_t)((uintptr_t)hdr - (uintptr_t)cache_start);
    info.path = "/usr/lib/dyld";
    cb(&info);
    return 0;
}

__attribute__((used, section("__DATA,__interpose")))
static struct {
    const void *replacement;
    const void *original;
} interpose_table[] = {
    {(const void *)(uintptr_t)&shim_iterate,
     (const void *)(uintptr_t)&dyld_shared_cache_iterate_text},
};
