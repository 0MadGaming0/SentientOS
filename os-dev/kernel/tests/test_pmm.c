#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../pmm.h"

/* Isolated synthetic physical memory backing for optional bootloader struct tests. */
typedef struct fake_region {
    uint32_t       phys_addr;
    const uint8_t *data;
    uint32_t       size;
} fake_region_t;

typedef struct fake_mem_ctx {
    fake_region_t regions[8];
    uint32_t      count;
} fake_mem_ctx_t;

static const uint8_t *fake_reader(uint32_t phys_addr, uint32_t length, void *ctx)
{
    fake_mem_ctx_t *fm = (fake_mem_ctx_t *)ctx;
    uint32_t i;

    for (i = 0U; i < fm->count; i++) {
        uint32_t rs = fm->regions[i].phys_addr;
        uint32_t rsize = fm->regions[i].size;
        if (phys_addr >= rs && length <= rsize && (phys_addr - rs) <= (rsize - length)) {
            return fm->regions[i].data + (phys_addr - rs);
        }
    }
    return NULL;
}

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void init_basic_mmap(mmap_info_t *mmap, uint32_t usable_base, uint32_t usable_len)
{
    memset(mmap, 0, sizeof(*mmap));
    mmap->valid = 1U;
    mmap->source_mmap_addr = 0x00020000U;
    mmap->source_mmap_length = 48U;
    mmap->entry_count = 2U;

    /* Low usable RAM (must still be reserved below 1 MiB). */
    mmap->entries[0].base_addr = 0x00000000ULL;
    mmap->entries[0].length = 0x0009FC00ULL;
    mmap->entries[0].type = MULTIBOOT_MEMORY_AVAILABLE;

    /* Main usable RAM above 1 MiB. */
    mmap->entries[1].base_addr = usable_base;
    mmap->entries[1].length = usable_len;
    mmap->entries[1].type = MULTIBOOT_MEMORY_AVAILABLE;
}

static pmm_config_t make_cfg(uint8_t *bitmap_buf, uint32_t bitmap_size)
{
    pmm_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.multiboot_magic = MULTIBOOT_BOOTLOADER_MAGIC;
    cfg.mbi_addr = 0x00010000U;
    cfg.kernel_start = 0x00100000U;
    cfg.kernel_end = 0x00110000U;
    cfg.stack_start = 0x00108000U;
    cfg.stack_end = 0x0010C000U;
    cfg.bitmap_storage = bitmap_buf;
    cfg.bitmap_storage_size = bitmap_size;
    return cfg;
}

/* Tests 1, 2, 3: Basic alloc, distinct frames, free and reallocate. */
static void test_alloc_free_reuse(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    pmm_stats_t s0, s1;
    uint32_t f1, f2, f3;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00100000U); /* 1 MiB at 1..2 MiB */

    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    assert(pmm_state_get_stats(&st, &s0) == PMM_OK);
    assert(s0.initialized == 1U);
    assert(s0.total_frames == s0.used_frames + s0.free_frames);

    f1 = pmm_state_alloc_frame(&st);
    f2 = pmm_state_alloc_frame(&st);
    assert(f1 != PMM_ALLOC_FAIL && f2 != PMM_ALLOC_FAIL);
    assert(f1 != f2);
    assert((f1 & PMM_FRAME_MASK) == 0U && (f2 & PMM_FRAME_MASK) == 0U);
    assert(pmm_state_is_frame_used(&st, f1) == 1);
    assert(pmm_state_is_frame_used(&st, f2) == 1);

    assert(pmm_state_free_frame(&st, f1) == PMM_OK);
    assert(pmm_state_is_frame_used(&st, f1) == 0);

    f3 = pmm_state_alloc_frame(&st);
    assert(f3 == f1);
    assert(pmm_state_get_stats(&st, &s1) == PMM_OK);
    assert(s1.used_frames == s0.used_frames + 2U);
    assert(s1.free_frames == s0.free_frames - 2U);
    printf("PASS: test_alloc_free_reuse\n");
}

/* Tests 4, 5: Double-free, unaligned, out-of-range, and reserved-frame rejection. */
static void test_invalid_frees(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    uint32_t f;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00040000U);

    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    f = pmm_state_alloc_frame(&st);
    assert(f != PMM_ALLOC_FAIL);

    assert(pmm_state_free_frame(&st, f) == PMM_OK);
    assert(pmm_state_free_frame(&st, f) == PMM_ERR_DOUBLE_FREE);
    assert(pmm_state_free_frame(&st, f + 1U) == PMM_ERR_UNALIGNED_ADDR);
    assert(pmm_state_free_frame(&st, 0x00000000U) == PMM_ERR_RESERVED_FRAME);
    assert(pmm_state_free_frame(&st, 0x00100000U) == PMM_ERR_RESERVED_FRAME); /* kernel */
    assert(pmm_state_free_frame(&st, 0x01000000U) == PMM_ERR_OUT_OF_RANGE);
    printf("PASS: test_invalid_frees\n");
}

/* Test 6: Exhaustion returns PMM_ALLOC_FAIL without corrupting bitmap state. */
static void test_exhaustion(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    pmm_stats_t s;
    uint32_t allocated = 0U;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00014000U); /* kernel (16 frames) + bitmap (1) + 3 free */

    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    assert(pmm_state_get_stats(&st, &s) == PMM_OK);
    assert(s.free_frames == 3U);

    while (pmm_state_alloc_frame(&st) != PMM_ALLOC_FAIL) {
        allocated++;
    }
    assert(allocated == 3U);
    assert(pmm_state_alloc_frame(&st) == PMM_ALLOC_FAIL);
    assert(pmm_state_get_stats(&st, &s) == PMM_OK);
    assert(s.free_frames == 0U);
    assert(s.used_frames == s.total_frames);
    printf("PASS: test_exhaustion\n");
}

/* Tests 7, 8, 9, 13: Kernel, stack, MBI, mmap buffer, low memory, and bitmap reservations. */
static void test_core_reservations(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    pmm_stats_t s;
    uint32_t addr;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00040000U);

    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    assert(pmm_state_get_stats(&st, &s) == PMM_OK);

    /* Low memory < 1 MiB, kernel image, stack, and bitmap must all be marked used. */
    assert(pmm_state_is_frame_used(&st, 0x00000000U) == 1);
    assert(pmm_state_is_frame_used(&st, 0x00010000U) == 1); /* MBI */
    assert(pmm_state_is_frame_used(&st, 0x00020000U) == 1); /* mmap buffer */
    for (addr = cfg.kernel_start; addr < cfg.kernel_end; addr += PMM_FRAME_SIZE) {
        assert(pmm_state_is_frame_used(&st, addr) == 1);
    }
    for (addr = cfg.stack_start; addr < cfg.stack_end; addr += PMM_FRAME_SIZE) {
        assert(pmm_state_is_frame_used(&st, addr) == 1);
    }
    assert(pmm_state_is_frame_used(&st, s.bitmap_phys_addr) == 1);
    assert(pmm_state_free_frame(&st, s.bitmap_phys_addr) == PMM_ERR_RESERVED_FRAME);
    printf("PASS: test_core_reservations\n");
}

/* Test 10: Optional bootloader structures (cmdline, name, modules, drives) and unsupported flags. */
static void test_optional_bootloader_reservations(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    fake_mem_ctx_t fm;
    static const uint8_t cmdline[] = "console=com1";
    static const uint8_t blname[] = "SentientBoot";
    uint8_t mod_desc[16];

    memset(&fm, 0, sizeof(fm));
    fm.regions[0].phys_addr = 0x00120000U;
    fm.regions[0].data = cmdline;
    fm.regions[0].size = (uint32_t)sizeof(cmdline);
    fm.regions[1].phys_addr = 0x00121000U;
    fm.regions[1].data = blname;
    fm.regions[1].size = (uint32_t)sizeof(blname);

    put_u32_le(mod_desc + 0U, 0x00130000U); /* mod_start */
    put_u32_le(mod_desc + 4U, 0x00132500U); /* mod_end (partial 3rd frame -> reserve 3 frames) */
    put_u32_le(mod_desc + 8U, 0U);          /* string */
    put_u32_le(mod_desc + 12U, 0U);
    fm.regions[2].phys_addr = 0x00122000U;
    fm.regions[2].data = mod_desc;
    fm.regions[2].size = (uint32_t)sizeof(mod_desc);
    fm.count = 3U;

    cfg.phys_reader = fake_reader;
    cfg.phys_reader_ctx = &fm;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP |
                MULTIBOOT_INFO_FLAG_CMDLINE |
                MULTIBOOT_INFO_FLAG_BOOT_LOADER |
                MULTIBOOT_INFO_FLAG_MODS |
                MULTIBOOT_INFO_FLAG_DRIVES;
    mbi.cmdline = 0x00120000U;
    mbi.boot_loader_name = 0x00121000U;
    mbi.mods_count = 1U;
    mbi.mods_addr = 0x00122000U;
    mbi.drives_addr = 0x00124000U;
    mbi.drives_length = 0x200U;

    init_basic_mmap(&mmap, 0x00100000U, 0x00080000U);
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);

    assert(pmm_state_is_frame_used(&st, 0x00120000U) == 1); /* cmdline */
    assert(pmm_state_is_frame_used(&st, 0x00121000U) == 1); /* bootloader name */
    assert(pmm_state_is_frame_used(&st, 0x00122000U) == 1); /* mod descriptor */
    assert(pmm_state_is_frame_used(&st, 0x00124000U) == 1); /* drives table */
    assert(pmm_state_is_frame_used(&st, 0x00130000U) == 1); /* mod content 0 */
    assert(pmm_state_is_frame_used(&st, 0x00131000U) == 1); /* mod content 1 */
    assert(pmm_state_is_frame_used(&st, 0x00132000U) == 1); /* mod content 2 (outward rounded) */
    assert(pmm_state_is_frame_used(&st, 0x00133000U) == 0); /* frame after module is free */

    /* Unsupported flag must fail PMM init safely and keep PMM disabled. */
    mbi.flags |= MULTIBOOT_INFO_FLAG_VBE_INFO;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_ERR_UNSUPPORTED_BOOT_STRUCT);
    assert(st.initialized == 0U);
    assert(pmm_state_alloc_frame(&st) == PMM_ALLOC_FAIL);
    printf("PASS: test_optional_bootloader_reservations\n");
}

/* Tests 11, 12: Reserved overlap & unaligned usable region boundaries. */
static void test_overlap_and_unaligned_regions(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00020000U);

    /* Unaligned usable region [0x00120800, 0x00123800) -> only [0x00121000, 0x00123000) usable. */
    mmap.entries[2].base_addr = 0x00120800ULL;
    mmap.entries[2].length = 0x00003000ULL;
    mmap.entries[2].type = MULTIBOOT_MEMORY_AVAILABLE;

    /* Overlapping reserved byte at 0x00122100 must reserve full frame 0x00122000. */
    mmap.entries[3].base_addr = 0x00122100ULL;
    mmap.entries[3].length = 0x10ULL;
    mmap.entries[3].type = MULTIBOOT_MEMORY_RESERVED;
    mmap.entry_count = 4U;

    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    assert(pmm_state_is_frame_used(&st, 0x00120000U) == 1); /* partial leading frame */
    assert(pmm_state_is_frame_used(&st, 0x00121000U) == 0); /* fully contained & unreserved */
    assert(pmm_state_is_frame_used(&st, 0x00122000U) == 1); /* reserved overlap */
    assert(pmm_state_is_frame_used(&st, 0x00123000U) == 1); /* partial trailing frame */
    printf("PASS: test_overlap_and_unaligned_regions\n");
}

/* Tests 14, 15: Overflow/malformed inputs and init failure leave PMM disabled. */
static void test_init_failures_and_64bit(void)
{
    pmm_state_t st;
    mmap_info_t mmap;
    multiboot_info_t mbi;
    uint8_t bm[4096];
    pmm_config_t cfg = make_cfg(bm, sizeof(bm));
    pmm_stats_t s;

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    init_basic_mmap(&mmap, 0x00100000U, 0x00040000U);

    /* Bad magic. */
    cfg.multiboot_magic = 0xDEADBEEFU;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_ERR_BAD_MAGIC);
    assert(st.initialized == 0U && pmm_state_alloc_frame(&st) == PMM_ALLOC_FAIL);
    cfg.multiboot_magic = MULTIBOOT_BOOTLOADER_MAGIC;

    /* Invalid mmap. */
    mmap.valid = 0U;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_ERR_INVALID_MMAP);
    assert(st.initialized == 0U);
    mmap.valid = 1U;

    /* Overflowing kernel bounds / MBI address. */
    cfg.mbi_addr = 0xFFFFFFC0U;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_ERR_INVALID_BOUNDS);
    assert(st.initialized == 0U);
    cfg.mbi_addr = 0x00010000U;

    /* Bitmap storage too small. */
    cfg.bitmap_storage_size = 4U;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_ERR_BITMAP_STORAGE_TOO_SMALL);
    assert(st.initialized == 0U);
    cfg.bitmap_storage_size = sizeof(bm);

    /* High 64-bit region above 4 GiB is ignored safely without truncation. */
    mmap.entries[2].base_addr = 0x0000000100000000ULL;
    mmap.entries[2].length = 0x0000000080000000ULL;
    mmap.entries[2].type = MULTIBOOT_MEMORY_AVAILABLE;
    mmap.entry_count = 3U;
    assert(pmm_state_init(&st, &mmap, &mbi, &cfg) == PMM_OK);
    assert(pmm_state_get_stats(&st, &s) == PMM_OK);
    assert(s.ignored_above_4g == 1U);
    printf("PASS: test_init_failures_and_64bit\n");
}

int main(void)
{
    test_alloc_free_reuse();
    test_invalid_frees();
    test_exhaustion();
    test_core_reservations();
    test_optional_bootloader_reservations();
    test_overlap_and_unaligned_regions();
    test_init_failures_and_64bit();
    printf("All PMM test suites passed.\n");
    return 0;
}
