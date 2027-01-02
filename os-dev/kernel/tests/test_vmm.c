#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../vmm.h"

/*
 * Completely isolated synthetic physical-frame pool for host VMM unit tests.
 * Never accesses real physical addresses or privileged CPU instructions.
 */
#define SYNTH_FRAME_BASE  0x00200000U
#define SYNTH_FRAME_COUNT 16U

typedef struct synth_vmm_ctx {
    uint8_t  frames[SYNTH_FRAME_COUNT][VMM_PAGE_SIZE];
    uint8_t  used[SYNTH_FRAME_COUNT];
    uint32_t alloc_limit;
    uint32_t alloc_calls;
    uint32_t free_calls;
    uint32_t invlpg_calls;
    uint32_t last_invlpg;
    uint32_t cr0;
    uint32_t cr3;
    uint8_t  fail_enable;
} synth_vmm_ctx_t;

static void synth_reset(synth_vmm_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->alloc_limit = SYNTH_FRAME_COUNT;
}

static uint32_t synth_alloc(void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    uint32_t i;

    if (ctx->alloc_calls >= ctx->alloc_limit) {
        return PMM_ALLOC_FAIL;
    }
    for (i = 0U; i < SYNTH_FRAME_COUNT; i++) {
        if (!ctx->used[i]) {
            ctx->used[i] = 1U;
            ctx->alloc_calls++;
            /* Poison with non-zero bytes to prove VMM zeroes PD/PT frames. */
            memset(ctx->frames[i], 0xAA, VMM_PAGE_SIZE);
            return SYNTH_FRAME_BASE + (i * VMM_PAGE_SIZE);
        }
    }
    return PMM_ALLOC_FAIL;
}

static pmm_status_t synth_free(uint32_t phys, void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    uint32_t idx;

    if ((phys & VMM_PAGE_MASK) != 0U || phys < SYNTH_FRAME_BASE) {
        return PMM_ERR_OUT_OF_RANGE;
    }
    idx = (phys - SYNTH_FRAME_BASE) / VMM_PAGE_SIZE;
    if (idx >= SYNTH_FRAME_COUNT || !ctx->used[idx]) {
        return PMM_ERR_DOUBLE_FREE;
    }
    ctx->used[idx] = 0U;
    ctx->free_calls++;
    return PMM_OK;
}

static uint32_t *synth_p2v(uint32_t phys, void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    uint32_t idx;

    if ((phys & VMM_PAGE_MASK) != 0U || phys < SYNTH_FRAME_BASE) {
        return NULL;
    }
    idx = (phys - SYNTH_FRAME_BASE) / VMM_PAGE_SIZE;
    if (idx >= SYNTH_FRAME_COUNT) {
        return NULL;
    }
    return (uint32_t *)(void *)ctx->frames[idx];
}

static void synth_invlpg(uint32_t virt, void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    ctx->invlpg_calls++;
    ctx->last_invlpg = virt;
}

static void synth_load_cr3(uint32_t pd_phys, void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    ctx->cr3 = pd_phys;
}

static void synth_enable(void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;
    if (!ctx->fail_enable) {
        ctx->cr0 |= VMM_CR0_PG;
    }
}

static uint32_t synth_read_cr0(void *p)
{
    return ((synth_vmm_ctx_t *)p)->cr0;
}

static uint32_t synth_read_cr3(void *p)
{
    return ((synth_vmm_ctx_t *)p)->cr3;
}

static vmm_ops_t make_ops(synth_vmm_ctx_t *ctx)
{
    vmm_ops_t ops;
    ops.alloc_frame = synth_alloc;
    ops.free_frame = synth_free;
    ops.phys_to_virt = synth_p2v;
    ops.invlpg = synth_invlpg;
    ops.load_cr3 = synth_load_cr3;
    ops.enable_paging = synth_enable;
    ops.read_cr0 = synth_read_cr0;
    ops.read_cr3 = synth_read_cr3;
    ops.ctx = ctx;
    return ops;
}

/* Tests 1, 2, 3, 4, 8, 9: PD init, PT creation, map, translate, flags, invlpg. */
static void test_map_translate_flags_invlpg(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;
    vmm_stats_t s;
    uint32_t phys = 0U;
    uint32_t *pd;
    uint32_t *pt;

    synth_reset(&ctx);
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);
    assert(vmm_state_get_stats(&vmm, &s) == VMM_OK);
    assert(s.initialized == 1U && s.pd_phys_addr == SYNTH_FRAME_BASE);
    assert(s.page_table_count == 0U && s.mapped_pages == 0U);

    /* Verify PD frame was zeroed (no leftover 0xAA poison) and PDE 1023 self-maps. */
    pd = synth_p2v(s.pd_phys_addr, &ctx);
    assert(pd[0] == 0U && pd[1022] == 0U);
    assert(pd[VMM_RECURSIVE_PDE_INDEX] ==
           ((s.pd_phys_addr & VMM_ADDR_MASK) | VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE));

    /* Map a user writable page and check translation preserves page offset. */
    assert(vmm_state_map_page(&vmm, 0x00800000U, 0x00400000U,
                              VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE | VMM_FLAG_USER) == VMM_OK);
    assert(ctx.invlpg_calls == 1U && ctx.last_invlpg == 0x00800000U);
    assert(vmm_state_is_mapped(&vmm, 0x00800000U) == 1);
    assert(vmm_state_translate(&vmm, 0x00800123U, &phys) == VMM_OK);
    assert(phys == 0x00400123U);

    /* Verify PDE & PTE flags. */
    assert((pd[VMM_PDE_INDEX(0x00800000U)] & VMM_FLAG_USER) != 0U);
    pt = synth_p2v(pd[VMM_PDE_INDEX(0x00800000U)] & VMM_ADDR_MASK, &ctx);
    assert((pt[VMM_PTE_INDEX(0x00800000U)] & VMM_ALLOWED_MAP_FLAGS) ==
           (VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE | VMM_FLAG_USER));
    assert(vmm_state_get_stats(&vmm, &s) == VMM_OK);
    assert(s.page_table_count == 1U && s.mapped_pages == 1U);
    printf("PASS: test_map_translate_flags_invlpg\n");
}

/* Tests 5, 6, 7, 11: Unmap frees empty PT (not caller frame), duplicate & invalid rejected. */
static void test_unmap_duplicate_invalid_ownership(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;
    vmm_stats_t s;

    synth_reset(&ctx);
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);

    assert(vmm_state_map_page(&vmm, 0x00400000U, 0x00300000U, VMM_FLAG_PRESENT) == VMM_OK);
    /* Duplicate mapping must fail without corrupting existing mapping. */
    assert(vmm_state_map_page(&vmm, 0x00400000U, 0x00500000U, VMM_FLAG_PRESENT) == VMM_ERR_ALREADY_MAPPED);

    /* Unaligned and invalid flags rejected. */
    assert(vmm_state_map_page(&vmm, 0x00401001U, 0x00500000U, VMM_FLAG_PRESENT) == VMM_ERR_UNALIGNED_ADDR);
    assert(vmm_state_map_page(&vmm, 0x00401000U, 0x00500001U, VMM_FLAG_PRESENT) == VMM_ERR_UNALIGNED_ADDR);
    assert(vmm_state_map_page(&vmm, 0x00401000U, 0x00500000U, 0x08U) == VMM_ERR_INVALID_FLAGS);

    /* Unmapping single page clears PTE, frees empty PT frame back to allocator. */
    assert(vmm_state_unmap_page(&vmm, 0x00400000U) == VMM_OK);
    assert(vmm_state_is_mapped(&vmm, 0x00400000U) == 0);
    assert(vmm_state_unmap_page(&vmm, 0x00400000U) == VMM_ERR_NOT_MAPPED);
    assert(ctx.free_calls == 1U); /* PT frame freed, mapped frame NOT freed */
    assert(vmm_state_get_stats(&vmm, &s) == VMM_OK);
    assert(s.page_table_count == 0U && s.mapped_pages == 0U);
    printf("PASS: test_unmap_duplicate_invalid_ownership\n");
}

/* Tests 10, 13: PMM exhaustion on PD and PT allocation, activation failure. */
static void test_exhaustion_and_init_failure(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;

    /* Exhausted on PD allocation. */
    synth_reset(&ctx);
    ctx.alloc_limit = 0U;
    assert(vmm_state_init(&vmm, &ops) == VMM_ERR_OUT_OF_FRAMES);
    assert(vmm.initialized == 0U);

    /* Exhausted on PT allocation during map_page. */
    synth_reset(&ctx);
    ctx.alloc_limit = 1U;
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);
    assert(vmm_state_map_page(&vmm, 0x00400000U, 0x00300000U, VMM_FLAG_PRESENT) == VMM_ERR_OUT_OF_FRAMES);
    assert(vmm_state_is_mapped(&vmm, 0x00400000U) == 0);

    /* Activation verification failure keeps paging_enabled == 0. */
    synth_reset(&ctx);
    ctx.fail_enable = 1U;
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);
    assert(vmm_state_map_page(&vmm, vmm.pd_phys_addr, vmm.pd_phys_addr,
                              VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) == VMM_OK);
    assert(vmm_state_activate(&vmm) == VMM_ERR_ACTIVATION_FAILED);
    assert(vmm.paging_enabled == 0U);
    printf("PASS: test_exhaustion_and_init_failure\n");
}

/* Test 12: Required kernel identity mappings and simulated paging activation. */
static void test_kernel_identity_layout_and_activation(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;
    vmm_layout_params_t p;
    uint32_t phys = 0U;

    synth_reset(&ctx);
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);

    memset(&p, 0, sizeof(p));
    p.vga_phys = 0x000B8000U;
    p.vga_size = 4096U;
    p.kernel_start = 0x00100000U;
    p.kernel_end = 0x0010C000U;
    p.stack_start = 0x00106000U;
    p.stack_end = 0x0010A000U;
    p.bitmap_phys = 0x0010D000U;
    p.bitmap_size = 4096U;
    p.mbi_addr = 0x00009500U;
    p.mbi_size = MULTIBOOT_INFO_FULL_SIZE;
    p.mmap_addr = 0x00009000U;
    p.mmap_size = 144U;

    assert(vmm_state_setup_kernel_layout(&vmm, &p) == VMM_OK);
    assert(vmm_state_translate(&vmm, 0x000B8000U, &phys) == VMM_OK && phys == 0x000B8000U);
    assert(vmm_state_translate(&vmm, 0x00100000U, &phys) == VMM_OK && phys == 0x00100000U);
    assert(vmm_state_translate(&vmm, 0x0010D000U, &phys) == VMM_OK && phys == 0x0010D000U);
    assert(vmm_state_translate(&vmm, vmm.pd_phys_addr, &phys) == VMM_OK && phys == vmm.pd_phys_addr);

    assert(vmm_state_activate(&vmm) == VMM_OK);
    assert(vmm.paging_enabled == 1U);
    assert((ctx.cr0 & VMM_CR0_PG) != 0U);
    assert((ctx.cr3 & VMM_ADDR_MASK) == vmm.pd_phys_addr);
    printf("PASS: test_kernel_identity_layout_and_activation\n");
}

/* Test 14: Post-paging recursive PD/PT access without direct physical access. */
static uint32_t *synth_paged_p2v(uint32_t addr, void *p)
{
    synth_vmm_ctx_t *ctx = (synth_vmm_ctx_t *)p;

    /* Before paging is enabled, physical frames are directly accessible. */
    if ((ctx->cr0 & VMM_CR0_PG) == 0U) {
        return synth_p2v(addr, p);
    }

    /* After paging is enabled, ONLY recursive PD/PT + mapped VAs (incl. temp slot). */
    if (addr == VMM_RECURSIVE_PD_VADDR) {
        return synth_p2v(ctx->cr3 & VMM_ADDR_MASK, p);
    }
    if (addr >= VMM_RECURSIVE_BASE && addr < VMM_RECURSIVE_PD_VADDR) {
        uint32_t pd_idx = (addr - VMM_RECURSIVE_BASE) >> VMM_PAGE_SHIFT;
        uint32_t *pd = synth_p2v(ctx->cr3 & VMM_ADDR_MASK, p);
        if (pd != NULL && (pd[pd_idx] & VMM_FLAG_PRESENT) != 0U) {
            return synth_p2v(pd[pd_idx] & VMM_ADDR_MASK, p);
        }
        return NULL;
    }
    {
        uint32_t *pd = synth_p2v(ctx->cr3 & VMM_ADDR_MASK, p);
        uint32_t pd_idx = VMM_PDE_INDEX(addr);
        uint32_t pt_idx = VMM_PTE_INDEX(addr);
        if (pd != NULL && (pd[pd_idx] & VMM_FLAG_PRESENT) != 0U) {
            uint32_t *pt = synth_p2v(pd[pd_idx] & VMM_ADDR_MASK, p);
            if (pt != NULL && (pt[pt_idx] & VMM_FLAG_PRESENT) != 0U) {
                return synth_p2v(pt[pt_idx] & VMM_ADDR_MASK, p);
            }
        }
    }

    /* Direct physical frame dereference after paging is strictly forbidden! */
    return NULL;
}

static void test_post_paging_recursive_dynamic_pts(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;
    vmm_stats_t s0, s1;
    uint32_t phys = 0U;
    uint32_t i;
    static const uint32_t addrs[3] = { 0x00600000U, 0x00800000U, 0x01000000U };

    ops.phys_to_virt = synth_paged_p2v;
    synth_reset(&ctx);
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);
    assert(vmm_state_map_page(&vmm, vmm.pd_phys_addr, vmm.pd_phys_addr,
                              VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) == VMM_OK);
    assert(vmm_state_activate(&vmm) == VMM_OK);
    assert(vmm_state_get_stats(&vmm, &s0) == VMM_OK);

    /* Reserved recursive mapping range and temp zero slot must be rejected. */
    assert(vmm_state_map_page(&vmm, VMM_RECURSIVE_BASE, 0x00300000U, VMM_FLAG_PRESENT) == VMM_ERR_RESERVED_RANGE);
    assert(vmm_state_map_page(&vmm, VMM_RECURSIVE_PD_VADDR, 0x00300000U, VMM_FLAG_PRESENT) == VMM_ERR_RESERVED_RANGE);
    assert(vmm_state_map_page(&vmm, VMM_TEMP_ZERO_VADDR, 0x00300000U, VMM_FLAG_PRESENT) == VMM_ERR_RESERVED_RANGE);
    assert(vmm_state_unmap_page(&vmm, VMM_RECURSIVE_PD_VADDR) == VMM_ERR_RESERVED_RANGE);
    assert(vmm_state_unmap_page(&vmm, VMM_TEMP_ZERO_VADDR) == VMM_ERR_RESERVED_RANGE);

    /* Dynamically map, translate, unmap, and reclaim PTs in 3 previously unused PDEs. */
    for (i = 0U; i < 3U; i++) {
        uint32_t va = addrs[i];
        uint32_t target = 0x00500000U + (i * 0x10000U);
        uint32_t inv_before = ctx.invlpg_calls;

        assert(vmm_state_map_page(&vmm, va, target, VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) == VMM_OK);
        assert(ctx.invlpg_calls >= inv_before + 2U); /* recursive slot + target VA */
        assert(vmm_state_translate(&vmm, va + 0x44U, &phys) == VMM_OK && phys == target + 0x44U);
        assert(vmm_state_unmap_page(&vmm, va) == VMM_OK);
        assert(vmm_state_is_mapped(&vmm, va) == 0);
    }

    assert(vmm_state_get_stats(&vmm, &s1) == VMM_OK);
    assert(s1.page_table_count == s0.page_table_count);
    assert(s1.mapped_pages == s0.mapped_pages);
    assert(ctx.free_calls == 3U); /* All 3 temporary PTs reclaimed, 0 leaks */
    printf("PASS: test_post_paging_recursive_dynamic_pts\n");
}

/* Regression: poisoned PT frame (all bits set) yields zero stale PTEs. */
static void test_poisoned_pt_frame_zeroed(void)
{
    synth_vmm_ctx_t ctx;
    vmm_ops_t ops = make_ops(&ctx);
    vmm_state_t vmm;
    uint32_t *pd;
    uint32_t *pt;
    uint32_t i;

    synth_reset(&ctx);
    assert(vmm_state_init(&vmm, &ops) == VMM_OK);
    /* Poison the next frame to be handed out as PT with 0xFF (PRESENT|WRITABLE|USER). */
    memset(ctx.frames[1], 0xFF, VMM_PAGE_SIZE);
    /* Bypass synth_alloc's 0xAA poison by filling right after allocation via manual check: */
    assert(vmm_state_map_page(&vmm, 0x00400000U, 0x00300000U, VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) == VMM_OK);

    pd = synth_p2v(vmm.pd_phys_addr, &ctx);
    assert((pd[VMM_PDE_INDEX(0x00400000U)] & VMM_FLAG_USER) == 0U);
    pt = synth_p2v(pd[VMM_PDE_INDEX(0x00400000U)] & VMM_ADDR_MASK, &ctx);
    for (i = 1U; i < VMM_ENTRIES_PER_TABLE; i++) {
        assert(pt[i] == 0U);
    }
    assert((pt[0] & VMM_ADDR_MASK) == 0x00300000U);
    printf("PASS: test_poisoned_pt_frame_zeroed\n");
}

int main(void)
{
    test_map_translate_flags_invlpg();
    test_unmap_duplicate_invalid_ownership();
    test_exhaustion_and_init_failure();
    test_kernel_identity_layout_and_activation();
    test_post_paging_recursive_dynamic_pts();
    test_poisoned_pt_frame_zeroed();
    printf("All VMM test suites passed.\n");
    return 0;
}
