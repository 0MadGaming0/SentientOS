#include "vmm.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__i386__)
extern void     paging_load_cr3(uint32_t pd_phys);
extern void     paging_enable(void);
extern uint32_t paging_read_cr0(void);
extern uint32_t paging_read_cr3(void);
extern void     paging_invlpg(uint32_t virt_addr);
#endif

static vmm_state_t g_vmm;

/*
 * Minimal single-core interrupt-reentry guard for VMM mapping transactions.
 * Saves EFLAGS, clears IF during PD/PT updates, and restores original EFLAGS.
 * NOT SMP-safe.
 */
#if defined(__i386__)
static inline uint32_t vmm_irq_save(void)
{
    uint32_t flags;
    __asm__ volatile ("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    return flags;
}

static inline void vmm_irq_restore(uint32_t flags)
{
    __asm__ volatile ("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
}
#else
static inline uint32_t vmm_irq_save(void) { return 0U; }
static inline void vmm_irq_restore(uint32_t flags) { (void)flags; }
#endif

static uint32_t *vmm_pd_ptr(const vmm_state_t *state)
{
    uint32_t addr = state->paging_enabled ? VMM_RECURSIVE_PD_VADDR : state->pd_phys_addr;
    return state->ops.phys_to_virt(addr, state->ops.ctx);
}

static uint32_t *vmm_pt_ptr(const vmm_state_t *state, uint32_t pd_idx, uint32_t pt_phys)
{
    uint32_t addr = state->paging_enabled ? VMM_RECURSIVE_PT_VADDR(pd_idx) : pt_phys;
    return state->ops.phys_to_virt(addr, state->ops.ctx);
}

static uint8_t is_reserved_virt(uint32_t virt_addr)
{
    return (uint8_t)(virt_addr >= VMM_RECURSIVE_BASE ||
                     virt_addr == VMM_TEMP_ZERO_VADDR);
}

/* Default kernel backend callbacks (identity-mapped before/after activation). */
static uint32_t default_alloc_frame(void *ctx)
{
    (void)ctx;
    return pmm_alloc_frame();
}

static pmm_status_t default_free_frame(uint32_t phys_addr, void *ctx)
{
    (void)ctx;
    return pmm_free_frame(phys_addr);
}

static uint32_t *default_phys_to_virt(uint32_t phys_addr, void *ctx)
{
    (void)ctx;
    return (uint32_t *)(uintptr_t)phys_addr;
}

static void default_invlpg(uint32_t virt_addr, void *ctx)
{
    (void)ctx;
#if defined(__i386__)
    paging_invlpg(virt_addr);
#else
    (void)virt_addr;
#endif
}

static void default_load_cr3(uint32_t pd_phys, void *ctx)
{
    (void)ctx;
#if defined(__i386__)
    paging_load_cr3(pd_phys);
#else
    (void)pd_phys;
#endif
}

static void default_enable_paging(void *ctx)
{
    (void)ctx;
#if defined(__i386__)
    paging_enable();
#endif
}

static uint32_t default_read_cr0(void *ctx)
{
    (void)ctx;
#if defined(__i386__)
    return paging_read_cr0();
#else
    return 0U;
#endif
}

static uint32_t default_read_cr3(void *ctx)
{
    (void)ctx;
#if defined(__i386__)
    return paging_read_cr3();
#else
    return 0U;
#endif
}

static void vmm_zero_page(uint32_t *page)
{
    uint32_t i;
    for (i = 0U; i < VMM_ENTRIES_PER_TABLE; i++) {
        page[i] = 0U;
    }
}

static void vmm_reset_state(vmm_state_t *state, vmm_status_t status)
{
    state->initialized = 0U;
    state->paging_enabled = 0U;
    state->status = status;
    state->pd_phys_addr = 0U;
    state->page_table_count = 0U;
    state->mapped_pages = 0U;
}

static uint8_t is_page_table_empty(const uint32_t *pt)
{
    uint32_t i;
    for (i = 0U; i < VMM_ENTRIES_PER_TABLE; i++) {
        if ((pt[i] & VMM_FLAG_PRESENT) != 0U) {
            return 0U;
        }
    }
    return 1U;
}

static void vmm_fill_default_ops(vmm_ops_t *dst, const vmm_ops_t *src)
{
    if (src != NULL) {
        *dst = *src;
    } else {
        dst->alloc_frame = NULL;
        dst->free_frame = NULL;
        dst->phys_to_virt = NULL;
        dst->invlpg = NULL;
        dst->load_cr3 = NULL;
        dst->enable_paging = NULL;
        dst->read_cr0 = NULL;
        dst->read_cr3 = NULL;
        dst->ctx = NULL;
    }

    if (dst->alloc_frame == NULL) {
        dst->alloc_frame = default_alloc_frame;
    }
    if (dst->free_frame == NULL) {
        dst->free_frame = default_free_frame;
    }
    if (dst->phys_to_virt == NULL) {
        dst->phys_to_virt = default_phys_to_virt;
    }
    if (dst->invlpg == NULL) {
        dst->invlpg = default_invlpg;
    }
    if (dst->load_cr3 == NULL) {
        dst->load_cr3 = default_load_cr3;
    }
    if (dst->enable_paging == NULL) {
        dst->enable_paging = default_enable_paging;
    }
    if (dst->read_cr0 == NULL) {
        dst->read_cr0 = default_read_cr0;
    }
    if (dst->read_cr3 == NULL) {
        dst->read_cr3 = default_read_cr3;
    }
}

vmm_status_t vmm_state_init(vmm_state_t *state, const vmm_ops_t *ops)
{
    uint32_t pd_phys;
    uint32_t *pd;

    if (state == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    vmm_reset_state(state, VMM_ERR_NOT_INITIALIZED);
    vmm_fill_default_ops(&state->ops, ops);

    pd_phys = state->ops.alloc_frame(state->ops.ctx);
    if (pd_phys == PMM_ALLOC_FAIL) {
        state->status = VMM_ERR_OUT_OF_FRAMES;
        return state->status;
    }
    if ((pd_phys & VMM_PAGE_MASK) != 0U) {
        (void)state->ops.free_frame(pd_phys, state->ops.ctx);
        state->status = VMM_ERR_UNALIGNED_ADDR;
        return state->status;
    }

    pd = state->ops.phys_to_virt(pd_phys, state->ops.ctx);
    if (pd == NULL) {
        (void)state->ops.free_frame(pd_phys, state->ops.ctx);
        state->status = VMM_ERR_NULL_ARG;
        return state->status;
    }

    vmm_zero_page(pd);
    /* Install supervisor-only recursive self-mapping at PDE 1023. */
    pd[VMM_RECURSIVE_PDE_INDEX] = (pd_phys & VMM_ADDR_MASK) |
                                  VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE;

    state->pd_phys_addr = pd_phys;
    state->initialized = 1U;
    state->status = VMM_OK;
    return VMM_OK;
}

vmm_status_t vmm_state_map_page(vmm_state_t *state,
                                uint32_t virt_addr,
                                uint32_t phys_addr,
                                uint32_t flags)
{
    uint32_t pd_idx;
    uint32_t pt_idx;
    uint32_t *pd;
    uint32_t pde;
    uint32_t pt_phys;
    uint32_t *pt;
    uint32_t pde_flags;
    uint8_t created_pt = 0U;

    if (state == NULL || !state->initialized) {
        return VMM_ERR_NOT_INITIALIZED;
    }
    if ((virt_addr & VMM_PAGE_MASK) != 0U || (phys_addr & VMM_PAGE_MASK) != 0U) {
        return VMM_ERR_UNALIGNED_ADDR;
    }
    if (is_reserved_virt(virt_addr)) {
        return VMM_ERR_RESERVED_RANGE;
    }
    if ((flags & ~VMM_ALLOWED_MAP_FLAGS) != 0U) {
        return VMM_ERR_INVALID_FLAGS;
    }

    pd_idx = VMM_PDE_INDEX(virt_addr);
    pt_idx = VMM_PTE_INDEX(virt_addr);

    pd = vmm_pd_ptr(state);
    if (pd == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    pde = pd[pd_idx];
    if ((pde & VMM_FLAG_PRESENT) == 0U) {
        pt_phys = state->ops.alloc_frame(state->ops.ctx);
        if (pt_phys == PMM_ALLOC_FAIL) {
            return VMM_ERR_OUT_OF_FRAMES;
        }
        if ((pt_phys & VMM_PAGE_MASK) != 0U) {
            (void)state->ops.free_frame(pt_phys, state->ops.ctx);
            return VMM_ERR_UNALIGNED_ADDR;
        }

        if (state->paging_enabled) {
            /*
             * Zero the newly allocated PT frame via the dedicated temporary
             * alias in bootstrap PT 0 BEFORE publishing pd[pd_idx] as PRESENT.
             */
            uint32_t *pt0;
            uint32_t temp_idx = VMM_PTE_INDEX(VMM_TEMP_ZERO_VADDR);
            uint32_t *temp_pt;

            if ((pd[0] & VMM_FLAG_PRESENT) == 0U) {
                (void)state->ops.free_frame(pt_phys, state->ops.ctx);
                return VMM_ERR_VALIDATION_FAILED;
            }
            pt0 = vmm_pt_ptr(state, 0U, pd[0] & VMM_ADDR_MASK);
            if (pt0 == NULL || (pt0[temp_idx] & VMM_FLAG_PRESENT) != 0U) {
                (void)state->ops.free_frame(pt_phys, state->ops.ctx);
                return VMM_ERR_RESERVED_RANGE;
            }

            pt0[temp_idx] = (pt_phys & VMM_ADDR_MASK) |
                            VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE;
            state->ops.invlpg(VMM_TEMP_ZERO_VADDR, state->ops.ctx);

            temp_pt = state->ops.phys_to_virt(VMM_TEMP_ZERO_VADDR, state->ops.ctx);
            if (temp_pt == NULL) {
                pt0[temp_idx] = 0U;
                state->ops.invlpg(VMM_TEMP_ZERO_VADDR, state->ops.ctx);
                (void)state->ops.free_frame(pt_phys, state->ops.ctx);
                return VMM_ERR_NULL_ARG;
            }

            vmm_zero_page(temp_pt);

            /* Remove temporary alias before publishing PDE. */
            pt0[temp_idx] = 0U;
            state->ops.invlpg(VMM_TEMP_ZERO_VADDR, state->ops.ctx);

            pde_flags = VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE;
            if ((flags & VMM_FLAG_USER) != 0U) {
                pde_flags |= VMM_FLAG_USER;
            }
            pd[pd_idx] = (pt_phys & VMM_ADDR_MASK) | pde_flags;
            state->ops.invlpg(VMM_RECURSIVE_PT_VADDR(pd_idx), state->ops.ctx);

            pt = vmm_pt_ptr(state, pd_idx, pt_phys);
            if (pt == NULL) {
                pd[pd_idx] = 0U;
                state->ops.invlpg(VMM_RECURSIVE_PT_VADDR(pd_idx), state->ops.ctx);
                (void)state->ops.free_frame(pt_phys, state->ops.ctx);
                return VMM_ERR_NULL_ARG;
            }
        } else {
            /* Before paging is enabled, zero directly before publishing PDE. */
            pt = vmm_pt_ptr(state, pd_idx, pt_phys);
            if (pt == NULL) {
                (void)state->ops.free_frame(pt_phys, state->ops.ctx);
                return VMM_ERR_NULL_ARG;
            }
            vmm_zero_page(pt);

            pde_flags = VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE;
            if ((flags & VMM_FLAG_USER) != 0U) {
                pde_flags |= VMM_FLAG_USER;
            }
            pd[pd_idx] = (pt_phys & VMM_ADDR_MASK) | pde_flags;
        }
        state->page_table_count++;
        created_pt = 1U;
    } else {
        pt_phys = pde & VMM_ADDR_MASK;
        pt = vmm_pt_ptr(state, pd_idx, pt_phys);
        if (pt == NULL) {
            return VMM_ERR_NULL_ARG;
        }
        if ((pt[pt_idx] & VMM_FLAG_PRESENT) != 0U) {
            return VMM_ERR_ALREADY_MAPPED;
        }
        if ((flags & VMM_FLAG_USER) != 0U && (pde & VMM_FLAG_USER) == 0U) {
            pd[pd_idx] = pde | VMM_FLAG_USER;
        }
    }

    (void)created_pt;
    pt[pt_idx] = (phys_addr & VMM_ADDR_MASK) | (flags | VMM_FLAG_PRESENT);
    state->mapped_pages++;
    state->ops.invlpg(virt_addr, state->ops.ctx);
    return VMM_OK;
}

vmm_status_t vmm_state_unmap_page(vmm_state_t *state, uint32_t virt_addr)
{
    uint32_t pd_idx;
    uint32_t pt_idx;
    uint32_t *pd;
    uint32_t pde;
    uint32_t pt_phys;
    uint32_t *pt;

    if (state == NULL || !state->initialized) {
        return VMM_ERR_NOT_INITIALIZED;
    }
    if ((virt_addr & VMM_PAGE_MASK) != 0U) {
        return VMM_ERR_UNALIGNED_ADDR;
    }
    if (is_reserved_virt(virt_addr)) {
        return VMM_ERR_RESERVED_RANGE;
    }

    pd_idx = VMM_PDE_INDEX(virt_addr);
    pt_idx = VMM_PTE_INDEX(virt_addr);

    pd = vmm_pd_ptr(state);
    if (pd == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    pde = pd[pd_idx];
    if ((pde & VMM_FLAG_PRESENT) == 0U) {
        return VMM_ERR_NOT_MAPPED;
    }

    pt_phys = pde & VMM_ADDR_MASK;
    pt = vmm_pt_ptr(state, pd_idx, pt_phys);
    if (pt == NULL) {
        return VMM_ERR_NULL_ARG;
    }
    if ((pt[pt_idx] & VMM_FLAG_PRESENT) == 0U) {
        return VMM_ERR_NOT_MAPPED;
    }

    /* Caller owns the mapped physical frame; VMM only owns page-table frames. */
    pt[pt_idx] = 0U;
    state->mapped_pages--;
    state->ops.invlpg(virt_addr, state->ops.ctx);

    if (is_page_table_empty(pt)) {
        pd[pd_idx] = 0U;
        if (state->paging_enabled) {
            state->ops.invlpg(VMM_RECURSIVE_PT_VADDR(pd_idx), state->ops.ctx);
        }
        state->page_table_count--;
        (void)state->ops.free_frame(pt_phys, state->ops.ctx);
    }

    return VMM_OK;
}

vmm_status_t vmm_state_translate(const vmm_state_t *state,
                                 uint32_t virt_addr,
                                 uint32_t *out_phys)
{
    uint32_t pd_idx;
    uint32_t pt_idx;
    uint32_t *pd;
    uint32_t pde;
    uint32_t *pt;
    uint32_t pte;

    if (state == NULL || !state->initialized || out_phys == NULL) {
        return (state == NULL || !state->initialized)
                   ? VMM_ERR_NOT_INITIALIZED
                   : VMM_ERR_NULL_ARG;
    }

    pd_idx = VMM_PDE_INDEX(virt_addr);
    pt_idx = VMM_PTE_INDEX(virt_addr);

    pd = vmm_pd_ptr(state);
    if (pd == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    pde = pd[pd_idx];
    if ((pde & VMM_FLAG_PRESENT) == 0U) {
        return VMM_ERR_NOT_MAPPED;
    }

    pt = vmm_pt_ptr(state, pd_idx, pde & VMM_ADDR_MASK);
    if (pt == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    pte = pt[pt_idx];
    if ((pte & VMM_FLAG_PRESENT) == 0U) {
        return VMM_ERR_NOT_MAPPED;
    }

    *out_phys = (pte & VMM_ADDR_MASK) | (virt_addr & VMM_PAGE_MASK);
    return VMM_OK;
}

int vmm_state_is_mapped(const vmm_state_t *state, uint32_t virt_addr)
{
    uint32_t phys;
    return (vmm_state_translate(state, virt_addr, &phys) == VMM_OK) ? 1 : 0;
}

/*
 * Map a single identity page idempotently for initial kernel layout setup.
 * Rejects any conflicting non-identity mapping.
 */
static vmm_status_t map_identity_page_idempotent(vmm_state_t *state,
                                                 uint32_t page_addr,
                                                 uint32_t flags)
{
    uint32_t existing_phys;
    vmm_status_t st = vmm_state_translate(state, page_addr, &existing_phys);

    if (st == VMM_OK) {
        uint32_t *pd;
        uint32_t *pt;
        uint32_t pd_idx = VMM_PDE_INDEX(page_addr);
        uint32_t pt_idx = VMM_PTE_INDEX(page_addr);

        if ((existing_phys & VMM_ADDR_MASK) != page_addr) {
            return VMM_ERR_ALREADY_MAPPED;
        }
        /* Upgrade permissions monotonically if a later required region needs writable. */
        pd = state->ops.phys_to_virt(state->pd_phys_addr, state->ops.ctx);
        pt = state->ops.phys_to_virt(pd[pd_idx] & VMM_ADDR_MASK, state->ops.ctx);
        if ((flags & VMM_FLAG_WRITABLE) != 0U && (pt[pt_idx] & VMM_FLAG_WRITABLE) == 0U) {
            pt[pt_idx] |= VMM_FLAG_WRITABLE;
            state->ops.invlpg(page_addr, state->ops.ctx);
        }
        return VMM_OK;
    }

    return vmm_state_map_page(state, page_addr, page_addr, flags);
}

static vmm_status_t map_identity_range(vmm_state_t *state,
                                       uint32_t start,
                                       uint32_t end,
                                       uint32_t flags)
{
    uint32_t start_page;
    uint32_t end_page;
    uint32_t addr;

    if (end <= start) {
        return VMM_ERR_INVALID_RANGE;
    }

    start_page = start & VMM_ADDR_MASK;
    end_page = ((end - 1U) & VMM_ADDR_MASK) + VMM_PAGE_SIZE;

    /* Detect wraparound when end is in the top 4 KiB page (0xFFFFF000..0xFFFFFFFF). */
    if (end_page <= start_page) {
        return VMM_ERR_OVERFLOW;
    }

    for (addr = start_page; addr < end_page; addr += VMM_PAGE_SIZE) {
        vmm_status_t st = map_identity_page_idempotent(state, addr, flags);
        if (st != VMM_OK) {
            return st;
        }
    }

    return VMM_OK;
}

static vmm_status_t map_identity_by_size(vmm_state_t *state,
                                         uint32_t start,
                                         uint32_t size,
                                         uint32_t flags)
{
    if (start == 0U || size == 0U) {
        return VMM_ERR_INVALID_RANGE;
    }
    if (size > (UINT32_MAX - start)) {
        return VMM_ERR_OVERFLOW;
    }
    return map_identity_range(state, start, start + size, flags);
}

static vmm_status_t verify_identity_page(const vmm_state_t *state, uint32_t addr)
{
    uint32_t phys = 0U;
    if (vmm_state_translate(state, addr, &phys) != VMM_OK || phys != addr) {
        return VMM_ERR_VALIDATION_FAILED;
    }
    return VMM_OK;
}

vmm_status_t vmm_state_setup_kernel_layout(vmm_state_t *state,
                                           const vmm_layout_params_t *params)
{
    vmm_status_t st;
    uint32_t pass;
    uint32_t *pd;
    uint32_t i;

    if (state == NULL || !state->initialized) {
        return VMM_ERR_NOT_INITIALIZED;
    }
    if (params == NULL) {
        return VMM_ERR_NULL_ARG;
    }

    /* 1. VGA text buffer (writable). */
    st = map_identity_by_size(state, params->vga_phys, params->vga_size,
                              VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
    if (st != VMM_OK) {
        return st;
    }

    /* 2. Kernel image: .text/.rodata supervisor RO, .data/.bss supervisor RW. */
    if (params->kernel_ro_end > params->kernel_start &&
        params->kernel_ro_end < params->kernel_end &&
        (params->kernel_ro_end & VMM_PAGE_MASK) == 0U) {
        st = map_identity_range(state, params->kernel_start, params->kernel_ro_end,
                                VMM_FLAG_PRESENT);
        if (st != VMM_OK) {
            return st;
        }
        st = map_identity_range(state, params->kernel_ro_end, params->kernel_end,
                                VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
        if (st != VMM_OK) {
            return st;
        }
    } else {
        st = map_identity_range(state, params->kernel_start, params->kernel_end,
                                VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
        if (st != VMM_OK) {
            return st;
        }
    }

    /* 3. Kernel stack. */
    st = map_identity_range(state, params->stack_start, params->stack_end,
                            VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
    if (st != VMM_OK) {
        return st;
    }

    /* 4. PMM bitmap backing frames. */
    st = map_identity_by_size(state, params->bitmap_phys, params->bitmap_size,
                              VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
    if (st != VMM_OK) {
        return st;
    }

    /* 5. Boot information structure & memory-map buffer (read-only). */
    st = map_identity_by_size(state, params->mbi_addr, params->mbi_size, VMM_FLAG_PRESENT);
    if (st != VMM_OK) {
        return st;
    }
    st = map_identity_by_size(state, params->mmap_addr, params->mmap_size, VMM_FLAG_PRESENT);
    if (st != VMM_OK) {
        return st;
    }

    /* 6. Identity-map the page directory itself. */
    st = map_identity_page_idempotent(state, state->pd_phys_addr,
                                      VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
    if (st != VMM_OK) {
        return st;
    }

    /*
     * 7. Fixpoint pass: ensure every allocated page-table frame is itself
     * identity-mapped (bounded to 8 passes).
     */
    for (pass = 0U; pass < 8U; pass++) {
        uint8_t added = 0U;
        pd = vmm_pd_ptr(state);
        if (pd == NULL) {
            return VMM_ERR_NULL_ARG;
        }
        for (i = 0U; i < VMM_RECURSIVE_PDE_INDEX; i++) {
            if ((pd[i] & VMM_FLAG_PRESENT) != 0U) {
                uint32_t pt_phys = pd[i] & VMM_ADDR_MASK;
                if (!vmm_state_is_mapped(state, pt_phys)) {
                    st = map_identity_page_idempotent(state, pt_phys,
                                                      VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE);
                    if (st != VMM_OK) {
                        return st;
                    }
                    added = 1U;
                }
            }
        }
        if (!added) {
            break;
        }
    }

    /* 8. Validate required identity mappings before permitting activation. */
    if (verify_identity_page(state, params->vga_phys) != VMM_OK ||
        verify_identity_page(state, params->kernel_start) != VMM_OK ||
        verify_identity_page(state, params->kernel_end - 1U) != VMM_OK ||
        verify_identity_page(state, params->stack_start) != VMM_OK ||
        verify_identity_page(state, params->stack_end - 1U) != VMM_OK ||
        verify_identity_page(state, params->bitmap_phys) != VMM_OK ||
        verify_identity_page(state, state->pd_phys_addr) != VMM_OK) {
        return VMM_ERR_VALIDATION_FAILED;
    }

    pd = vmm_pd_ptr(state);
    for (i = 0U; i < VMM_RECURSIVE_PDE_INDEX; i++) {
        if ((pd[i] & VMM_FLAG_PRESENT) != 0U) {
            if (verify_identity_page(state, pd[i] & VMM_ADDR_MASK) != VMM_OK) {
                return VMM_ERR_VALIDATION_FAILED;
            }
        }
    }

    return VMM_OK;
}

vmm_status_t vmm_state_activate(vmm_state_t *state)
{
    uint32_t cr0;
    uint32_t cr3;

    if (state == NULL || !state->initialized) {
        return VMM_ERR_NOT_INITIALIZED;
    }
    if (verify_identity_page(state, state->pd_phys_addr) != VMM_OK) {
        return VMM_ERR_VALIDATION_FAILED;
    }

    state->ops.load_cr3(state->pd_phys_addr, state->ops.ctx);
    state->ops.enable_paging(state->ops.ctx);

    cr0 = state->ops.read_cr0(state->ops.ctx);
    cr3 = state->ops.read_cr3(state->ops.ctx);
    if ((cr0 & VMM_CR0_PG) == 0U || (cr3 & VMM_ADDR_MASK) != state->pd_phys_addr) {
        state->status = VMM_ERR_ACTIVATION_FAILED;
        return state->status;
    }

    state->paging_enabled = 1U;
    state->status = VMM_OK;
    return VMM_OK;
}

vmm_status_t vmm_state_get_stats(const vmm_state_t *state, vmm_stats_t *out)
{
    if (state == NULL || out == NULL) {
        return VMM_ERR_NULL_ARG;
    }
    out->initialized = state->initialized;
    out->paging_enabled = state->paging_enabled;
    out->status = state->status;
    out->pd_phys_addr = state->pd_phys_addr;
    out->page_table_count = state->page_table_count;
    out->mapped_pages = state->mapped_pages;
    return state->status;
}

vmm_status_t vmm_init(void)
{
    uint32_t flags = vmm_irq_save();
    vmm_status_t st = vmm_state_init(&g_vmm, NULL);
    vmm_irq_restore(flags);
    return st;
}

vmm_status_t vmm_map_page(uint32_t virt_addr, uint32_t phys_addr, uint32_t flags_in)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_map_page(&g_vmm, virt_addr, phys_addr, flags_in);
    vmm_irq_restore(irq_flags);
    return st;
}

vmm_status_t vmm_unmap_page(uint32_t virt_addr)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_unmap_page(&g_vmm, virt_addr);
    vmm_irq_restore(irq_flags);
    return st;
}

vmm_status_t vmm_translate(uint32_t virt_addr, uint32_t *out_phys)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_translate(&g_vmm, virt_addr, out_phys);
    vmm_irq_restore(irq_flags);
    return st;
}

int vmm_is_mapped(uint32_t virt_addr)
{
    uint32_t irq_flags = vmm_irq_save();
    int mapped = vmm_state_is_mapped(&g_vmm, virt_addr);
    vmm_irq_restore(irq_flags);
    return mapped;
}

vmm_status_t vmm_setup_kernel_layout(const vmm_layout_params_t *params)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_setup_kernel_layout(&g_vmm, params);
    vmm_irq_restore(irq_flags);
    return st;
}

vmm_status_t vmm_activate(void)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_activate(&g_vmm);
    vmm_irq_restore(irq_flags);
    return st;
}

vmm_status_t vmm_get_stats(vmm_stats_t *out)
{
    uint32_t irq_flags = vmm_irq_save();
    vmm_status_t st = vmm_state_get_stats(&g_vmm, out);
    vmm_irq_restore(irq_flags);
    return st;
}

const char *vmm_status_str(vmm_status_t status)
{
    switch (status) {
    case VMM_OK:
        return "ok";
    case VMM_ERR_NOT_INITIALIZED:
        return "VMM not initialized";
    case VMM_ERR_NULL_ARG:
        return "null argument";
    case VMM_ERR_UNALIGNED_ADDR:
        return "unaligned address";
    case VMM_ERR_INVALID_FLAGS:
        return "invalid page flags";
    case VMM_ERR_INVALID_RANGE:
        return "invalid range";
    case VMM_ERR_RESERVED_RANGE:
        return "reserved internal VMM virtual range";
    case VMM_ERR_OVERFLOW:
        return "address overflow";
    case VMM_ERR_ALREADY_MAPPED:
        return "virtual page already mapped";
    case VMM_ERR_NOT_MAPPED:
        return "virtual page not mapped";
    case VMM_ERR_OUT_OF_FRAMES:
        return "PMM out of frames";
    case VMM_ERR_VALIDATION_FAILED:
        return "identity mapping validation failed";
    case VMM_ERR_ACTIVATION_FAILED:
        return "paging activation verification failed";
    default:
        return "unknown error";
    }
}

static void fmt_hex_u32(uint32_t value, char out[11])
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t i;

    out[0] = '0';
    out[1] = 'x';
    for (i = 0U; i < 8U; i++) {
        out[2U + i] = hex[(value >> ((7U - i) * 4U)) & 0x0FU];
    }
    out[10] = '\0';
}

static void fmt_dec_u32(uint32_t value, char out[11])
{
    char rev[10];
    uint32_t len = 0U;
    uint32_t i;

    if (value == 0U) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    while (value != 0U) {
        rev[len++] = (char)('0' + (value % 10U));
        value /= 10U;
    }
    for (i = 0U; i < len; i++) {
        out[i] = rev[len - 1U - i];
    }
    out[len] = '\0';
}

void vmm_report(const vmm_stats_t *stats, mmap_write_fn write_fn)
{
    char buf[11];

    if (write_fn == NULL) {
        return;
    }
    if (stats == NULL || !stats->initialized) {
        write_fn("VMM: disabled (");
        write_fn(stats == NULL ? "null stats" : vmm_status_str(stats->status));
        write_fn(")\n");
        return;
    }

    write_fn("VMM: pd=");
    fmt_hex_u32(stats->pd_phys_addr, buf);
    write_fn(buf);
    write_fn(" tables=");
    fmt_dec_u32(stats->page_table_count, buf);
    write_fn(buf);
    write_fn(" mapped_pages=");
    fmt_dec_u32(stats->mapped_pages, buf);
    write_fn(buf);
    write_fn(" paging=");
    write_fn(stats->paging_enabled ? "enabled" : "disabled");
    write_fn("\n");
}
