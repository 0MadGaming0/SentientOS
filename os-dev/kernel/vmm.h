#ifndef SENTIENTOS_VMM_H
#define SENTIENTOS_VMM_H

#include <stddef.h>
#include <stdint.h>

#include "memory_map.h"
#include "pmm.h"

#define VMM_PAGE_SIZE           4096U
#define VMM_PAGE_SHIFT          12U
#define VMM_PAGE_MASK           (VMM_PAGE_SIZE - 1U)
#define VMM_ADDR_MASK           0xFFFFF000U
#define VMM_FLAGS_MASK          0x00000FFFU
#define VMM_ENTRIES_PER_TABLE   1024U

/* x86 32-bit non-PAE PDE/PTE flag bits. */
#define VMM_FLAG_PRESENT        (1U << 0)
#define VMM_FLAG_WRITABLE       (1U << 1)
#define VMM_FLAG_USER           (1U << 2)
#define VMM_ALLOWED_MAP_FLAGS   (VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE | VMM_FLAG_USER)

#define VMM_CR0_PG              0x80000000U

#define VMM_PDE_INDEX(va)       (((va) >> 22U) & 0x3FFU)
#define VMM_PTE_INDEX(va)       (((va) >> 12U) & 0x3FFU)

/*
 * Recursive page-directory mapping (supervisor-only, PDE 1023):
 *   0xFFC00000..0xFFFFEFFF  Page table for PDE i at 0xFFC00000 + i * 0x1000
 *   0xFFFFF000..0xFFFFFFFF  Active page directory itself (PDE 1023 -> PD)
 *
 * Reserved exclusively for internal VMM access. Public map/unmap APIs reject
 * any virtual address >= VMM_RECURSIVE_BASE.
 */
#define VMM_RECURSIVE_PDE_INDEX 1023U
#define VMM_RECURSIVE_BASE      0xFFC00000U
#define VMM_RECURSIVE_PD_VADDR  0xFFFFF000U
#define VMM_RECURSIVE_PT_VADDR(pd_idx) (VMM_RECURSIVE_BASE + ((pd_idx) << VMM_PAGE_SHIFT))

/*
 * Dedicated single-page temporary alias inside bootstrap PT 0 (supervisor RW).
 * Used only while interrupts are disabled to zero newly allocated PT frames
 * BEFORE publishing their PDE as present. Protected from public map/unmap.
 */
#define VMM_TEMP_ZERO_VADDR     0x003FF000U

/*
 * Initial conservative identity-mapped layout (P4.4.3, no higher-half move):
 *
 *   Region                  Permissions         Notes
 *   ----------------------  ------------------  --------------------------------
 *   0x000B8000..0x000B9000  Present | Writable  VGA text buffer (1 page)
 *   [_kernel_start, _end)   Present | Writable  Code/rodata/data/bss/stack
 *   [stack_bottom, top)     Present | Writable  16 KiB kernel stack (in .bss)
 *   [bitmap, +size)         Present | Writable  PMM bitmap backing frame(s)
 *   [mbi_addr, +116)        Present             Multiboot v1 info structure
 *   [mmap_addr, +len)       Present             Multiboot memory-map buffer
 *   [pd_phys, +4096)        Present | Writable  Active page directory
 *   [pt_phys, +4096) each   Present | Writable  Initial bootstrap page tables
 *   0xFFC00000..0xFFFFFFFF  Present | Writable  Recursive PD/PT window (PDE 1023,
 *                                               supervisor-only, reserved)
 *
 *   Note: All 4 GiB is intentionally NOT identity-mapped. Splitting .text/.rodata
 *   as read-only/non-exec (W^X) is deferred to a future hardening milestone.
 */

typedef enum vmm_status {
    VMM_OK = 0,
    VMM_ERR_NOT_INITIALIZED,
    VMM_ERR_NULL_ARG,
    VMM_ERR_UNALIGNED_ADDR,
    VMM_ERR_INVALID_FLAGS,
    VMM_ERR_INVALID_RANGE,
    VMM_ERR_RESERVED_RANGE,
    VMM_ERR_OVERFLOW,
    VMM_ERR_ALREADY_MAPPED,
    VMM_ERR_NOT_MAPPED,
    VMM_ERR_OUT_OF_FRAMES,
    VMM_ERR_VALIDATION_FAILED,
    VMM_ERR_ACTIVATION_FAILED
} vmm_status_t;

/*
 * Injectable backend so host unit tests run completely isolated from real
 * physical memory and privileged CPU instructions (CR0/CR3/INVLPG).
 * Kernel defaults (NULL callbacks) use PMM + identity-mapped RAM + paging.asm.
 */
typedef struct vmm_ops {
    uint32_t     (*alloc_frame)(void *ctx);
    pmm_status_t (*free_frame)(uint32_t phys_addr, void *ctx);
    uint32_t    *(*phys_to_virt)(uint32_t phys_addr, void *ctx);
    void         (*invlpg)(uint32_t virt_addr, void *ctx);
    void         (*load_cr3)(uint32_t pd_phys, void *ctx);
    void         (*enable_paging)(void *ctx);
    uint32_t     (*read_cr0)(void *ctx);
    uint32_t     (*read_cr3)(void *ctx);
    void          *ctx;
} vmm_ops_t;

typedef struct vmm_stats {
    uint8_t      initialized;
    uint8_t      paging_enabled;
    vmm_status_t status;
    uint32_t     pd_phys_addr;
    uint32_t     page_table_count;
    uint32_t     mapped_pages;
} vmm_stats_t;

typedef struct vmm_state {
    uint8_t      initialized;
    uint8_t      paging_enabled;
    vmm_status_t status;
    uint32_t     pd_phys_addr;
    uint32_t     page_table_count;
    uint32_t     mapped_pages;
    vmm_ops_t    ops;
} vmm_state_t;

typedef struct vmm_layout_params {
    uint32_t vga_phys;
    uint32_t vga_size;
    uint32_t kernel_start;
    uint32_t kernel_end;
    uint32_t kernel_ro_end; /* Optional: end of page-aligned .text+.rodata (0 = all RW). */
    uint32_t stack_start;
    uint32_t stack_end;
    uint32_t bitmap_phys;
    uint32_t bitmap_size;
    uint32_t mbi_addr;
    uint32_t mbi_size;
    uint32_t mmap_addr;
    uint32_t mmap_size;
} vmm_layout_params_t;

/* Default global kernel VMM API. */
vmm_status_t vmm_init(void);
vmm_status_t vmm_map_page(uint32_t virt_addr, uint32_t phys_addr, uint32_t flags);
vmm_status_t vmm_unmap_page(uint32_t virt_addr);
vmm_status_t vmm_translate(uint32_t virt_addr, uint32_t *out_phys);
int          vmm_is_mapped(uint32_t virt_addr);
vmm_status_t vmm_setup_kernel_layout(const vmm_layout_params_t *params);
vmm_status_t vmm_activate(void);
vmm_status_t vmm_get_stats(vmm_stats_t *out);
const char  *vmm_status_str(vmm_status_t status);
void         vmm_report(const vmm_stats_t *stats, mmap_write_fn write_fn);

/* Isolated state API for synthetic host unit tests. */
vmm_status_t vmm_state_init(vmm_state_t *state, const vmm_ops_t *ops);
vmm_status_t vmm_state_map_page(vmm_state_t *state,
                                uint32_t virt_addr,
                                uint32_t phys_addr,
                                uint32_t flags);
vmm_status_t vmm_state_unmap_page(vmm_state_t *state, uint32_t virt_addr);
vmm_status_t vmm_state_translate(const vmm_state_t *state,
                                 uint32_t virt_addr,
                                 uint32_t *out_phys);
int          vmm_state_is_mapped(const vmm_state_t *state, uint32_t virt_addr);
vmm_status_t vmm_state_setup_kernel_layout(vmm_state_t *state,
                                           const vmm_layout_params_t *params);
vmm_status_t vmm_state_activate(vmm_state_t *state);
vmm_status_t vmm_state_get_stats(const vmm_state_t *state, vmm_stats_t *out);

#endif /* SENTIENTOS_VMM_H */
