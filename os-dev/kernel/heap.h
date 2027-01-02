#ifndef SENTIENTOS_HEAP_H
#define SENTIENTOS_HEAP_H

#include <stddef.h>
#include <stdint.h>

#include "memory_map.h"
#include "pmm.h"
#include "vmm.h"

/*
 * Kernel heap virtual layout (32-bit non-PAE, supervisor-only RW):
 *
 *   0xCFFFF000..0xD0000000  Unmapped lower guard page
 *   0xD0000000..0xD0010000  Initial fixed heap capacity (64 KiB, 16 x 4 KiB pages)
 *   0xD0010000..0xD0011000  Unmapped upper guard page
 *   (Reserved window: 0xD0000000..0xD0100000 = 1 MiB max planned capacity;
 *    P4.4.5 implements the fixed 64 KiB backing window. kfree() returns memory
 *    to the heap free list only and does not unmap/free backing frames to PMM.)
 */
#define HEAP_BASE_ADDR       0xD0000000U
#define HEAP_INITIAL_PAGES   16U
#define HEAP_INITIAL_BYTES   (HEAP_INITIAL_PAGES * VMM_PAGE_SIZE) /* 64 KiB */
#define HEAP_MAX_BYTES       0x00100000U                          /* 1 MiB planned */

#define HEAP_ALIGNMENT       16U
#define HEAP_MIN_PAYLOAD     16U
#define HEAP_HEADER_SIZE     32U
#define HEAP_NO_OFFSET       0xFFFFFFFFU
#define HEAP_BLOCK_MAGIC     0x53484541U /* "SHEA" */
#define HEAP_BLOCK_FREE      0U
#define HEAP_BLOCK_USED      1U

typedef enum heap_status {
    HEAP_OK = 0,
    HEAP_ERR_NOT_INITIALIZED,
    HEAP_ERR_NULL_ARG,
    HEAP_ERR_OUT_OF_FRAMES,
    HEAP_ERR_MAP_FAILED,
    HEAP_ERR_INVALID_PTR,
    HEAP_ERR_DOUBLE_FREE,
    HEAP_ERR_CORRUPTED
} heap_status_t;

/* Fixed 32-byte header (identical layout on both 32-bit and 64-bit hosts). */
typedef struct heap_block {
    uint32_t magic;
    uint32_t payload_size;
    uint32_t state;
    uint32_t prev_offset;
    uint32_t next_offset;
    uint32_t checksum;
    uint32_t reserved[2];
} heap_block_t;

typedef struct heap_ops {
    uint32_t     (*alloc_frame)(void *ctx);
    pmm_status_t (*free_frame)(uint32_t phys_addr, void *ctx);
    vmm_status_t (*map_page)(uint32_t virt_addr, uint32_t phys_addr, uint32_t flags, void *ctx);
    vmm_status_t (*unmap_page)(uint32_t virt_addr, void *ctx);
    void         (*zero_page)(uint32_t virt_addr, void *ctx); /* Optional for mock host tests. */
    void          *base_override; /* Optional synthetic buffer for host tests (NULL in kernel). */
    uint32_t       capacity_override;
    void          *ctx;
} heap_ops_t;

typedef struct heap_stats {
    uint8_t       initialized;
    uint8_t       corrupted;
    heap_status_t status;
    uint32_t      base_addr;
    uint32_t      capacity_bytes;
    uint32_t      backing_pages;
    uint32_t      block_count;
    uint32_t      alloc_count;
    uint32_t      used_payload_bytes;
    uint32_t      free_payload_bytes;
} heap_stats_t;

typedef struct heap_state {
    uint8_t       initialized;
    uint8_t       corrupted;
    heap_status_t status;
    uint8_t      *base;
    uint32_t      base_vaddr;
    uint32_t      capacity_bytes;
    uint32_t      backing_pages;
    uint32_t      mapped_phys[HEAP_INITIAL_PAGES];
    uint32_t      alloc_count;
    uint32_t      used_payload_bytes;
    uint32_t      free_payload_bytes;
    heap_ops_t    ops;
} heap_state_t;

/* Default global kernel heap API. */
heap_status_t heap_init(void);
void         *kmalloc(size_t size);
heap_status_t kfree(void *ptr);
heap_status_t heap_get_stats(heap_stats_t *out);
heap_status_t heap_validate(void);
const char   *heap_status_str(heap_status_t status);
void          heap_report(const heap_stats_t *stats, mmap_write_fn write_fn);

/* Isolated state API for synthetic host unit tests. */
heap_status_t heap_state_init(heap_state_t *state, const heap_ops_t *ops);
void         *heap_state_alloc(heap_state_t *state, size_t size);
heap_status_t heap_state_free(heap_state_t *state, void *ptr);
heap_status_t heap_state_validate(const heap_state_t *state);
heap_status_t heap_state_get_stats(const heap_state_t *state, heap_stats_t *out);

#endif /* SENTIENTOS_HEAP_H */
