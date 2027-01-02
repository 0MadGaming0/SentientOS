#ifndef SENTIENTOS_PMM_H
#define SENTIENTOS_PMM_H

#include <stddef.h>
#include <stdint.h>

#include "memory_map.h"

#define PMM_FRAME_SIZE          4096U
#define PMM_FRAME_SHIFT         12U
#define PMM_FRAME_MASK          (PMM_FRAME_SIZE - 1U)

/* Physical frame 0 (0x00000000) is always reserved below 1 MiB. */
#define PMM_ALLOC_FAIL          0U

/* Hard 32-bit physical management limits (no silent truncation above 4 GiB). */
#define PMM_MAX_ADDRESS_U64     0x100000000ULL
#define PMM_MAX_MANAGED_FRAMES  (1024U * 1024U) /* 4 GiB / 4 KiB */
#define PMM_LOW_MEMORY_END      0x00100000U

/* Safety bounds for bootloader structures and reservation tracking. */
#define PMM_MAX_RESERVATIONS    128U
#define PMM_MAX_STR_LEN         4096U
#define PMM_MAX_MODULES         64U
#define PMM_MODULE_DESC_SIZE    16U

typedef enum pmm_status {
    PMM_OK = 0,
    PMM_ERR_NOT_INITIALIZED,
    PMM_ERR_NULL_ARG,
    PMM_ERR_BAD_MAGIC,
    PMM_ERR_INVALID_MMAP,
    PMM_ERR_INVALID_BOUNDS,
    PMM_ERR_OVERFLOW,
    PMM_ERR_UNSUPPORTED_BOOT_STRUCT,
    PMM_ERR_BAD_BOOT_STRUCT,
    PMM_ERR_TOO_MANY_RESERVATIONS,
    PMM_ERR_NO_USABLE_MEMORY,
    PMM_ERR_NO_BITMAP_SPACE,
    PMM_ERR_BITMAP_STORAGE_TOO_SMALL,
    PMM_ERR_OUT_OF_MEMORY,
    PMM_ERR_UNALIGNED_ADDR,
    PMM_ERR_OUT_OF_RANGE,
    PMM_ERR_DOUBLE_FREE,
    PMM_ERR_RESERVED_FRAME
} pmm_status_t;

typedef struct pmm_frame_range {
    uint32_t start_frame; /* Inclusive. */
    uint32_t end_frame;   /* Exclusive: start_frame < end_frame. */
} pmm_frame_range_t;

/*
 * Optional translation callback for reading physical bootloader structures.
 * Kernel passes NULL for identity-mapped physical access (paging disabled).
 * Host unit tests supply an isolated buffer lookup callback.
 */
typedef const uint8_t *(*pmm_phys_reader_fn)(uint32_t phys_addr,
                                             uint32_t length,
                                             void *ctx);

typedef struct pmm_config {
    uint32_t           multiboot_magic;
    uint32_t           mbi_addr;
    uint32_t           kernel_start;
    uint32_t           kernel_end;
    uint32_t           stack_start;
    uint32_t           stack_end;
    /* Optional isolated bitmap storage for host unit tests (NULL in kernel). */
    uint8_t           *bitmap_storage;
    uint32_t           bitmap_storage_size;
    /* Optional physical memory reader for host unit tests (NULL in kernel). */
    pmm_phys_reader_fn phys_reader;
    void              *phys_reader_ctx;
} pmm_config_t;

typedef struct pmm_stats {
    uint8_t      initialized;
    pmm_status_t status;
    uint32_t     total_frames;
    uint32_t     used_frames;
    uint32_t     free_frames;
    uint32_t     bitmap_phys_addr;
    uint32_t     bitmap_size_bytes;
    uint32_t     bitmap_frames;
    uint32_t     reserved_range_count;
    uint8_t      ignored_above_4g;
} pmm_stats_t;

typedef struct pmm_state {
    uint8_t           initialized;
    pmm_status_t      status;
    uint8_t          *bitmap;
    uint32_t          bitmap_phys_addr;
    uint32_t          bitmap_size_bytes;
    uint32_t          bitmap_frames;
    uint32_t          total_frames;
    uint32_t          used_frames;
    uint32_t          free_frames;
    uint32_t          next_search_frame;
    uint32_t          reserved_range_count;
    uint8_t           ignored_above_4g;
    pmm_frame_range_t reserved_ranges[PMM_MAX_RESERVATIONS];
} pmm_state_t;

/* Default global kernel PMM interface. */
pmm_status_t pmm_init(const mmap_info_t *mmap,
                      const multiboot_info_t *mbi,
                      const pmm_config_t *cfg);
uint32_t     pmm_alloc_frame(void);
pmm_status_t pmm_free_frame(uint32_t phys_addr);
int          pmm_is_frame_used(uint32_t phys_addr);
pmm_status_t pmm_get_stats(pmm_stats_t *out);
const char  *pmm_status_str(pmm_status_t status);
void         pmm_report(const pmm_stats_t *stats, mmap_write_fn write_fn);

/* Isolated instance interface for synthetic host testing. */
pmm_status_t pmm_state_init(pmm_state_t *state,
                            const mmap_info_t *mmap,
                            const multiboot_info_t *mbi,
                            const pmm_config_t *cfg);
uint32_t     pmm_state_alloc_frame(pmm_state_t *state);
pmm_status_t pmm_state_free_frame(pmm_state_t *state, uint32_t phys_addr);
int          pmm_state_is_frame_used(const pmm_state_t *state, uint32_t phys_addr);
pmm_status_t pmm_state_get_stats(const pmm_state_t *state, pmm_stats_t *out);

#endif /* SENTIENTOS_PMM_H */
