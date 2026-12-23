#include "mem.h"

#define PMM_TOTAL_FRAMES  4096U              /* 16 MiB @ 4 KiB/page */
#define PMM_BITMAP_BYTES  (PMM_TOTAL_FRAMES / 8U)
#define PMM_RESERVED_LOW  256U               /* First 1 MiB reserved */

static uint8_t pmm_bitmap[PMM_BITMAP_BYTES];
static uint32_t pmm_free_count;

static inline void bm_set(uint32_t frame) {
    pmm_bitmap[frame >> 3] |= (uint8_t)(1U << (frame & 7U));
}

static inline void bm_clear(uint32_t frame) {
    pmm_bitmap[frame >> 3] &= (uint8_t)~(1U << (frame & 7U));
}

static inline int bm_test(uint32_t frame) {
    return (pmm_bitmap[frame >> 3] >> (frame & 7U)) & 1U;
}

void pmm_init(void) {
    uint32_t i;
    for (i = 0; i < PMM_BITMAP_BYTES; i++) {
        pmm_bitmap[i] = 0;
    }
    for (i = 0; i < PMM_RESERVED_LOW; i++) {
        bm_set(i);
    }
    pmm_free_count = PMM_TOTAL_FRAMES - PMM_RESERVED_LOW;
}

void *pmm_alloc_page(void) {
    uint32_t i;
    for (i = PMM_RESERVED_LOW; i < PMM_TOTAL_FRAMES; i++) {
        if (!bm_test(i)) {
            bm_set(i);
            pmm_free_count--;
            return (void *)(i * PAGE_SIZE);
        }
    }
    return (void *)0;
}

void pmm_free_page(void *addr) {
    uint32_t frame = (uint32_t)addr / PAGE_SIZE;
    if (frame < PMM_RESERVED_LOW || frame >= PMM_TOTAL_FRAMES) {
        return;
    }
    if (bm_test(frame)) {
        bm_clear(frame);
        pmm_free_count++;
    }
}

uint32_t pmm_get_total_pages(void) {
    return PMM_TOTAL_FRAMES;
}

uint32_t pmm_get_free_pages(void) {
    return pmm_free_count;
}
