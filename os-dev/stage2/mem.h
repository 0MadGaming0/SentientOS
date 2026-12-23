#ifndef STAGE2_MEM_H
#define STAGE2_MEM_H

#include <stdint.h>

#define PAGE_SIZE 4096U

void pmm_init(void);
void *pmm_alloc_page(void);
void pmm_free_page(void *addr);
uint32_t pmm_get_total_pages(void);
uint32_t pmm_get_free_pages(void);

#endif
