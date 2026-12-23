#ifndef STAGE2_HEAP_H
#define STAGE2_HEAP_H

#include <stdint.h>

void heap_init(void);
void *kmalloc(uint32_t size);
void kfree(void *ptr);
uint32_t heap_get_free_bytes(void);
uint32_t heap_get_pages(void);

#endif
