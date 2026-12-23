#include "heap.h"
#include "mem.h"

struct heap_block {
    uint32_t size;
    uint32_t free;
    struct heap_block *next;
};

static struct heap_block *heap_head;
static uint32_t heap_pages;

static struct heap_block *heap_grow(void) {
    struct heap_block *blk = (struct heap_block *)pmm_alloc_page();
    if (!blk) {
        return (struct heap_block *)0;
    }
    blk->size = PAGE_SIZE - (uint32_t)sizeof(struct heap_block);
    blk->free = 1U;
    blk->next = (struct heap_block *)0;
    heap_pages++;

    if (!heap_head) {
        heap_head = blk;
    } else {
        struct heap_block *cur = heap_head;
        while (cur->next) {
            cur = cur->next;
        }
        cur->next = blk;
    }
    return blk;
}

void heap_init(void) {
    heap_head = (struct heap_block *)0;
    heap_pages = 0;
    (void)heap_grow();
}

void *kmalloc(uint32_t size) {
    struct heap_block *cur;
    uint32_t hdr = (uint32_t)sizeof(struct heap_block);

    if (size == 0) {
        return (void *)0;
    }
    size = (size + 7U) & ~7U;
    if (size > PAGE_SIZE - hdr) {
        return (void *)0;
    }

    cur = heap_head;
    while (cur) {
        if (cur->free && cur->size >= size) {
            break;
        }
        cur = cur->next;
    }

    if (!cur) {
        cur = heap_grow();
        if (!cur) {
            return (void *)0;
        }
    }

    if (cur->size >= size + hdr + 8U) {
        struct heap_block *split = (struct heap_block *)((uint8_t *)cur + hdr + size);
        split->size = cur->size - size - hdr;
        split->free = 1U;
        split->next = cur->next;
        cur->size = size;
        cur->next = split;
    }

    cur->free = 0U;
    return (void *)((uint8_t *)cur + hdr);
}

void kfree(void *ptr) {
    struct heap_block *blk;
    struct heap_block *cur;
    uint32_t hdr = (uint32_t)sizeof(struct heap_block);

    if (!ptr) {
        return;
    }

    blk = (struct heap_block *)((uint8_t *)ptr - hdr);
    blk->free = 1U;

    cur = heap_head;
    while (cur && cur->next) {
        uint8_t *end = (uint8_t *)cur + hdr + cur->size;
        if (cur->free && cur->next->free && end == (uint8_t *)cur->next) {
            cur->size += hdr + cur->next->size;
            cur->next = cur->next->next;
        } else {
            cur = cur->next;
        }
    }
}

uint32_t heap_get_free_bytes(void) {
    struct heap_block *cur = heap_head;
    uint32_t total = 0;
    while (cur) {
        if (cur->free) {
            total += cur->size;
        }
        cur = cur->next;
    }
    return total;
}

uint32_t heap_get_pages(void) {
    return heap_pages;
}
