#include "heap.h"

#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(heap_block_t) == HEAP_HEADER_SIZE,
               "heap_block_t must be exactly 32 bytes");
_Static_assert((HEAP_HEADER_SIZE % HEAP_ALIGNMENT) == 0U,
               "heap_block_t size must preserve 16-byte payload alignment");

static heap_state_t g_heap;

/*
 * Minimal single-core interrupt-reentry guard for heap metadata operations.
 * Saves EFLAGS, clears IF, and restores original EFLAGS. NOT SMP-safe.
 */
#if defined(__i386__)
static inline uint32_t heap_irq_save(void)
{
    uint32_t flags;
    __asm__ volatile ("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    return flags;
}

static inline void heap_irq_restore(uint32_t flags)
{
    __asm__ volatile ("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
}
#else
static inline uint32_t heap_irq_save(void) { return 0U; }
static inline void heap_irq_restore(uint32_t flags) { (void)flags; }
#endif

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

static vmm_status_t default_map_page(uint32_t virt, uint32_t phys, uint32_t flags, void *ctx)
{
    (void)ctx;
    return vmm_map_page(virt, phys, flags);
}

static vmm_status_t default_unmap_page(uint32_t virt, void *ctx)
{
    (void)ctx;
    return vmm_unmap_page(virt);
}

static void heap_zero_bytes(uint8_t *dst, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = 0U;
    }
}

static uint32_t block_checksum(const heap_block_t *b)
{
    return b->magic ^
           (b->payload_size * 0x9E3779B1U) ^
           (b->state + 0x517CC1B7U) ^
           (b->prev_offset ^ (b->next_offset << 1U));
}

static void block_seal(heap_block_t *b)
{
    b->magic = HEAP_BLOCK_MAGIC;
    b->reserved[0] = 0U;
    b->reserved[1] = 0U;
    b->checksum = block_checksum(b);
}

static heap_block_t *block_at(const heap_state_t *state, uint32_t offset)
{
    return (heap_block_t *)(void *)(state->base + offset);
}

static uint8_t align_size_up_16(size_t size, uint32_t *out)
{
    uint32_t s;
    if (size == 0U || size > (size_t)UINT32_MAX) {
        return 0U;
    }
    s = (uint32_t)size;
    if (s > (UINT32_MAX - (HEAP_ALIGNMENT - 1U))) {
        return 0U;
    }
    *out = (s + (HEAP_ALIGNMENT - 1U)) & ~(HEAP_ALIGNMENT - 1U);
    return 1U;
}

static void heap_fill_ops(heap_ops_t *dst, const heap_ops_t *src)
{
    if (src != NULL) {
        *dst = *src;
    } else {
        dst->alloc_frame = NULL;
        dst->free_frame = NULL;
        dst->map_page = NULL;
        dst->unmap_page = NULL;
        dst->zero_page = NULL;
        dst->base_override = NULL;
        dst->capacity_override = 0U;
        dst->ctx = NULL;
    }
    if (dst->alloc_frame == NULL) {
        dst->alloc_frame = default_alloc_frame;
    }
    if (dst->free_frame == NULL) {
        dst->free_frame = default_free_frame;
    }
    if (dst->map_page == NULL) {
        dst->map_page = default_map_page;
    }
    if (dst->unmap_page == NULL) {
        dst->unmap_page = default_unmap_page;
    }
}

static void rollback_mapped_pages(heap_state_t *state, uint32_t mapped_count)
{
    uint32_t i;
    for (i = mapped_count; i > 0U; i--) {
        uint32_t idx = i - 1U;
        uint32_t va = state->base_vaddr + (idx * VMM_PAGE_SIZE);
        uint32_t phys = state->mapped_phys[idx];

        /* Never free a physical frame until unmap succeeds. */
        if (state->ops.unmap_page(va, state->ops.ctx) == VMM_OK &&
            phys != PMM_ALLOC_FAIL) {
            (void)state->ops.free_frame(phys, state->ops.ctx);
        }
        state->mapped_phys[idx] = 0U;
    }
    state->backing_pages = 0U;
}

static heap_status_t heap_validate_walk(const heap_state_t *state,
                                        uint32_t *out_blocks,
                                        uint32_t *out_allocs,
                                        uint32_t *out_used,
                                        uint32_t *out_free)
{
    uint32_t max_steps;
    uint32_t step = 0U;
    uint32_t offset = 0U;
    uint32_t prev_off = HEAP_NO_OFFSET;
    uint32_t total_covered = 0U;
    uint32_t allocs = 0U;
    uint32_t used = 0U;
    uint32_t free_bytes = 0U;

    if (state == NULL || !state->initialized || state->base == NULL) {
        return HEAP_ERR_NOT_INITIALIZED;
    }
    if (state->capacity_bytes < (HEAP_HEADER_SIZE + HEAP_MIN_PAYLOAD)) {
        return HEAP_ERR_CORRUPTED;
    }

    max_steps = (state->capacity_bytes / (HEAP_HEADER_SIZE + HEAP_MIN_PAYLOAD)) + 1U;

    while (offset != HEAP_NO_OFFSET) {
        const heap_block_t *b;
        uint32_t span;
        uint32_t expected_next;

        if (++step > max_steps) {
            return HEAP_ERR_CORRUPTED; /* Cycle / traversal loop detected. */
        }
        if ((offset % HEAP_ALIGNMENT) != 0U) {
            return HEAP_ERR_CORRUPTED;
        }
        if (offset >= state->capacity_bytes ||
            (state->capacity_bytes - offset) < HEAP_HEADER_SIZE) {
            return HEAP_ERR_CORRUPTED;
        }

        b = block_at(state, offset);
        if (b->magic != HEAP_BLOCK_MAGIC || b->checksum != block_checksum(b)) {
            return HEAP_ERR_CORRUPTED;
        }
        if (b->state != HEAP_BLOCK_FREE && b->state != HEAP_BLOCK_USED) {
            return HEAP_ERR_CORRUPTED;
        }
        if (b->payload_size < HEAP_MIN_PAYLOAD ||
            (b->payload_size % HEAP_ALIGNMENT) != 0U) {
            return HEAP_ERR_CORRUPTED;
        }
        if (b->prev_offset != prev_off) {
            return HEAP_ERR_CORRUPTED;
        }
        if (b->payload_size > (UINT32_MAX - HEAP_HEADER_SIZE)) {
            return HEAP_ERR_CORRUPTED;
        }
        span = HEAP_HEADER_SIZE + b->payload_size;
        if (span > (state->capacity_bytes - offset)) {
            return HEAP_ERR_CORRUPTED;
        }

        expected_next = offset + span;
        if (expected_next == state->capacity_bytes) {
            if (b->next_offset != HEAP_NO_OFFSET) {
                return HEAP_ERR_CORRUPTED;
            }
        } else {
            if (b->next_offset != expected_next) {
                return HEAP_ERR_CORRUPTED;
            }
        }

        total_covered += span;
        if (b->state == HEAP_BLOCK_USED) {
            allocs++;
            used += b->payload_size;
        } else {
            free_bytes += b->payload_size;
        }

        prev_off = offset;
        offset = b->next_offset;
    }

    if (total_covered != state->capacity_bytes) {
        return HEAP_ERR_CORRUPTED;
    }
    if (allocs != state->alloc_count ||
        used != state->used_payload_bytes ||
        free_bytes != state->free_payload_bytes) {
        return HEAP_ERR_CORRUPTED;
    }

    if (out_blocks != NULL) {
        *out_blocks = step;
    }
    if (out_allocs != NULL) {
        *out_allocs = allocs;
    }
    if (out_used != NULL) {
        *out_used = used;
    }
    if (out_free != NULL) {
        *out_free = free_bytes;
    }
    return HEAP_OK;
}

heap_status_t heap_state_init(heap_state_t *state, const heap_ops_t *ops)
{
    uint32_t i;
    uint32_t capacity;
    uint32_t pages;
    heap_block_t *initial;

    if (state == NULL) {
        return HEAP_ERR_NULL_ARG;
    }

    heap_zero_bytes((uint8_t *)state, sizeof(*state));
    heap_fill_ops(&state->ops, ops);

    if (state->ops.base_override != NULL) {
        capacity = state->ops.capacity_override;
        if (capacity < (HEAP_HEADER_SIZE + HEAP_MIN_PAYLOAD) ||
            (capacity % HEAP_ALIGNMENT) != 0U) {
            state->status = HEAP_ERR_CORRUPTED;
            return state->status;
        }
        state->base = (uint8_t *)state->ops.base_override;
        state->base_vaddr = (uint32_t)(uintptr_t)state->ops.base_override;
        state->capacity_bytes = capacity;
        state->backing_pages = capacity / VMM_PAGE_SIZE;
    } else {
        capacity = HEAP_INITIAL_BYTES;
        pages = HEAP_INITIAL_PAGES;
        state->base_vaddr = HEAP_BASE_ADDR;
        state->base = (uint8_t *)(uintptr_t)HEAP_BASE_ADDR;

        /* Verify heap window stays strictly below recursive PDE 1023. */
        if (capacity > (VMM_RECURSIVE_BASE - HEAP_BASE_ADDR)) {
            state->status = HEAP_ERR_MAP_FAILED;
            return state->status;
        }

        for (i = 0U; i < pages; i++) {
            uint32_t va = HEAP_BASE_ADDR + (i * VMM_PAGE_SIZE);
            uint32_t phys = state->ops.alloc_frame(state->ops.ctx);

            if (phys == PMM_ALLOC_FAIL) {
                rollback_mapped_pages(state, i);
                state->status = HEAP_ERR_OUT_OF_FRAMES;
                return state->status;
            }
            if (state->ops.map_page(va, phys,
                                    VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE,
                                    state->ops.ctx) != VMM_OK) {
                (void)state->ops.free_frame(phys, state->ops.ctx);
                rollback_mapped_pages(state, i);
                state->status = HEAP_ERR_MAP_FAILED;
                return state->status;
            }
            state->mapped_phys[i] = phys;
            if (state->ops.zero_page != NULL) {
                state->ops.zero_page(va, state->ops.ctx);
            } else {
                heap_zero_bytes(state->base + (i * VMM_PAGE_SIZE), VMM_PAGE_SIZE);
            }
        }

        state->capacity_bytes = capacity;
        state->backing_pages = pages;
    }

    if (state->ops.base_override != NULL) {
        heap_zero_bytes(state->base, (size_t)state->capacity_bytes);
    }

    initial = block_at(state, 0U);
    initial->payload_size = state->capacity_bytes - HEAP_HEADER_SIZE;
    initial->state = HEAP_BLOCK_FREE;
    initial->prev_offset = HEAP_NO_OFFSET;
    initial->next_offset = HEAP_NO_OFFSET;
    block_seal(initial);

    state->alloc_count = 0U;
    state->used_payload_bytes = 0U;
    state->free_payload_bytes = initial->payload_size;
    state->initialized = 1U;
    state->corrupted = 0U;
    state->status = HEAP_OK;
    return HEAP_OK;
}

void *heap_state_alloc(heap_state_t *state, size_t size)
{
    uint32_t aligned;
    uint32_t offset = 0U;

    if (state == NULL || !state->initialized || state->corrupted) {
        return NULL;
    }
    if (!align_size_up_16(size, &aligned)) {
        return NULL;
    }
    if (heap_validate_walk(state, NULL, NULL, NULL, NULL) != HEAP_OK) {
        state->corrupted = 1U;
        state->status = HEAP_ERR_CORRUPTED;
        return NULL;
    }

    while (offset != HEAP_NO_OFFSET) {
        heap_block_t *b = block_at(state, offset);

        if (b->state == HEAP_BLOCK_FREE && b->payload_size >= aligned) {
            uint32_t remaining = b->payload_size - aligned;

            if (remaining >= (HEAP_HEADER_SIZE + HEAP_MIN_PAYLOAD)) {
                uint32_t new_off = offset + HEAP_HEADER_SIZE + aligned;
                uint32_t old_next = b->next_offset;
                heap_block_t *split = block_at(state, new_off);

                split->payload_size = remaining - HEAP_HEADER_SIZE;
                split->state = HEAP_BLOCK_FREE;
                split->prev_offset = offset;
                split->next_offset = old_next;
                block_seal(split);

                if (old_next != HEAP_NO_OFFSET) {
                    heap_block_t *after = block_at(state, old_next);
                    after->prev_offset = new_off;
                    block_seal(after);
                }

                b->payload_size = aligned;
                b->next_offset = new_off;
                state->free_payload_bytes -= (aligned + HEAP_HEADER_SIZE);
            } else {
                state->free_payload_bytes -= b->payload_size;
            }

            b->state = HEAP_BLOCK_USED;
            block_seal(b);
            state->alloc_count++;
            state->used_payload_bytes += b->payload_size;
            return (void *)(state->base + offset + HEAP_HEADER_SIZE);
        }

        offset = b->next_offset;
    }

    return NULL;
}

heap_status_t heap_state_free(heap_state_t *state, void *ptr)
{
    uintptr_t p;
    uintptr_t base_p;
    uint32_t target_payload_off;
    uint32_t offset = 0U;
    heap_block_t *target = NULL;

    if (ptr == NULL) {
        return HEAP_OK;
    }
    if (state == NULL || !state->initialized) {
        return HEAP_ERR_NOT_INITIALIZED;
    }
    if (state->corrupted) {
        return HEAP_ERR_CORRUPTED;
    }
    if (heap_validate_walk(state, NULL, NULL, NULL, NULL) != HEAP_OK) {
        state->corrupted = 1U;
        state->status = HEAP_ERR_CORRUPTED;
        return HEAP_ERR_CORRUPTED;
    }

    p = (uintptr_t)ptr;
    base_p = (uintptr_t)state->base;
    if (p < base_p || (p - base_p) >= (uintptr_t)state->capacity_bytes) {
        return HEAP_ERR_INVALID_PTR;
    }
    target_payload_off = (uint32_t)(p - base_p);
    if ((target_payload_off % HEAP_ALIGNMENT) != 0U ||
        target_payload_off < HEAP_HEADER_SIZE) {
        return HEAP_ERR_INVALID_PTR;
    }

    /* Validate pointer matches an exact block payload by walking from start. */
    while (offset != HEAP_NO_OFFSET) {
        heap_block_t *b = block_at(state, offset);
        if (offset + HEAP_HEADER_SIZE == target_payload_off) {
            target = b;
            break;
        }
        offset = b->next_offset;
    }

    if (target == NULL) {
        return HEAP_ERR_INVALID_PTR; /* Interior or forged pointer. */
    }
    if (target->state == HEAP_BLOCK_FREE) {
        return HEAP_ERR_DOUBLE_FREE;
    }

    target->state = HEAP_BLOCK_FREE;
    block_seal(target);
    state->alloc_count--;
    state->used_payload_bytes -= target->payload_size;
    state->free_payload_bytes += target->payload_size;

    /* Coalesce with next free block. */
    if (target->next_offset != HEAP_NO_OFFSET) {
        heap_block_t *next = block_at(state, target->next_offset);
        if (next->state == HEAP_BLOCK_FREE) {
            uint32_t next_next = next->next_offset;
            target->payload_size += HEAP_HEADER_SIZE + next->payload_size;
            target->next_offset = next_next;
            state->free_payload_bytes += HEAP_HEADER_SIZE;
            block_seal(target);

            if (next_next != HEAP_NO_OFFSET) {
                heap_block_t *after = block_at(state, next_next);
                after->prev_offset = offset;
                block_seal(after);
            }
        }
    }

    /* Coalesce with previous free block. */
    if (target->prev_offset != HEAP_NO_OFFSET) {
        uint32_t prev_off = target->prev_offset;
        heap_block_t *prev = block_at(state, prev_off);
        if (prev->state == HEAP_BLOCK_FREE) {
            uint32_t next_off = target->next_offset;
            prev->payload_size += HEAP_HEADER_SIZE + target->payload_size;
            prev->next_offset = next_off;
            state->free_payload_bytes += HEAP_HEADER_SIZE;
            block_seal(prev);

            if (next_off != HEAP_NO_OFFSET) {
                heap_block_t *after = block_at(state, next_off);
                after->prev_offset = prev_off;
                block_seal(after);
            }
        }
    }

    return HEAP_OK;
}

heap_status_t heap_state_validate(const heap_state_t *state)
{
    return heap_validate_walk(state, NULL, NULL, NULL, NULL);
}

heap_status_t heap_state_get_stats(const heap_state_t *state, heap_stats_t *out)
{
    uint32_t blocks = 0U;

    if (state == NULL || out == NULL) {
        return HEAP_ERR_NULL_ARG;
    }

    heap_zero_bytes((uint8_t *)out, sizeof(*out));
    out->initialized = state->initialized;
    out->corrupted = state->corrupted;
    out->status = state->status;
    out->base_addr = state->base_vaddr;
    out->capacity_bytes = state->capacity_bytes;
    out->backing_pages = state->backing_pages;
    out->alloc_count = state->alloc_count;
    out->used_payload_bytes = state->used_payload_bytes;
    out->free_payload_bytes = state->free_payload_bytes;

    if (state->initialized && !state->corrupted) {
        if (heap_validate_walk(state, &blocks, NULL, NULL, NULL) == HEAP_OK) {
            out->block_count = blocks;
        } else {
            out->corrupted = 1U;
            out->status = HEAP_ERR_CORRUPTED;
        }
    }
    return out->status;
}

heap_status_t heap_init(void)
{
    uint32_t irq = heap_irq_save();
    heap_status_t st = heap_state_init(&g_heap, NULL);
    heap_irq_restore(irq);
    return st;
}

void *kmalloc(size_t size)
{
    uint32_t irq = heap_irq_save();
    void *ptr = heap_state_alloc(&g_heap, size);
    heap_irq_restore(irq);
    return ptr;
}

heap_status_t kfree(void *ptr)
{
    uint32_t irq = heap_irq_save();
    heap_status_t st = heap_state_free(&g_heap, ptr);
    heap_irq_restore(irq);
    return st;
}

heap_status_t heap_get_stats(heap_stats_t *out)
{
    uint32_t irq = heap_irq_save();
    heap_status_t st = heap_state_get_stats(&g_heap, out);
    heap_irq_restore(irq);
    return st;
}

heap_status_t heap_validate(void)
{
    uint32_t irq = heap_irq_save();
    heap_status_t st = heap_state_validate(&g_heap);
    heap_irq_restore(irq);
    return st;
}

const char *heap_status_str(heap_status_t status)
{
    switch (status) {
    case HEAP_OK:
        return "ok";
    case HEAP_ERR_NOT_INITIALIZED:
        return "heap not initialized";
    case HEAP_ERR_NULL_ARG:
        return "null argument";
    case HEAP_ERR_OUT_OF_FRAMES:
        return "PMM out of frames";
    case HEAP_ERR_MAP_FAILED:
        return "VMM map failed";
    case HEAP_ERR_INVALID_PTR:
        return "invalid pointer";
    case HEAP_ERR_DOUBLE_FREE:
        return "double free";
    case HEAP_ERR_CORRUPTED:
        return "heap metadata corrupted";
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

void heap_report(const heap_stats_t *stats, mmap_write_fn write_fn)
{
    char buf[11];

    if (write_fn == NULL) {
        return;
    }
    if (stats == NULL || !stats->initialized) {
        write_fn("HEAP: disabled (");
        write_fn(stats == NULL ? "null stats" : heap_status_str(stats->status));
        write_fn(")\n");
        return;
    }

    write_fn("HEAP: base=");
    fmt_hex_u32(stats->base_addr, buf);
    write_fn(buf);
    write_fn(" cap=");
    fmt_dec_u32(stats->capacity_bytes, buf);
    write_fn(buf);
    write_fn("B pages=");
    fmt_dec_u32(stats->backing_pages, buf);
    write_fn(buf);
    write_fn(" allocs=");
    fmt_dec_u32(stats->alloc_count, buf);
    write_fn(buf);
    write_fn(" free=");
    fmt_dec_u32(stats->free_payload_bytes, buf);
    write_fn(buf);
    write_fn("B valid=");
    write_fn(stats->corrupted ? "no" : "yes");
    write_fn("\n");
}
