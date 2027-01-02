#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../heap.h"

/* Isolated aligned backing buffer for synthetic host heap tests. */
static uint8_t g_test_arena[HEAP_INITIAL_BYTES] __attribute__((aligned(4096)));

typedef struct mock_pmm_vmm {
    uint32_t next_phys;
    uint32_t alloc_calls;
    uint32_t free_calls;
    uint32_t map_calls;
    uint32_t unmap_calls;
    uint32_t fail_alloc_at; /* 0 = never fail */
    uint32_t fail_map_at;   /* 0 = never fail */
} mock_pmm_vmm_t;

static uint32_t mock_alloc(void *ctx)
{
    mock_pmm_vmm_t *m = (mock_pmm_vmm_t *)ctx;
    m->alloc_calls++;
    if (m->fail_alloc_at != 0U && m->alloc_calls == m->fail_alloc_at) {
        return PMM_ALLOC_FAIL;
    }
    uint32_t phys = m->next_phys;
    m->next_phys += VMM_PAGE_SIZE;
    return phys;
}

static pmm_status_t mock_free(uint32_t phys, void *ctx)
{
    mock_pmm_vmm_t *m = (mock_pmm_vmm_t *)ctx;
    (void)phys;
    m->free_calls++;
    return PMM_OK;
}

static vmm_status_t mock_map(uint32_t virt, uint32_t phys, uint32_t flags, void *ctx)
{
    mock_pmm_vmm_t *m = (mock_pmm_vmm_t *)ctx;
    (void)virt;
    (void)phys;
    (void)flags;
    m->map_calls++;
    if (m->fail_map_at != 0U && m->map_calls == m->fail_map_at) {
        return VMM_ERR_OUT_OF_FRAMES;
    }
    return VMM_OK;
}

static vmm_status_t mock_unmap(uint32_t virt, void *ctx)
{
    mock_pmm_vmm_t *m = (mock_pmm_vmm_t *)ctx;
    (void)virt;
    m->unmap_calls++;
    return VMM_OK;
}

static void mock_zero(uint32_t virt, void *ctx)
{
    (void)virt;
    (void)ctx;
}

static heap_ops_t make_arena_ops(void)
{
    heap_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.base_override = g_test_arena;
    ops.capacity_override = HEAP_INITIAL_BYTES;
    return ops;
}

/* Tests 1-10: Init, single/multi alloc, alignment, split, coalesce, reuse, zero, NULL. */
static void test_basic_split_coalesce_reuse(void)
{
    heap_state_t h;
    heap_ops_t ops = make_arena_ops();
    heap_stats_t s0, s1;
    void *a, *b, *c, *d;

    assert(heap_state_init(&h, &ops) == HEAP_OK);
    assert(heap_state_validate(&h) == HEAP_OK);
    assert(heap_state_get_stats(&h, &s0) == HEAP_OK);
    assert(s0.alloc_count == 0U && s0.block_count == 1U);
    assert(s0.free_payload_bytes == HEAP_INITIAL_BYTES - HEAP_HEADER_SIZE);

    assert(heap_state_alloc(&h, 0U) == NULL);
    assert(heap_state_free(&h, NULL) == HEAP_OK);

    a = heap_state_alloc(&h, 17U);  /* rounds up to 32 */
    b = heap_state_alloc(&h, 64U);
    c = heap_state_alloc(&h, 4096U);
    assert(a != NULL && b != NULL && c != NULL);
    assert(((uintptr_t)a % HEAP_ALIGNMENT) == 0U);
    assert(((uintptr_t)b % HEAP_ALIGNMENT) == 0U);
    assert(((uintptr_t)c % HEAP_ALIGNMENT) == 0U);
    assert((uint8_t *)a + 32U <= (uint8_t *)b);
    assert((uint8_t *)b + 64U <= (uint8_t *)c);

    memset(a, 0x11, 17U);
    memset(b, 0x22, 64U);
    memset(c, 0x33, 4096U);
    assert(((uint8_t *)a)[0] == 0x11 && ((uint8_t *)a)[16] == 0x11);
    assert(((uint8_t *)b)[63] == 0x22 && ((uint8_t *)c)[4095] == 0x33);

    /* Free middle, then neighbors -> must coalesce back to 1 block. */
    assert(heap_state_free(&h, b) == HEAP_OK);
    assert(heap_state_free(&h, a) == HEAP_OK);
    assert(heap_state_free(&h, c) == HEAP_OK);
    assert(heap_state_validate(&h) == HEAP_OK);
    assert(heap_state_get_stats(&h, &s1) == HEAP_OK);
    assert(s1.alloc_count == 0U && s1.block_count == 1U);
    assert(s1.free_payload_bytes == s0.free_payload_bytes);

    /* Reuse entire coalesced region. */
    d = heap_state_alloc(&h, s0.free_payload_bytes);
    assert(d != NULL);
    assert(heap_state_free(&h, d) == HEAP_OK);
    printf("PASS: test_basic_split_coalesce_reuse\n");
}

/* Tests 11-16: Double free, invalid/interior ptr, overflow, oversized, exhaustion. */
static void test_safety_and_exhaustion(void)
{
    heap_state_t h;
    heap_ops_t ops = make_arena_ops();
    void *p;
    void *q;

    assert(heap_state_init(&h, &ops) == HEAP_OK);
    p = heap_state_alloc(&h, 128U);
    assert(p != NULL);

    /* Invalid / interior / out-of-heap / double-free rejections. */
    assert(heap_state_free(&h, (uint8_t *)p + 1U) == HEAP_ERR_INVALID_PTR);
    assert(heap_state_free(&h, (uint8_t *)p + 16U) == HEAP_ERR_INVALID_PTR);
    assert(heap_state_free(&h, (void *)(uintptr_t)0x12345678U) == HEAP_ERR_INVALID_PTR);
    assert(heap_state_free(&h, p) == HEAP_OK);
    assert(heap_state_free(&h, p) == HEAP_ERR_DOUBLE_FREE);

    /* Overflow and oversized allocations preserve existing allocations. */
    p = heap_state_alloc(&h, 64U);
    assert(p != NULL);
    assert(heap_state_alloc(&h, SIZE_MAX) == NULL);
    assert(heap_state_alloc(&h, HEAP_INITIAL_BYTES * 2U) == NULL);
    assert(heap_state_validate(&h) == HEAP_OK);

    /* Exhaustion. */
    while ((q = heap_state_alloc(&h, 1024U)) != NULL) {
    }
    assert(heap_state_validate(&h) == HEAP_OK);
    printf("PASS: test_safety_and_exhaustion\n");
}

/* Test 18: Metadata corruption detection stops unsafe allocations. */
static void test_corruption_detection(void)
{
    heap_state_t h;
    heap_ops_t ops = make_arena_ops();
    heap_block_t *hdr;

    assert(heap_state_init(&h, &ops) == HEAP_OK);
    hdr = (heap_block_t *)(void *)g_test_arena;
    hdr->payload_size ^= 0x10U; /* Corrupt header without updating checksum. */

    assert(heap_state_validate(&h) == HEAP_ERR_CORRUPTED);
    assert(heap_state_alloc(&h, 32U) == NULL);
    assert(h.corrupted == 1U);
    printf("PASS: test_corruption_detection\n");
}

/* Tests 19-21: PMM exhaustion and VMM map failure rollback cleanly without leaks. */
static void test_init_failure_rollback(void)
{
    heap_state_t h;
    mock_pmm_vmm_t m;
    heap_ops_t ops;

    /* PMM exhaustion on 4th page. */
    memset(&m, 0, sizeof(m));
    m.next_phys = 0x00200000U;
    m.fail_alloc_at = 4U;
    memset(&ops, 0, sizeof(ops));
    ops.alloc_frame = mock_alloc;
    ops.free_frame = mock_free;
    ops.map_page = mock_map;
    ops.unmap_page = mock_unmap;
    ops.zero_page = mock_zero;
    ops.ctx = &m;

    assert(heap_state_init(&h, &ops) == HEAP_ERR_OUT_OF_FRAMES);
    assert(h.initialized == 0U);
    assert(m.unmap_calls == 3U && m.free_calls == 3U);

    /* VMM map failure on 3rd page (3rd allocated frame freed, 2 mapped rolled back). */
    memset(&m, 0, sizeof(m));
    m.next_phys = 0x00200000U;
    m.fail_map_at = 3U;
    assert(heap_state_init(&h, &ops) == HEAP_ERR_MAP_FAILED);
    assert(h.initialized == 0U);
    assert(m.unmap_calls == 2U && m.free_calls == 3U);
    printf("PASS: test_init_failure_rollback\n");
}

/* Tests 17, 23: Repeated allocation/free stress & fragmentation recovery. */
static void test_stress_fragmentation(void)
{
    heap_state_t h;
    heap_ops_t ops = make_arena_ops();
    void *ptrs[32];
    uint32_t round;
    uint32_t i;
    heap_stats_t s0, s1;

    assert(heap_state_init(&h, &ops) == HEAP_OK);
    assert(heap_state_get_stats(&h, &s0) == HEAP_OK);

    for (round = 0U; round < 50U; round++) {
        for (i = 0U; i < 32U; i++) {
            size_t sz = (size_t)(((i + round) % 16U) + 1U) * 32U;
            ptrs[i] = heap_state_alloc(&h, sz);
            assert(ptrs[i] != NULL);
            memset(ptrs[i], (int)(i + round), sz);
        }
        /* Free even slots first to create fragmentation, then odd slots. */
        for (i = 0U; i < 32U; i += 2U) {
            assert(heap_state_free(&h, ptrs[i]) == HEAP_OK);
        }
        for (i = 1U; i < 32U; i += 2U) {
            assert(heap_state_free(&h, ptrs[i]) == HEAP_OK);
        }
        assert(heap_state_validate(&h) == HEAP_OK);
    }

    assert(heap_state_get_stats(&h, &s1) == HEAP_OK);
    assert(s1.alloc_count == 0U && s1.block_count == 1U);
    assert(s1.free_payload_bytes == s0.free_payload_bytes);
    printf("PASS: test_stress_fragmentation\n");
}

int main(void)
{
    test_basic_split_coalesce_reuse();
    test_safety_and_exhaustion();
    test_corruption_detection();
    test_init_failure_rollback();
    test_stress_fragmentation();
    printf("All heap test suites passed.\n");
    return 0;
}
