#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../memory_map.h"

/* Minimal capture buffer for testing mmap_report output. */
static char g_capture[8192];
static size_t g_capture_len;

static void capture_reset(void)
{
    g_capture[0] = '\0';
    g_capture_len = 0U;
}

static void capture_write(const char *s)
{
    size_t n = strlen(s);
    if (g_capture_len + n < sizeof(g_capture)) {
        memcpy(g_capture + g_capture_len, s, n);
        g_capture_len += n;
        g_capture[g_capture_len] = '\0';
    }
}

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void put_u64_le(uint8_t *p, uint64_t v)
{
    put_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_u32_le(p + 4U, (uint32_t)(v >> 32U));
}

static uint32_t append_entry(uint8_t *buf,
                             uint32_t offset,
                             uint32_t entry_size,
                             uint64_t base,
                             uint64_t len,
                             uint32_t type,
                             uint8_t ext_fill)
{
    uint32_t i;

    put_u32_le(buf + offset, entry_size);
    put_u64_le(buf + offset + 4U, base);
    put_u64_le(buf + offset + 12U, len);
    put_u32_le(buf + offset + 20U, type);
    for (i = MULTIBOOT_MMAP_MIN_ENTRY_SIZE; i < entry_size; i++) {
        buf[offset + 4U + i] = ext_fill;
    }
    return offset + 4U + entry_size;
}

static multiboot_info_t make_mbi(uint32_t flags, const uint8_t *mmap_buf, uint32_t len)
{
    multiboot_info_t mbi;
    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = flags;
    mbi.mmap_addr = (uint32_t)(uintptr_t)mmap_buf;
    mbi.mmap_length = len;
    return mbi;
}

/* Test 1: Valid Multiboot memory map. */
static void test_valid_mmap(void)
{
    uint8_t buf[128];
    uint32_t len = 0U;
    mmap_info_t info;
    mmap_status_t st;

    len = append_entry(buf, len, 20U, 0x00000000ULL, 0x0009FC00ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    len = append_entry(buf, len, 20U, 0x0009FC00ULL, 0x00000400ULL, MULTIBOOT_MEMORY_RESERVED, 0U);
    len = append_entry(buf, len, 20U, 0x00100000ULL, 0x07EE0000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);

    st = mmap_parse_buffer(buf, len, &info);
    assert(st == MMAP_OK);
    assert(info.valid == 1U);
    assert(info.entry_count == 3U);
    assert(info.usable_count == 2U);
    assert(info.reserved_count == 1U);
    assert(info.total_usable_bytes == (0x0009FC00ULL + 0x07EE0000ULL));
    assert(info.has_usable_range == 1U);
    assert(info.lowest_usable_addr == 0x00000000ULL);
    assert(info.highest_usable_end == 0x07FE0000ULL);

    capture_reset();
    mmap_report(&info, capture_write);
    assert(strstr(g_capture, "MMAP: valid entries=3 usable=2 reserved=1") != NULL);
    assert(strstr(g_capture, "type=usable") != NULL);
    assert(strstr(g_capture, "type=reserved") != NULL);
    printf("PASS: test_valid_mmap\n");
}

/* Test 2: Missing memory-map flag. */
static void test_missing_mmap_flag(void)
{
    uint8_t buf[32];
    uint32_t len = append_entry(buf, 0U, 20U, 0x100000ULL, 0x100000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    multiboot_info_t mbi = make_mbi(MULTIBOOT_INFO_FLAG_MEM, buf, len);
    mmap_info_t info;

    assert(mmap_parse_multiboot(MULTIBOOT_BOOTLOADER_MAGIC, &mbi, &info) == MMAP_ERR_NO_MMAP_FLAG);
    assert(info.valid == 0U);
    capture_reset();
    mmap_report(&info, capture_write);
    assert(strstr(g_capture, "unavailable (memory-map flag not set)") != NULL);
    printf("PASS: test_missing_mmap_flag\n");
}

/* Test 3: Invalid Multiboot magic. */
static void test_invalid_magic(void)
{
    uint8_t buf[32];
    uint32_t len = append_entry(buf, 0U, 20U, 0x100000ULL, 0x100000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    multiboot_info_t mbi = make_mbi(MULTIBOOT_INFO_FLAG_MMAP, buf, len);
    mmap_info_t info;

    assert(mmap_parse_multiboot(0x12345678U, &mbi, &info) == MMAP_ERR_BAD_MAGIC);
    assert(info.valid == 0U);
    printf("PASS: test_invalid_magic\n");
}

/* Test 4: Zero-length entries are skipped safely. */
static void test_zero_length_entries(void)
{
    uint8_t buf[96];
    uint32_t len = 0U;
    mmap_info_t info;

    len = append_entry(buf, len, 20U, 0x00100000ULL, 0ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    len = append_entry(buf, len, 20U, 0x00200000ULL, 0x00100000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    len = append_entry(buf, len, 20U, 0x00300000ULL, 0ULL, MULTIBOOT_MEMORY_RESERVED, 0U);

    assert(mmap_parse_buffer(buf, len, &info) == MMAP_OK);
    assert(info.entry_count == 1U);
    assert(info.usable_count == 1U);
    assert(info.reserved_count == 0U);
    assert(info.skipped_zero_length == 2U);
    assert(info.total_usable_bytes == 0x00100000ULL);
    assert(info.lowest_usable_addr == 0x00200000ULL);
    assert(info.highest_usable_end == 0x00300000ULL);
    printf("PASS: test_zero_length_entries\n");
}

/* Test 5: Reserved and non-usable region types. */
static void test_reserved_regions(void)
{
    uint8_t buf[160];
    uint32_t len = 0U;
    mmap_info_t info;

    len = append_entry(buf, len, 20U, 0x000F0000ULL, 0x00010000ULL, MULTIBOOT_MEMORY_RESERVED, 0U);
    len = append_entry(buf, len, 20U, 0x07FE0000ULL, 0x00020000ULL, MULTIBOOT_MEMORY_ACPI_RECLAIM, 0U);
    len = append_entry(buf, len, 20U, 0x08000000ULL, 0x00010000ULL, MULTIBOOT_MEMORY_NVS, 0U);
    len = append_entry(buf, len, 20U, 0x09000000ULL, 0x00010000ULL, MULTIBOOT_MEMORY_BADRAM, 0U);
    len = append_entry(buf, len, 20U, 0x0A000000ULL, 0x00010000ULL, 99U, 0U);

    assert(mmap_parse_buffer(buf, len, &info) == MMAP_OK);
    assert(info.entry_count == 5U);
    assert(info.usable_count == 0U);
    assert(info.reserved_count == 5U);
    assert(info.total_usable_bytes == 0ULL);
    assert(info.has_usable_range == 0U);
    printf("PASS: test_reserved_regions\n");
}

/* Test 6: Entries with extended size fields (> 20 bytes). */
static void test_extended_size_entries(void)
{
    uint8_t buf[96];
    uint32_t len = 0U;
    mmap_info_t info;

    len = append_entry(buf, len, 28U, 0x00100000ULL, 0x00200000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0xAAU);
    len = append_entry(buf, len, 24U, 0x00300000ULL, 0x00010000ULL, MULTIBOOT_MEMORY_RESERVED, 0x55U);

    assert(mmap_parse_buffer(buf, len, &info) == MMAP_OK);
    assert(info.entry_count == 2U);
    assert(info.entries[0].raw_size == 28U);
    assert(info.entries[1].raw_size == 24U);
    assert(info.total_usable_bytes == 0x00200000ULL);
    assert(info.lowest_usable_addr == 0x00100000ULL);
    assert(info.highest_usable_end == 0x00300000ULL);
    printf("PASS: test_extended_size_entries\n");
}

/* Test 7: Truncated entries are rejected cleanly. */
static void test_truncated_entries(void)
{
    uint8_t buf[64];
    uint32_t len = append_entry(buf, 0U, 20U, 0x00100000ULL, 0x00100000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    mmap_info_t info;

    /* Drop trailing bytes from entry payload. */
    assert(mmap_parse_buffer(buf, len - 1U, &info) == MMAP_ERR_TRUNCATED_ENTRY);
    assert(info.valid == 0U);

    /* Only 2 bytes left for the size header of a second entry. */
    assert(mmap_parse_buffer(buf, len + 2U, &info) == MMAP_ERR_TRUNCATED_ENTRY);
    assert(info.valid == 0U);
    printf("PASS: test_truncated_entries\n");
}

/* Test 8: 64-bit address values above 4 GiB. */
static void test_64bit_addresses(void)
{
    uint8_t buf[64];
    uint32_t len = 0U;
    mmap_info_t info;

    len = append_entry(buf, len, 20U, 0x0000000100000000ULL, 0x0000000080000000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    len = append_entry(buf, len, 20U, 0x0000000200000000ULL, 0x0000000010000000ULL, MULTIBOOT_MEMORY_RESERVED, 0U);

    assert(mmap_parse_buffer(buf, len, &info) == MMAP_OK);
    assert(info.entry_count == 2U);
    assert(info.lowest_usable_addr == 0x0000000100000000ULL);
    assert(info.highest_usable_end == 0x0000000180000000ULL);
    assert(info.total_usable_bytes == 0x0000000080000000ULL);
    printf("PASS: test_64bit_addresses\n");
}

/* Test 9: 64-bit address and total-usable arithmetic overflow. */
static void test_address_overflow(void)
{
    uint8_t buf[96];
    uint32_t len;
    mmap_info_t info;

    /* base + length overflows uint64_t. */
    len = append_entry(buf, 0U, 20U, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    assert(mmap_parse_buffer(buf, len, &info) == MMAP_ERR_REGION_OVERFLOW);
    assert(info.valid == 0U);

    /* Two individually valid regions whose summed usable length overflows uint64_t. */
    len = 0U;
    len = append_entry(buf, len, 20U, 0x0000000000000000ULL, 0x9000000000000000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    len = append_entry(buf, len, 20U, 0x0000000000000000ULL, 0x9000000000000000ULL, MULTIBOOT_MEMORY_AVAILABLE, 0U);
    assert(mmap_parse_buffer(buf, len, &info) == MMAP_ERR_TOTAL_OVERFLOW);
    assert(info.valid == 0U);
    printf("PASS: test_address_overflow\n");
}

/* Test 10: Missing or malformed memory map inputs. */
static void test_malformed_inputs(void)
{
    uint8_t buf[32];
    multiboot_info_t mbi;
    mmap_info_t info;

    assert(mmap_parse_multiboot(MULTIBOOT_BOOTLOADER_MAGIC, NULL, &info) == MMAP_ERR_NULL_INFO);
    assert(info.valid == 0U);

    memset(&mbi, 0, sizeof(mbi));
    mbi.flags = MULTIBOOT_INFO_FLAG_MMAP;
    mbi.mmap_addr = 0U;
    mbi.mmap_length = 24U;
    assert(mmap_parse_multiboot(MULTIBOOT_BOOTLOADER_MAGIC, &mbi, &info) == MMAP_ERR_NULL_ADDR);

    mbi.mmap_addr = 0x1000U;
    mbi.mmap_length = 0U;
    assert(mmap_parse_multiboot(MULTIBOOT_BOOTLOADER_MAGIC, &mbi, &info) == MMAP_ERR_EMPTY);

    mbi.mmap_addr = 0xFFFFFFF0U;
    mbi.mmap_length = 0x20U;
    assert(mmap_parse_multiboot(MULTIBOOT_BOOTLOADER_MAGIC, &mbi, &info) == MMAP_ERR_ADDR_OVERFLOW);

    /* Entry size smaller than minimum 20 bytes. */
    put_u32_le(buf, 16U);
    assert(mmap_parse_buffer(buf, 24U, &info) == MMAP_ERR_BAD_ENTRY_SIZE);

    /* Entry size overflowing uint32_t when adding 4-byte header. */
    put_u32_le(buf, 0xFFFFFFFEU);
    assert(mmap_parse_buffer(buf, 24U, &info) == MMAP_ERR_BAD_ENTRY_SIZE);

    /* Table exceeding safety cap. */
    assert(mmap_parse_buffer(buf, MMAP_MAX_TABLE_BYTES + 1U, &info) == MMAP_ERR_TOO_LARGE);
    printf("PASS: test_malformed_inputs\n");
}

/* Test 11: Reservation bounds validation and overflow protection. */
static void test_reservations_validation(void)
{
    mmap_range_t r;
    mmap_info_t valid_info;
    mmap_info_t invalid_info;

    /* Validate full 116-byte Multiboot v1 struct size and key offsets. */
    assert(sizeof(multiboot_info_t) == MULTIBOOT_INFO_FULL_SIZE);
    assert(MULTIBOOT_INFO_FULL_SIZE == 116U);
    assert(offsetof(multiboot_info_t, mmap_length) == 44U);
    assert(offsetof(multiboot_info_t, mmap_addr) == 48U);
    assert(offsetof(multiboot_info_t, drives_length) == 52U);
    assert(offsetof(multiboot_info_t, framebuffer_addr_low) == 88U);
    assert(offsetof(multiboot_info_t, framebuffer_addr_high) == 92U);
    assert(offsetof(multiboot_info_t, framebuffer_pitch) == 96U);
    assert(offsetof(multiboot_info_t, color_info) == 110U);

    /* Valid range and bounds. */
    assert(mmap_validate_range(0x00010000U, MULTIBOOT_INFO_FULL_SIZE, &r) == 1U);
    assert(r.valid == 1U && r.start == 0x00010000U && r.end == 0x00010074U);
    assert(mmap_validate_bounds(0x00100000U, 0x00110000U, &r) == 1U);
    assert(r.valid == 1U && r.start == 0x00100000U && r.end == 0x00110000U);

    /* Malformed, zero, inverted, and overflowing ranges must be rejected. */
    assert(mmap_validate_range(0U, 116U, &r) == 0U && r.valid == 0U);
    assert(mmap_validate_range(0x1000U, 0U, &r) == 0U && r.valid == 0U);
    assert(mmap_validate_range(0xFFFFFFC0U, 116U, &r) == 0U && r.valid == 0U);
    assert(mmap_validate_bounds(0x00100000U, 0x00100000U, &r) == 0U && r.valid == 0U);
    assert(mmap_validate_bounds(0x00200000U, 0x00100000U, &r) == 0U && r.valid == 0U);
    assert(mmap_validate_range(0x1000U, 16U, NULL) == 0U);
    assert(mmap_validate_bounds(0x1000U, 0x2000U, NULL) == 0U);

    /* Valid info reports full 116B boot info [0x00010000, 0x00010074) and mmap buffer. */
    memset(&valid_info, 0, sizeof(valid_info));
    valid_info.valid = 1U;
    valid_info.source_mmap_addr = 0x00020000U;
    valid_info.source_mmap_length = 0x00000060U;

    capture_reset();
    mmap_report_reservations(0x00100000U, 0x00110000U,
                             0x00108000U, 0x0010C000U,
                             0x00010000U, &valid_info, capture_write);
    assert(strstr(g_capture, "boot info (full 116B): [0x00010000, 0x00010074)") != NULL);
    assert(strstr(g_capture, "mmap buffer: [0x00020000, 0x00020060)") != NULL);
    assert(strstr(g_capture, "pending pre-PMM:") != NULL);

    /* Overflowing boot info, inverted kernel/stack, and unverified info must NOT claim safe bounds. */
    memset(&invalid_info, 0, sizeof(invalid_info));
    invalid_info.valid = 0U;
    invalid_info.source_mmap_addr = 0xFFFFFFF0U;
    invalid_info.source_mmap_length = 0x00000040U;

    capture_reset();
    mmap_report_reservations(0x00200000U, 0x00100000U,
                             0x00108000U, 0x00108000U,
                             0xFFFFFFC0U, &invalid_info, capture_write);
    assert(strstr(g_capture, "kernel image: unknown/invalid (not safely bounded)") != NULL);
    assert(strstr(g_capture, "kernel stack: unknown/invalid (not safely bounded)") != NULL);
    assert(strstr(g_capture, "boot info (full 116B): unknown/invalid (not safely bounded)") != NULL);
    assert(strstr(g_capture, "mmap buffer: unknown/invalid (not safely bounded)") != NULL);

    /* Even with valid=1, overflowing boot info / mmap buffer must be rejected. */
    valid_info.source_mmap_addr = 0xFFFFFFF0U;
    valid_info.source_mmap_length = 0x00000040U;
    capture_reset();
    mmap_report_reservations(0x00100000U, 0x00110000U,
                             0x00108000U, 0x0010C000U,
                             0xFFFFFFC0U, &valid_info, capture_write);
    assert(strstr(g_capture, "boot info (full 116B): unknown/invalid (not safely bounded)") != NULL);
    assert(strstr(g_capture, "mmap buffer: unknown/invalid (not safely bounded)") != NULL);
    printf("PASS: test_reservations_validation\n");
}

int main(void)
{
    test_valid_mmap();
    test_missing_mmap_flag();
    test_invalid_magic();
    test_zero_length_entries();
    test_reserved_regions();
    test_extended_size_entries();
    test_truncated_entries();
    test_64bit_addresses();
    test_address_overflow();
    test_malformed_inputs();
    test_reservations_validation();
    printf("All 11 memory-map test suites passed.\n");
    return 0;
}
