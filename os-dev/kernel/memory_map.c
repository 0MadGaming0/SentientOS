#include "memory_map.h"

#include <stddef.h>
#include <stdint.h>

/* Verify exact Multiboot v1 info structure field offsets at compile time. */
_Static_assert(offsetof(multiboot_info_t, flags) == 0U,
               "multiboot_info_t.flags must be at offset 0");
_Static_assert(offsetof(multiboot_info_t, mmap_length) == 44U,
               "multiboot_info_t.mmap_length must be at offset 44");
_Static_assert(offsetof(multiboot_info_t, mmap_addr) == 48U,
               "multiboot_info_t.mmap_addr must be at offset 48");
_Static_assert(offsetof(multiboot_info_t, drives_length) == 52U,
               "multiboot_info_t.drives_length must be at offset 52");
_Static_assert(offsetof(multiboot_info_t, boot_loader_name) == 64U,
               "multiboot_info_t.boot_loader_name must be at offset 64");
_Static_assert(offsetof(multiboot_info_t, vbe_control_info) == 72U,
               "multiboot_info_t.vbe_control_info must be at offset 72");
_Static_assert(offsetof(multiboot_info_t, vbe_interface_len) == 86U,
               "multiboot_info_t.vbe_interface_len must be at offset 86");
_Static_assert(offsetof(multiboot_info_t, framebuffer_addr_low) == 88U,
               "multiboot_info_t.framebuffer_addr_low must be at offset 88");
_Static_assert(offsetof(multiboot_info_t, framebuffer_addr_high) == 92U,
               "multiboot_info_t.framebuffer_addr_high must be at offset 92");
_Static_assert(offsetof(multiboot_info_t, framebuffer_pitch) == 96U,
               "multiboot_info_t.framebuffer_pitch must be at offset 96");
_Static_assert(offsetof(multiboot_info_t, color_info) == 110U,
               "multiboot_info_t.color_info must be at offset 110");
_Static_assert(sizeof(multiboot_info_t) == MULTIBOOT_INFO_FULL_SIZE,
               "multiboot_info_t must be 116 bytes");

static void mmap_zero_info(mmap_info_t *info, mmap_status_t status)
{
    uint8_t *p = (uint8_t *)info;
    size_t i;

    for (i = 0U; i < sizeof(*info); i++) {
        p[i] = 0U;
    }
    info->valid = 0U;
    info->status = status;
}

static uint32_t read_u32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static uint64_t read_u64_le(const uint8_t *p)
{
    uint64_t lo = (uint64_t)read_u32_le(p);
    uint64_t hi = (uint64_t)read_u32_le(p + 4U);
    return lo | (hi << 32U);
}

static void fmt_hex_u32(uint32_t value, char out[11])
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t i;

    out[0] = '0';
    out[1] = 'x';
    for (i = 0U; i < 8U; i++) {
        uint32_t shift = (7U - i) * 4U;
        out[2U + i] = hex[(value >> shift) & 0x0FU];
    }
    out[10] = '\0';
}

static void fmt_hex_u64(uint64_t value, char out[19])
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t i;

    out[0] = '0';
    out[1] = 'x';
    for (i = 0U; i < 16U; i++) {
        uint32_t shift = (15U - i) * 4U;
        out[2U + i] = hex[(uint32_t)((value >> shift) & 0x0FULL)];
    }
    out[18] = '\0';
}

/*
 * Format unsigned 64-bit integer as base-10 using shift/subtract only.
 * Avoids 64-bit division helpers (__udivdi3) in freestanding 32-bit builds.
 */
static void fmt_dec_u64(uint64_t value, char out[21])
{
    char rev[20];
    uint32_t len = 0U;
    uint32_t i;

    if (value == 0ULL) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }

    while (value != 0ULL) {
        uint64_t quot = 0ULL;
        uint32_t rem = 0U;
        int bit;

        for (bit = 63; bit >= 0; bit--) {
            rem = (rem << 1U) | (uint32_t)((value >> (uint32_t)bit) & 1ULL);
            if (rem >= 10U) {
                rem -= 10U;
                quot |= (1ULL << (uint32_t)bit);
            }
        }
        rev[len++] = (char)('0' + rem);
        value = quot;
    }

    for (i = 0U; i < len; i++) {
        out[i] = rev[len - 1U - i];
    }
    out[len] = '\0';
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
        uint32_t digit = value % 10U;
        rev[len++] = (char)('0' + digit);
        value /= 10U;
    }

    for (i = 0U; i < len; i++) {
        out[i] = rev[len - 1U - i];
    }
    out[len] = '\0';
}

const char *mmap_status_str(mmap_status_t status)
{
    switch (status) {
    case MMAP_OK:
        return "ok";
    case MMAP_ERR_NULL_OUT:
        return "null output buffer";
    case MMAP_ERR_BAD_MAGIC:
        return "invalid Multiboot magic";
    case MMAP_ERR_NULL_INFO:
        return "null Multiboot info pointer";
    case MMAP_ERR_NO_MMAP_FLAG:
        return "memory-map flag not set";
    case MMAP_ERR_NULL_ADDR:
        return "null memory-map address";
    case MMAP_ERR_EMPTY:
        return "empty memory map";
    case MMAP_ERR_TOO_LARGE:
        return "memory-map table exceeds safety limit";
    case MMAP_ERR_ADDR_OVERFLOW:
        return "memory-map buffer address overflow";
    case MMAP_ERR_BAD_ENTRY_SIZE:
        return "entry size smaller than minimum or overflowing";
    case MMAP_ERR_TRUNCATED_ENTRY:
        return "truncated memory-map entry";
    case MMAP_ERR_REGION_OVERFLOW:
        return "64-bit region base+length overflow";
    case MMAP_ERR_TOO_MANY_ENTRIES:
        return "entry count exceeds parser limit";
    case MMAP_ERR_TOTAL_OVERFLOW:
        return "total usable memory overflow";
    default:
        return "unknown error";
    }
}

const char *mmap_type_str(uint32_t type)
{
    switch (type) {
    case MULTIBOOT_MEMORY_AVAILABLE:
        return "usable";
    case MULTIBOOT_MEMORY_RESERVED:
        return "reserved";
    case MULTIBOOT_MEMORY_ACPI_RECLAIM:
        return "acpi-reclaim";
    case MULTIBOOT_MEMORY_NVS:
        return "acpi-nvs";
    case MULTIBOOT_MEMORY_BADRAM:
        return "badram";
    default:
        return "reserved-other";
    }
}

mmap_status_t mmap_parse_buffer(const uint8_t *buf,
                                uint32_t buf_len,
                                mmap_info_t *out)
{
    uint32_t offset = 0U;

    if (out == NULL) {
        return MMAP_ERR_NULL_OUT;
    }

    mmap_zero_info(out, MMAP_ERR_EMPTY);

    if (buf == NULL) {
        out->status = MMAP_ERR_NULL_ADDR;
        return MMAP_ERR_NULL_ADDR;
    }
    if (buf_len == 0U) {
        out->status = MMAP_ERR_EMPTY;
        return MMAP_ERR_EMPTY;
    }
    if (buf_len > MMAP_MAX_TABLE_BYTES) {
        out->status = MMAP_ERR_TOO_LARGE;
        return MMAP_ERR_TOO_LARGE;
    }
    if ((uintptr_t)buf > (UINTPTR_MAX - (uintptr_t)buf_len)) {
        out->status = MMAP_ERR_ADDR_OVERFLOW;
        return MMAP_ERR_ADDR_OVERFLOW;
    }

    while (offset < buf_len) {
        uint32_t remaining = buf_len - offset;
        uint32_t entry_size;
        uint32_t step;
        const uint8_t *entry_ptr = buf + offset;
        uint64_t base_addr;
        uint64_t length;
        uint64_t end_addr;
        uint32_t type;

        if (remaining < 4U) {
            mmap_zero_info(out, MMAP_ERR_TRUNCATED_ENTRY);
            return MMAP_ERR_TRUNCATED_ENTRY;
        }

        entry_size = read_u32_le(entry_ptr);
        if (entry_size < MULTIBOOT_MMAP_MIN_ENTRY_SIZE) {
            mmap_zero_info(out, MMAP_ERR_BAD_ENTRY_SIZE);
            return MMAP_ERR_BAD_ENTRY_SIZE;
        }
        if (entry_size > (UINT32_MAX - 4U)) {
            mmap_zero_info(out, MMAP_ERR_BAD_ENTRY_SIZE);
            return MMAP_ERR_BAD_ENTRY_SIZE;
        }

        step = 4U + entry_size;
        if (step > remaining) {
            mmap_zero_info(out, MMAP_ERR_TRUNCATED_ENTRY);
            return MMAP_ERR_TRUNCATED_ENTRY;
        }

        base_addr = read_u64_le(entry_ptr + 4U);
        length = read_u64_le(entry_ptr + 12U);
        type = read_u32_le(entry_ptr + 20U);

        if (length == 0ULL) {
            out->skipped_zero_length++;
            offset += step;
            continue;
        }

        if (base_addr > (UINT64_MAX - length)) {
            mmap_zero_info(out, MMAP_ERR_REGION_OVERFLOW);
            return MMAP_ERR_REGION_OVERFLOW;
        }
        end_addr = base_addr + length;

        if (out->entry_count >= MMAP_MAX_ENTRIES) {
            mmap_zero_info(out, MMAP_ERR_TOO_MANY_ENTRIES);
            return MMAP_ERR_TOO_MANY_ENTRIES;
        }

        out->entries[out->entry_count].base_addr = base_addr;
        out->entries[out->entry_count].length = length;
        out->entries[out->entry_count].type = type;
        out->entries[out->entry_count].raw_size = entry_size;
        out->entry_count++;

        if (type == MULTIBOOT_MEMORY_AVAILABLE) {
            if (length > (UINT64_MAX - out->total_usable_bytes)) {
                mmap_zero_info(out, MMAP_ERR_TOTAL_OVERFLOW);
                return MMAP_ERR_TOTAL_OVERFLOW;
            }
            out->total_usable_bytes += length;
            out->usable_count++;

            if (!out->has_usable_range) {
                out->lowest_usable_addr = base_addr;
                out->highest_usable_end = end_addr;
                out->has_usable_range = 1U;
            } else {
                if (base_addr < out->lowest_usable_addr) {
                    out->lowest_usable_addr = base_addr;
                }
                if (end_addr > out->highest_usable_end) {
                    out->highest_usable_end = end_addr;
                }
            }
        } else {
            out->reserved_count++;
        }

        offset += step;
    }

    out->valid = 1U;
    out->status = MMAP_OK;
    return MMAP_OK;
}

mmap_status_t mmap_parse_multiboot(uint32_t multiboot_magic,
                                   const multiboot_info_t *mbi,
                                   mmap_info_t *out)
{
    uint32_t mmap_addr;
    uint32_t mmap_length;
    mmap_status_t st;

    if (out == NULL) {
        return MMAP_ERR_NULL_OUT;
    }

    mmap_zero_info(out, MMAP_ERR_BAD_MAGIC);

    if (multiboot_magic != MULTIBOOT_BOOTLOADER_MAGIC) {
        out->status = MMAP_ERR_BAD_MAGIC;
        return MMAP_ERR_BAD_MAGIC;
    }
    if (mbi == NULL) {
        out->status = MMAP_ERR_NULL_INFO;
        return MMAP_ERR_NULL_INFO;
    }
    if ((uintptr_t)mbi > (UINTPTR_MAX - sizeof(*mbi))) {
        out->status = MMAP_ERR_ADDR_OVERFLOW;
        return MMAP_ERR_ADDR_OVERFLOW;
    }
    if ((mbi->flags & MULTIBOOT_INFO_FLAG_MMAP) == 0U) {
        out->status = MMAP_ERR_NO_MMAP_FLAG;
        return MMAP_ERR_NO_MMAP_FLAG;
    }

    mmap_addr = mbi->mmap_addr;
    mmap_length = mbi->mmap_length;

    if (mmap_addr == 0U) {
        out->status = MMAP_ERR_NULL_ADDR;
        return MMAP_ERR_NULL_ADDR;
    }
    if (mmap_length == 0U) {
        out->status = MMAP_ERR_EMPTY;
        return MMAP_ERR_EMPTY;
    }
    if (mmap_length > MMAP_MAX_TABLE_BYTES) {
        out->status = MMAP_ERR_TOO_LARGE;
        return MMAP_ERR_TOO_LARGE;
    }
    if (mmap_length > (UINT32_MAX - mmap_addr)) {
        out->status = MMAP_ERR_ADDR_OVERFLOW;
        return MMAP_ERR_ADDR_OVERFLOW;
    }

    st = mmap_parse_buffer((const uint8_t *)(uintptr_t)mmap_addr, mmap_length, out);
    if (st == MMAP_OK) {
        out->source_mmap_addr = mmap_addr;
        out->source_mmap_length = mmap_length;
    }
    return st;
}

static void write_u32_range(mmap_write_fn write_fn, uint32_t start, uint32_t end)
{
    char s[11];
    char e[11];

    fmt_hex_u32(start, s);
    fmt_hex_u32(end, e);
    write_fn("[");
    write_fn(s);
    write_fn(", ");
    write_fn(e);
    write_fn(")");
}

static void report_region_line(const mmap_entry_t *entry,
                               uint32_t index,
                               mmap_write_fn write_fn)
{
    char num[11];
    char base[19];
    char end[19];
    char len[19];

    fmt_dec_u32(index, num);
    fmt_hex_u64(entry->base_addr, base);
    fmt_hex_u64(entry->base_addr + entry->length, end);
    fmt_hex_u64(entry->length, len);

    write_fn("MMAP[");
    write_fn(num);
    write_fn("]: ");
    write_fn(base);
    write_fn(" - ");
    write_fn(end);
    write_fn(" len=");
    write_fn(len);
    write_fn(" type=");
    write_fn(mmap_type_str(entry->type));
    if (entry->raw_size > MULTIBOOT_MMAP_MIN_ENTRY_SIZE) {
        char sz[11];
        fmt_dec_u32(entry->raw_size, sz);
        write_fn(" ext_size=");
        write_fn(sz);
    }
    write_fn("\n");
}

void mmap_report(const mmap_info_t *info, mmap_write_fn write_fn)
{
    char buf[21];
    uint32_t i;
    uint32_t limit;

    if (write_fn == NULL) {
        return;
    }
    if (info == NULL) {
        write_fn("MMAP: error (null info)\n");
        return;
    }
    if (!info->valid) {
        write_fn("MMAP: unavailable (");
        write_fn(mmap_status_str(info->status));
        write_fn(")\n");
        return;
    }

    write_fn("MMAP: valid entries=");
    fmt_dec_u32(info->entry_count, buf);
    write_fn(buf);
    write_fn(" usable=");
    fmt_dec_u32(info->usable_count, buf);
    write_fn(buf);
    write_fn(" reserved=");
    fmt_dec_u32(info->reserved_count, buf);
    write_fn(buf);
    if (info->skipped_zero_length > 0U) {
        write_fn(" skipped_zero=");
        fmt_dec_u32(info->skipped_zero_length, buf);
        write_fn(buf);
    }
    write_fn("\n");

    limit = info->entry_count;
    if (limit > MMAP_MAX_REPORTED_ENTRIES) {
        limit = MMAP_MAX_REPORTED_ENTRIES;
    }
    for (i = 0U; i < limit; i++) {
        report_region_line(&info->entries[i], i, write_fn);
    }
    if (info->entry_count > limit) {
        write_fn("MMAP: output truncated (showing first ");
        fmt_dec_u32(limit, buf);
        write_fn(buf);
        write_fn(" entries).\n");
    }

    write_fn("MMAP: total usable=");
    fmt_dec_u64(info->total_usable_bytes, buf);
    write_fn(buf);
    write_fn(" bytes (");
    fmt_dec_u64(info->total_usable_bytes >> 20U, buf);
    write_fn(buf);
    write_fn(" MiB)\n");

    if (info->has_usable_range) {
        char lo[19];
        char hi[19];

        fmt_hex_u64(info->lowest_usable_addr, lo);
        fmt_hex_u64(info->highest_usable_end, hi);
        write_fn("MMAP: usable range lowest=");
        write_fn(lo);
        write_fn(" highest_end=");
        write_fn(hi);
        write_fn("\n");
    } else {
        write_fn("MMAP: usable range none\n");
    }
}

uint8_t mmap_validate_range(uint32_t start, uint32_t length, mmap_range_t *out)
{
    if (out == NULL) {
        return 0U;
    }
    out->start = 0U;
    out->end = 0U;
    out->valid = 0U;

    if (start == 0U || length == 0U) {
        return 0U;
    }
    if (length > (UINT32_MAX - start)) {
        return 0U;
    }

    out->start = start;
    out->end = start + length;
    out->valid = 1U;
    return 1U;
}

uint8_t mmap_validate_bounds(uint32_t start, uint32_t end, mmap_range_t *out)
{
    if (out == NULL) {
        return 0U;
    }
    out->start = 0U;
    out->end = 0U;
    out->valid = 0U;

    if (end <= start) {
        return 0U;
    }

    out->start = start;
    out->end = end;
    out->valid = 1U;
    return 1U;
}

void mmap_report_reservations(uint32_t kernel_start,
                              uint32_t kernel_end,
                              uint32_t stack_start,
                              uint32_t stack_end,
                              uint32_t mbi_addr,
                              const mmap_info_t *info,
                              mmap_write_fn write_fn)
{
    mmap_range_t range;

    if (write_fn == NULL) {
        return;
    }

    write_fn("PMM reservations (documented, not allocated):\n");

    /* Low memory intentionally starts at physical 0x00000000. */
    write_fn("  low/BIOS: ");
    write_u32_range(write_fn, 0x00000000U, 0x00100000U);
    write_fn("\n");

    write_fn("  kernel image: ");
    if (mmap_validate_bounds(kernel_start, kernel_end, &range)) {
        write_u32_range(write_fn, range.start, range.end);
    } else {
        write_fn("unknown/invalid (not safely bounded)");
    }
    write_fn("\n");

    write_fn("  kernel stack: ");
    if (mmap_validate_bounds(stack_start, stack_end, &range)) {
        write_u32_range(write_fn, range.start, range.end);
    } else {
        write_fn("unknown/invalid (not safely bounded)");
    }
    write_fn("\n");

    write_fn("  boot info (full 116B): ");
    if (info != NULL && info->valid &&
        mmap_validate_range(mbi_addr, (uint32_t)sizeof(multiboot_info_t), &range)) {
        write_u32_range(write_fn, range.start, range.end);
    } else {
        write_fn("unknown/invalid (not safely bounded)");
    }
    write_fn("\n");

    write_fn("  mmap buffer: ");
    if (info != NULL && info->valid &&
        mmap_validate_range(info->source_mmap_addr, info->source_mmap_length, &range)) {
        write_u32_range(write_fn, range.start, range.end);
    } else {
        write_fn("unknown/invalid (not safely bounded)");
    }
    write_fn("\n");

    write_fn("  pending pre-PMM: cmdline, modules, bootloader name, syms, drives, config/APM/VBE/fb\n");
    write_fn("  allocator metadata: reserved by future PMM\n");
}
