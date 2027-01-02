#ifndef SENTIENTOS_MEMORY_MAP_H
#define SENTIENTOS_MEMORY_MAP_H

#include <stddef.h>
#include <stdint.h>

/* Multiboot v1 bootloader magic placed in EAX by a compliant bootloader. */
#define MULTIBOOT_BOOTLOADER_MAGIC       0x2BADB002U

/* Complete Multiboot v1 info structure size including GRUB framebuffer fields. */
#define MULTIBOOT_INFO_BASE_SIZE         88U
#define MULTIBOOT_INFO_FULL_SIZE         116U

/* Multiboot v1 info flags (bit 6 indicates valid mmap_length/mmap_addr). */
#define MULTIBOOT_INFO_FLAG_MEM          (1U << 0)
#define MULTIBOOT_INFO_FLAG_CMDLINE      (1U << 2)
#define MULTIBOOT_INFO_FLAG_MODS         (1U << 3)
#define MULTIBOOT_INFO_FLAG_AOUT_SYMS    (1U << 4)
#define MULTIBOOT_INFO_FLAG_ELF_SHDR     (1U << 5)
#define MULTIBOOT_INFO_FLAG_MMAP         (1U << 6)
#define MULTIBOOT_INFO_FLAG_DRIVES       (1U << 7)
#define MULTIBOOT_INFO_FLAG_CONFIG_TABLE (1U << 8)
#define MULTIBOOT_INFO_FLAG_BOOT_LOADER  (1U << 9)
#define MULTIBOOT_INFO_FLAG_APM_TABLE    (1U << 10)
#define MULTIBOOT_INFO_FLAG_VBE_INFO     (1U << 11)
#define MULTIBOOT_INFO_FLAG_FRAMEBUFFER  (1U << 12)

/* Multiboot v1 memory map entry types. */
#define MULTIBOOT_MEMORY_AVAILABLE       1U
#define MULTIBOOT_MEMORY_RESERVED        2U
#define MULTIBOOT_MEMORY_ACPI_RECLAIM    3U
#define MULTIBOOT_MEMORY_NVS             4U
#define MULTIBOOT_MEMORY_BADRAM          5U

/* Minimum payload size of a Multiboot v1 mmap entry (base + length + type). */
#define MULTIBOOT_MMAP_MIN_ENTRY_SIZE    20U

/* Safety bounds to keep parsing and diagnostic output strictly bounded. */
#define MMAP_MAX_TABLE_BYTES             (64U * 1024U)
#define MMAP_MAX_ENTRIES                 128U
#define MMAP_MAX_REPORTED_ENTRIES        32U

/*
 * Future PMM reservation requirements (documented in P4.4.1; no frames are
 * allocated or modified in this milestone):
 *
 *   Validated bounds reported now (when inputs pass overflow/sanity checks):
 *   1. Low memory and BIOS areas:
 *      - [0x00000000, 0x00100000) (real-mode IVT, BDA, EBDA, VGA 0xA0000-0xBFFFF,
 *        option ROMs, BIOS ROM) must never be handed out by the PMM.
 *   2. Kernel image:
 *      - [_kernel_start, _kernel_end) (loaded at 0x00100000; includes .multiboot,
 *        .text, .rodata, .data, and .bss).
 *   3. Kernel stack:
 *      - [stack_bottom, stack_top) (16 KiB stack inside .bss; explicitly tracked
 *        so future stack relocation or guard pages remain accounted for).
 *   4. Boot information structure (complete Multiboot v1 struct):
 *      - [multiboot_info_addr, multiboot_info_addr + sizeof(multiboot_info_t))
 *        (116 bytes covering core 0.6.96 fields plus framebuffer extension).
 *   5. Memory-map storage:
 *      - [mmap_addr, mmap_addr + mmap_length) buffer referenced by the Multiboot
 *        info structure until copied into PMM-owned storage.
 *
 *   Requires additional handling before PMM initialization (bounds not yet parsed):
 *   6. Command-line string (flags bit 2, cmdline): NUL-terminated string.
 *   7. Module descriptors (flags bit 3, mods_addr, mods_count * 16 bytes) and
 *      each module's payload range [mod_start, mod_end).
 *   8. Bootloader name string (flags bit 9, boot_loader_name).
 *   9. Symbol tables (flags bit 4 a.out / bit 5 ELF section headers).
 *  10. Drives table (flags bit 7, drives_addr, drives_length).
 *  11. ROM config table (flags bit 8), APM table (flags bit 10),
 *      VBE info tables (flags bit 11), and framebuffer region (flags bit 12).
 *  12. Allocator metadata: any bitmap, free-list, or frame array allocated by
 *      the future PMM must reserve its own physical backing frames first.
 */

/*
 * Complete Multiboot v1 info structure layout (116 bytes total):
 * - Offsets 0..87: Multiboot Specification 0.6.96 core fields.
 * - Offsets 88..115: GRUB Multiboot v1 framebuffer extension fields.
 */
typedef struct multiboot_info {
    uint32_t flags;
    uint32_t mem_lower;
    uint32_t mem_upper;
    uint32_t boot_device;
    uint32_t cmdline;
    uint32_t mods_count;
    uint32_t mods_addr;
    uint32_t syms[4];
    uint32_t mmap_length;
    uint32_t mmap_addr;
    uint32_t drives_length;
    uint32_t drives_addr;
    uint32_t config_table;
    uint32_t boot_loader_name;
    uint32_t apm_table;
    uint32_t vbe_control_info;
    uint32_t vbe_mode_info;
    uint16_t vbe_mode;
    uint16_t vbe_interface_seg;
    uint16_t vbe_interface_off;
    uint16_t vbe_interface_len;
    /* Split 64-bit address to keep 4-byte struct alignment and exact 116B size on 32/64-bit ABIs. */
    uint32_t framebuffer_addr_low;
    uint32_t framebuffer_addr_high;
    uint32_t framebuffer_pitch;
    uint32_t framebuffer_width;
    uint32_t framebuffer_height;
    uint8_t  framebuffer_bpp;
    uint8_t  framebuffer_type;
    uint8_t  color_info[6];
} multiboot_info_t;

typedef struct mmap_range {
    uint32_t start;
    uint32_t end;   /* Exclusive end address: start < end. */
    uint8_t  valid; /* 1 only when bounds are known, non-empty, and overflow-free. */
} mmap_range_t;

typedef enum mmap_status {
    MMAP_OK = 0,
    MMAP_ERR_NULL_OUT,
    MMAP_ERR_BAD_MAGIC,
    MMAP_ERR_NULL_INFO,
    MMAP_ERR_NO_MMAP_FLAG,
    MMAP_ERR_NULL_ADDR,
    MMAP_ERR_EMPTY,
    MMAP_ERR_TOO_LARGE,
    MMAP_ERR_ADDR_OVERFLOW,
    MMAP_ERR_BAD_ENTRY_SIZE,
    MMAP_ERR_TRUNCATED_ENTRY,
    MMAP_ERR_REGION_OVERFLOW,
    MMAP_ERR_TOO_MANY_ENTRIES,
    MMAP_ERR_TOTAL_OVERFLOW
} mmap_status_t;

typedef struct mmap_entry {
    uint64_t base_addr;
    uint64_t length;
    uint32_t type;
    uint32_t raw_size; /* Entry payload size field reported by bootloader. */
} mmap_entry_t;

typedef struct mmap_info {
    uint8_t      valid;
    mmap_status_t status;
    uint32_t     entry_count;
    uint32_t     usable_count;
    uint32_t     reserved_count;
    uint32_t     skipped_zero_length;
    uint32_t     source_mmap_addr;
    uint32_t     source_mmap_length;
    uint64_t     total_usable_bytes;
    uint64_t     lowest_usable_addr;
    uint64_t     highest_usable_end; /* Exclusive end address: base + length. */
    uint8_t      has_usable_range;
    mmap_entry_t entries[MMAP_MAX_ENTRIES];
} mmap_info_t;

typedef void (*mmap_write_fn)(const char *str);

/*
 * Parse a raw Multiboot v1 mmap buffer into a validated mmap_info_t summary.
 * On any validation failure, `out` is cleared and marked invalid.
 */
mmap_status_t mmap_parse_buffer(const uint8_t *buf,
                                uint32_t buf_len,
                                mmap_info_t *out);

/*
 * Validate Multiboot magic, info pointer, and flags, then parse the mmap.
 * On any validation failure, `out` is cleared and marked invalid.
 */
mmap_status_t mmap_parse_multiboot(uint32_t multiboot_magic,
                                   const multiboot_info_t *mbi,
                                   mmap_info_t *out);

/*
 * Validate a [start, start + length) 32-bit reservation range.
 * Rejects NULL start, zero length, and uint32_t addition overflow.
 */
uint8_t mmap_validate_range(uint32_t start, uint32_t length, mmap_range_t *out);

/*
 * Validate a [start, end) 32-bit reservation range.
 * Rejects empty (start == end) or inverted (end < start) bounds.
 */
uint8_t mmap_validate_bounds(uint32_t start, uint32_t end, mmap_range_t *out);

/* Return a static human-readable name for a parser status code. */
const char *mmap_status_str(mmap_status_t status);

/* Return a static human-readable name for a Multiboot memory region type. */
const char *mmap_type_str(uint32_t type);

/* Emit a bounded diagnostic summary using the supplied output callback. */
void mmap_report(const mmap_info_t *info, mmap_write_fn write_fn);

/* Emit documented future PMM reservation ranges using the supplied callback. */
void mmap_report_reservations(uint32_t kernel_start,
                              uint32_t kernel_end,
                              uint32_t stack_start,
                              uint32_t stack_end,
                              uint32_t mbi_addr,
                              const mmap_info_t *info,
                              mmap_write_fn write_fn);

#endif /* SENTIENTOS_MEMORY_MAP_H */
