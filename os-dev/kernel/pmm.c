#include "pmm.h"

#include <stddef.h>
#include <stdint.h>

static pmm_state_t g_pmm;

static void pmm_zero_bytes(uint8_t *dst, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = 0U;
    }
}

static void pmm_fill_bytes(uint8_t *dst, uint8_t val, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = val;
    }
}

static void pmm_reset_state(pmm_state_t *state, pmm_status_t status)
{
    pmm_zero_bytes((uint8_t *)state, sizeof(*state));
    state->initialized = 0U;
    state->status = status;
}

static uint32_t read_u32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static const uint8_t *pmm_read_phys(const pmm_config_t *cfg,
                                    uint32_t phys_addr,
                                    uint32_t length)
{
    if (phys_addr == 0U || length == 0U) {
        return NULL;
    }
    if (length > (UINT32_MAX - phys_addr)) {
        return NULL;
    }
    if (cfg->phys_reader != NULL) {
        return cfg->phys_reader(phys_addr, length, cfg->phys_reader_ctx);
    }
    return (const uint8_t *)(uintptr_t)phys_addr;
}

static uint32_t bitmap_get_bit(const uint8_t *bitmap, uint32_t frame)
{
    return (uint32_t)((bitmap[frame >> 3U] >> (frame & 7U)) & 1U);
}

static void bitmap_set_bit(uint8_t *bitmap, uint32_t frame)
{
    bitmap[frame >> 3U] = (uint8_t)(bitmap[frame >> 3U] | (uint8_t)(1U << (frame & 7U)));
}

static void bitmap_clear_bit(uint8_t *bitmap, uint32_t frame)
{
    bitmap[frame >> 3U] = (uint8_t)(bitmap[frame >> 3U] & (uint8_t)~(1U << (frame & 7U)));
}

static uint8_t add_reserved_frames(pmm_state_t *state,
                                   uint32_t start_frame,
                                   uint32_t end_frame)
{
    if (end_frame <= start_frame) {
        return 1U;
    }
    if (state->reserved_range_count >= PMM_MAX_RESERVATIONS) {
        return 0U;
    }
    state->reserved_ranges[state->reserved_range_count].start_frame = start_frame;
    state->reserved_ranges[state->reserved_range_count].end_frame = end_frame;
    state->reserved_range_count++;
    return 1U;
}

/*
 * Reserve a [start, end) byte interval rounded OUTWARD to full 4 KiB frames.
 * Rejects inverted/empty bounds.
 */
static uint8_t reserve_byte_bounds(pmm_state_t *state,
                                   uint32_t start,
                                   uint32_t end)
{
    uint32_t start_frame;
    uint32_t end_frame;

    if (end <= start) {
        return 0U;
    }

    start_frame = start >> PMM_FRAME_SHIFT;
    /* Outward round up: ((end - 1) >> 12) + 1 avoids overflow at 0xFFFFFFFF. */
    end_frame = ((end - 1U) >> PMM_FRAME_SHIFT) + 1U;
    return add_reserved_frames(state, start_frame, end_frame);
}

static uint8_t reserve_byte_range(pmm_state_t *state,
                                  uint32_t start,
                                  uint32_t length)
{
    if (start == 0U || length == 0U) {
        return 0U;
    }
    if (length > (UINT32_MAX - start)) {
        return 0U;
    }
    return reserve_byte_bounds(state, start, start + length);
}

static uint8_t reserve_cstr(pmm_state_t *state,
                            const pmm_config_t *cfg,
                            uint32_t phys_addr)
{
    uint32_t i;

    if (phys_addr == 0U) {
        return 0U;
    }

    for (i = 0U; i < PMM_MAX_STR_LEN; i++) {
        const uint8_t *ch;

        if (i > (UINT32_MAX - phys_addr)) {
            return 0U;
        }
        ch = pmm_read_phys(cfg, phys_addr + i, 1U);
        if (ch == NULL) {
            return 0U;
        }
        if (*ch == '\0') {
            return reserve_byte_range(state, phys_addr, i + 1U);
        }
    }

    return 0U; /* Unterminated or exceeds PMM_MAX_STR_LEN. */
}

static uint8_t reserve_u64_region_outward(pmm_state_t *state,
                                          uint64_t base,
                                          uint64_t length)
{
    uint64_t end;
    uint32_t start_frame;
    uint32_t end_frame;

    if (length == 0ULL) {
        return 1U;
    }
    if (base > (UINT64_MAX - length)) {
        return 0U;
    }
    if (base >= PMM_MAX_ADDRESS_U64) {
        state->ignored_above_4g = 1U;
        return 1U;
    }

    end = base + length;
    if (end > PMM_MAX_ADDRESS_U64) {
        end = PMM_MAX_ADDRESS_U64;
        state->ignored_above_4g = 1U;
    }

    start_frame = (uint32_t)(base >> PMM_FRAME_SHIFT);
    end_frame = (uint32_t)(((end - 1ULL) >> PMM_FRAME_SHIFT) + 1ULL);
    return add_reserved_frames(state, start_frame, end_frame);
}

static uint8_t usable_entry_frames_inward(const mmap_entry_t *entry,
                                          uint32_t *out_start_frame,
                                          uint32_t *out_end_frame,
                                          uint8_t *out_above_4g)
{
    uint64_t base = entry->base_addr;
    uint64_t end;
    uint64_t start_aligned;
    uint64_t end_aligned;

    if (entry->type != MULTIBOOT_MEMORY_AVAILABLE || entry->length == 0ULL) {
        return 0U;
    }
    if (base > (UINT64_MAX - entry->length)) {
        return 0U;
    }
    if (base >= PMM_MAX_ADDRESS_U64) {
        *out_above_4g = 1U;
        return 0U;
    }

    end = base + entry->length;
    if (end > PMM_MAX_ADDRESS_U64) {
        end = PMM_MAX_ADDRESS_U64;
        *out_above_4g = 1U;
    }

    /* Round start UP and end DOWN so only fully contained frames are usable. */
    if (base > (UINT64_MAX - (uint64_t)PMM_FRAME_MASK)) {
        return 0U;
    }
    start_aligned = (base + (uint64_t)PMM_FRAME_MASK) & ~((uint64_t)PMM_FRAME_MASK);
    end_aligned = end & ~((uint64_t)PMM_FRAME_MASK);

    if (start_aligned >= end_aligned) {
        return 0U;
    }

    *out_start_frame = (uint32_t)(start_aligned >> PMM_FRAME_SHIFT);
    *out_end_frame = (uint32_t)(end_aligned >> PMM_FRAME_SHIFT);
    return 1U;
}

static uint8_t range_overlaps(uint32_t a_start, uint32_t a_end,
                              uint32_t b_start, uint32_t b_end)
{
    return (uint8_t)(a_start < b_end && b_start < a_end);
}

static uint8_t frame_is_reserved(const pmm_state_t *state, uint32_t frame)
{
    uint32_t i;
    for (i = 0U; i < state->reserved_range_count; i++) {
        if (frame >= state->reserved_ranges[i].start_frame &&
            frame < state->reserved_ranges[i].end_frame) {
            return 1U;
        }
    }
    return 0U;
}

static pmm_status_t collect_optional_boot_reservations(pmm_state_t *state,
                                                       const multiboot_info_t *mbi,
                                                       const pmm_config_t *cfg)
{
    uint32_t flags = mbi->flags;

    /* Unsupported optional structures: fail closed instead of allocating over them. */
    if ((flags & (MULTIBOOT_INFO_FLAG_AOUT_SYMS |
                  MULTIBOOT_INFO_FLAG_ELF_SHDR |
                  MULTIBOOT_INFO_FLAG_CONFIG_TABLE |
                  MULTIBOOT_INFO_FLAG_APM_TABLE |
                  MULTIBOOT_INFO_FLAG_VBE_INFO |
                  MULTIBOOT_INFO_FLAG_FRAMEBUFFER)) != 0U) {
        return PMM_ERR_UNSUPPORTED_BOOT_STRUCT;
    }

    if ((flags & MULTIBOOT_INFO_FLAG_CMDLINE) != 0U) {
        if (!reserve_cstr(state, cfg, mbi->cmdline)) {
            return PMM_ERR_BAD_BOOT_STRUCT;
        }
    }

    if ((flags & MULTIBOOT_INFO_FLAG_BOOT_LOADER) != 0U) {
        if (!reserve_cstr(state, cfg, mbi->boot_loader_name)) {
            return PMM_ERR_BAD_BOOT_STRUCT;
        }
    }

    if ((flags & MULTIBOOT_INFO_FLAG_DRIVES) != 0U && mbi->drives_length > 0U) {
        if (!reserve_byte_range(state, mbi->drives_addr, mbi->drives_length)) {
            return PMM_ERR_BAD_BOOT_STRUCT;
        }
    }

    if ((flags & MULTIBOOT_INFO_FLAG_MODS) != 0U && mbi->mods_count > 0U) {
        uint32_t desc_bytes;
        uint32_t i;

        if (mbi->mods_count > PMM_MAX_MODULES ||
            mbi->mods_count > (UINT32_MAX / PMM_MODULE_DESC_SIZE)) {
            return PMM_ERR_BAD_BOOT_STRUCT;
        }
        desc_bytes = mbi->mods_count * PMM_MODULE_DESC_SIZE;
        if (!reserve_byte_range(state, mbi->mods_addr, desc_bytes)) {
            return PMM_ERR_BAD_BOOT_STRUCT;
        }

        for (i = 0U; i < mbi->mods_count; i++) {
            uint32_t entry_addr = mbi->mods_addr + (i * PMM_MODULE_DESC_SIZE);
            const uint8_t *desc = pmm_read_phys(cfg, entry_addr, PMM_MODULE_DESC_SIZE);
            uint32_t mod_start;
            uint32_t mod_end;
            uint32_t mod_str;

            if (desc == NULL) {
                return PMM_ERR_BAD_BOOT_STRUCT;
            }
            mod_start = read_u32_le(desc + 0U);
            mod_end = read_u32_le(desc + 4U);
            mod_str = read_u32_le(desc + 8U);

            if (mod_end < mod_start) {
                return PMM_ERR_BAD_BOOT_STRUCT;
            }
            if (mod_end > mod_start) {
                if (!reserve_byte_bounds(state, mod_start, mod_end)) {
                    return PMM_ERR_TOO_MANY_RESERVATIONS;
                }
            }
            if (mod_str != 0U) {
                if (!reserve_cstr(state, cfg, mod_str)) {
                    return PMM_ERR_BAD_BOOT_STRUCT;
                }
            }
        }
    }

    return PMM_OK;
}

static uint8_t find_bitmap_placement(const pmm_state_t *state,
                                     const mmap_info_t *mmap,
                                     uint32_t bitmap_frames,
                                     uint32_t *out_start_frame)
{
    uint32_t low_end_frame = PMM_LOW_MEMORY_END >> PMM_FRAME_SHIFT;
    uint32_t i;

    for (i = 0U; i < mmap->entry_count; i++) {
        uint32_t u_start;
        uint32_t u_end;
        uint8_t dummy_4g = 0U;
        uint32_t cand;

        if (!usable_entry_frames_inward(&mmap->entries[i], &u_start, &u_end, &dummy_4g)) {
            continue;
        }
        if (u_start < low_end_frame) {
            u_start = low_end_frame;
        }
        if (u_end <= u_start || (u_end - u_start) < bitmap_frames) {
            continue;
        }

        cand = u_start;
        while ((u_end - cand) >= bitmap_frames) {
            uint32_t cand_end = cand + bitmap_frames;
            uint8_t blocked = 0U;
            uint32_t next_cand = cand;
            uint32_t r;

            for (r = 0U; r < state->reserved_range_count; r++) {
                uint32_t rs = state->reserved_ranges[r].start_frame;
                uint32_t re = state->reserved_ranges[r].end_frame;

                if (range_overlaps(cand, cand_end, rs, re)) {
                    blocked = 1U;
                    if (re > next_cand) {
                        next_cand = re;
                    }
                }
            }

            if (!blocked) {
                *out_start_frame = cand;
                return 1U;
            }
            if (next_cand >= u_end || next_cand <= cand) {
                break;
            }
            cand = next_cand;
        }
    }

    return 0U;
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

const char *pmm_status_str(pmm_status_t status)
{
    switch (status) {
    case PMM_OK:
        return "ok";
    case PMM_ERR_NOT_INITIALIZED:
        return "PMM not initialized";
    case PMM_ERR_NULL_ARG:
        return "null argument";
    case PMM_ERR_BAD_MAGIC:
        return "invalid Multiboot magic";
    case PMM_ERR_INVALID_MMAP:
        return "invalid or unverified memory map";
    case PMM_ERR_INVALID_BOUNDS:
        return "invalid kernel/stack/boot bounds";
    case PMM_ERR_OVERFLOW:
        return "arithmetic overflow";
    case PMM_ERR_UNSUPPORTED_BOOT_STRUCT:
        return "unsupported optional bootloader structure flag";
    case PMM_ERR_BAD_BOOT_STRUCT:
        return "malformed optional bootloader structure";
    case PMM_ERR_TOO_MANY_RESERVATIONS:
        return "reservation table capacity exceeded";
    case PMM_ERR_NO_USABLE_MEMORY:
        return "no usable 32-bit physical frames";
    case PMM_ERR_NO_BITMAP_SPACE:
        return "no safe usable region for PMM bitmap";
    case PMM_ERR_BITMAP_STORAGE_TOO_SMALL:
        return "provided bitmap storage too small";
    case PMM_ERR_OUT_OF_MEMORY:
        return "out of physical frames";
    case PMM_ERR_UNALIGNED_ADDR:
        return "unaligned physical address";
    case PMM_ERR_OUT_OF_RANGE:
        return "physical address out of range";
    case PMM_ERR_DOUBLE_FREE:
        return "double free detected";
    case PMM_ERR_RESERVED_FRAME:
        return "cannot free reserved frame";
    default:
        return "unknown error";
    }
}

pmm_status_t pmm_state_init(pmm_state_t *state,
                            const mmap_info_t *mmap,
                            const multiboot_info_t *mbi,
                            const pmm_config_t *cfg)
{
    uint32_t i;
    uint32_t highest_usable_end_frame = 0U;
    uint32_t bitmap_bytes;
    uint32_t bitmap_frames;
    uint32_t bitmap_start_frame = 0U;
    uint32_t bitmap_phys_addr;
    uint32_t used = 0U;
    uint32_t free_cnt = 0U;
    pmm_status_t opt_status;

    if (state == NULL) {
        return PMM_ERR_NULL_ARG;
    }
    pmm_reset_state(state, PMM_ERR_NULL_ARG);

    if (mmap == NULL || mbi == NULL || cfg == NULL) {
        state->status = PMM_ERR_NULL_ARG;
        return state->status;
    }
    if (cfg->multiboot_magic != MULTIBOOT_BOOTLOADER_MAGIC) {
        state->status = PMM_ERR_BAD_MAGIC;
        return state->status;
    }
    if (!mmap->valid || mmap->entry_count == 0U) {
        state->status = PMM_ERR_INVALID_MMAP;
        return state->status;
    }

    /* Validate fixed required reservations. */
    if (!add_reserved_frames(state, 0U, PMM_LOW_MEMORY_END >> PMM_FRAME_SHIFT)) {
        state->status = PMM_ERR_TOO_MANY_RESERVATIONS;
        return state->status;
    }
    if (!reserve_byte_bounds(state, cfg->kernel_start, cfg->kernel_end)) {
        pmm_reset_state(state, PMM_ERR_INVALID_BOUNDS);
        return state->status;
    }
    if (!reserve_byte_bounds(state, cfg->stack_start, cfg->stack_end)) {
        pmm_reset_state(state, PMM_ERR_INVALID_BOUNDS);
        return state->status;
    }
    if (!reserve_byte_range(state, cfg->mbi_addr, (uint32_t)sizeof(multiboot_info_t))) {
        pmm_reset_state(state, PMM_ERR_INVALID_BOUNDS);
        return state->status;
    }
    if (!reserve_byte_range(state, mmap->source_mmap_addr, mmap->source_mmap_length)) {
        pmm_reset_state(state, PMM_ERR_INVALID_BOUNDS);
        return state->status;
    }

    /* Validate and reserve optional bootloader structures (fail closed if unsafe). */
    opt_status = collect_optional_boot_reservations(state, mbi, cfg);
    if (opt_status != PMM_OK) {
        pmm_reset_state(state, opt_status);
        return state->status;
    }

    /* Reserve all non-usable memory-map regions outward and compute highest usable frame. */
    for (i = 0U; i < mmap->entry_count; i++) {
        const mmap_entry_t *e = &mmap->entries[i];

        if (e->type == MULTIBOOT_MEMORY_AVAILABLE) {
            uint32_t u_start;
            uint32_t u_end;
            if (usable_entry_frames_inward(e, &u_start, &u_end, &state->ignored_above_4g)) {
                if (u_end > highest_usable_end_frame) {
                    highest_usable_end_frame = u_end;
                }
            }
        } else {
            if (!reserve_u64_region_outward(state, e->base_addr, e->length)) {
                pmm_reset_state(state, PMM_ERR_OVERFLOW);
                return state->status;
            }
        }
    }

    if (highest_usable_end_frame == 0U ||
        highest_usable_end_frame > PMM_MAX_MANAGED_FRAMES) {
        pmm_reset_state(state, PMM_ERR_NO_USABLE_MEMORY);
        return state->status;
    }

    /* Overflow-safe bitmap size calculation. */
    if (highest_usable_end_frame > (UINT32_MAX - 7U)) {
        pmm_reset_state(state, PMM_ERR_OVERFLOW);
        return state->status;
    }
    bitmap_bytes = (highest_usable_end_frame + 7U) >> 3U;
    if (bitmap_bytes > (UINT32_MAX - PMM_FRAME_MASK)) {
        pmm_reset_state(state, PMM_ERR_OVERFLOW);
        return state->status;
    }
    bitmap_frames = (bitmap_bytes + PMM_FRAME_MASK) >> PMM_FRAME_SHIFT;

    /* Find safe usable physical placement for bitmap itself (above 1 MiB, non-overlapping). */
    if (!find_bitmap_placement(state, mmap, bitmap_frames, &bitmap_start_frame)) {
        pmm_reset_state(state, PMM_ERR_NO_BITMAP_SPACE);
        return state->status;
    }
    bitmap_phys_addr = bitmap_start_frame << PMM_FRAME_SHIFT;

    if (!add_reserved_frames(state, bitmap_start_frame, bitmap_start_frame + bitmap_frames)) {
        pmm_reset_state(state, PMM_ERR_TOO_MANY_RESERVATIONS);
        return state->status;
    }

    if (cfg->bitmap_storage != NULL) {
        if (cfg->bitmap_storage_size < bitmap_bytes) {
            pmm_reset_state(state, PMM_ERR_BITMAP_STORAGE_TOO_SMALL);
            return state->status;
        }
        state->bitmap = cfg->bitmap_storage;
    } else {
        state->bitmap = (uint8_t *)(uintptr_t)bitmap_phys_addr;
    }

    state->bitmap_phys_addr = bitmap_phys_addr;
    state->bitmap_size_bytes = bitmap_bytes;
    state->bitmap_frames = bitmap_frames;
    state->total_frames = highest_usable_end_frame;

    /* Default all frames to USED/RESERVED (fail-safe). */
    pmm_fill_bytes(state->bitmap, 0xFFU, (size_t)bitmap_bytes);

    /* Free only frames fully contained in usable RAM regions. */
    for (i = 0U; i < mmap->entry_count; i++) {
        uint32_t u_start;
        uint32_t u_end;
        uint8_t dummy_4g = 0U;
        uint32_t f;

        if (!usable_entry_frames_inward(&mmap->entries[i], &u_start, &u_end, &dummy_4g)) {
            continue;
        }
        for (f = u_start; f < u_end && f < state->total_frames; f++) {
            bitmap_clear_bit(state->bitmap, f);
        }
    }

    /* Re-apply ALL reservations (including bitmap, non-usable overlaps, kernel, boot info). */
    for (i = 0U; i < state->reserved_range_count; i++) {
        uint32_t f = state->reserved_ranges[i].start_frame;
        uint32_t end = state->reserved_ranges[i].end_frame;

        if (end > state->total_frames) {
            end = state->total_frames;
        }
        while (f < end) {
            bitmap_set_bit(state->bitmap, f);
            f++;
        }
    }

    /* Count authoritative used/free frames directly from final bitmap. */
    for (i = 0U; i < state->total_frames; i++) {
        if (bitmap_get_bit(state->bitmap, i) != 0U) {
            used++;
        } else {
            free_cnt++;
        }
    }

    state->used_frames = used;
    state->free_frames = free_cnt;
    state->next_search_frame = PMM_LOW_MEMORY_END >> PMM_FRAME_SHIFT;
    state->initialized = 1U;
    state->status = PMM_OK;
    return PMM_OK;
}

uint32_t pmm_state_alloc_frame(pmm_state_t *state)
{
    uint32_t checked = 0U;
    uint32_t frame;

    if (state == NULL || !state->initialized || state->free_frames == 0U) {
        return PMM_ALLOC_FAIL;
    }

    frame = state->next_search_frame;
    if (frame >= state->total_frames) {
        frame = 0U;
    }

    while (checked < state->total_frames) {
        if ((frame & 7U) == 0U &&
            (state->total_frames - frame) >= 8U &&
            state->bitmap[frame >> 3U] == 0xFFU) {
            frame += 8U;
            checked += 8U;
            if (frame >= state->total_frames) {
                frame = 0U;
            }
            continue;
        }

        if (bitmap_get_bit(state->bitmap, frame) == 0U) {
            bitmap_set_bit(state->bitmap, frame);
            state->used_frames++;
            state->free_frames--;
            state->next_search_frame = frame + 1U;
            if (state->next_search_frame >= state->total_frames) {
                state->next_search_frame = 0U;
            }
            return frame << PMM_FRAME_SHIFT;
        }

        frame++;
        checked++;
        if (frame >= state->total_frames) {
            frame = 0U;
        }
    }

    return PMM_ALLOC_FAIL;
}

pmm_status_t pmm_state_free_frame(pmm_state_t *state, uint32_t phys_addr)
{
    uint32_t frame;

    if (state == NULL || !state->initialized) {
        return PMM_ERR_NOT_INITIALIZED;
    }
    if ((phys_addr & PMM_FRAME_MASK) != 0U) {
        return PMM_ERR_UNALIGNED_ADDR;
    }

    frame = phys_addr >> PMM_FRAME_SHIFT;
    if (frame >= state->total_frames) {
        return PMM_ERR_OUT_OF_RANGE;
    }
    if (frame_is_reserved(state, frame)) {
        return PMM_ERR_RESERVED_FRAME;
    }
    if (bitmap_get_bit(state->bitmap, frame) == 0U) {
        return PMM_ERR_DOUBLE_FREE;
    }

    bitmap_clear_bit(state->bitmap, frame);
    state->used_frames--;
    state->free_frames++;
    if (frame < state->next_search_frame) {
        state->next_search_frame = frame;
    }
    return PMM_OK;
}

int pmm_state_is_frame_used(const pmm_state_t *state, uint32_t phys_addr)
{
    uint32_t frame;

    if (state == NULL || !state->initialized) {
        return 1;
    }
    if ((phys_addr & PMM_FRAME_MASK) != 0U) {
        return 1;
    }
    frame = phys_addr >> PMM_FRAME_SHIFT;
    if (frame >= state->total_frames) {
        return 1;
    }
    return (int)bitmap_get_bit(state->bitmap, frame);
}

pmm_status_t pmm_state_get_stats(const pmm_state_t *state, pmm_stats_t *out)
{
    if (state == NULL || out == NULL) {
        return PMM_ERR_NULL_ARG;
    }
    out->initialized = state->initialized;
    out->status = state->status;
    out->total_frames = state->total_frames;
    out->used_frames = state->used_frames;
    out->free_frames = state->free_frames;
    out->bitmap_phys_addr = state->bitmap_phys_addr;
    out->bitmap_size_bytes = state->bitmap_size_bytes;
    out->bitmap_frames = state->bitmap_frames;
    out->reserved_range_count = state->reserved_range_count;
    out->ignored_above_4g = state->ignored_above_4g;
    return state->status;
}

/*
 * Minimal single-core interrupt-reentry guard (NOT SMP-safe).
 * Saves EFLAGS, clears IF during bitmap/counter mutations, restores EFLAGS.
 */
#if defined(__i386__)
static inline uint32_t pmm_irq_save(void)
{
    uint32_t flags;
    __asm__ volatile ("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    return flags;
}

static inline void pmm_irq_restore(uint32_t flags)
{
    __asm__ volatile ("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
}
#else
static inline uint32_t pmm_irq_save(void) { return 0U; }
static inline void pmm_irq_restore(uint32_t flags) { (void)flags; }
#endif

pmm_status_t pmm_init(const mmap_info_t *mmap,
                      const multiboot_info_t *mbi,
                      const pmm_config_t *cfg)
{
    uint32_t flags = pmm_irq_save();
    pmm_status_t st = pmm_state_init(&g_pmm, mmap, mbi, cfg);
    pmm_irq_restore(flags);
    return st;
}

uint32_t pmm_alloc_frame(void)
{
    uint32_t flags = pmm_irq_save();
    uint32_t addr = pmm_state_alloc_frame(&g_pmm);
    pmm_irq_restore(flags);
    return addr;
}

pmm_status_t pmm_free_frame(uint32_t phys_addr)
{
    uint32_t flags = pmm_irq_save();
    pmm_status_t st = pmm_state_free_frame(&g_pmm, phys_addr);
    pmm_irq_restore(flags);
    return st;
}

int pmm_is_frame_used(uint32_t phys_addr)
{
    uint32_t flags = pmm_irq_save();
    int used = pmm_state_is_frame_used(&g_pmm, phys_addr);
    pmm_irq_restore(flags);
    return used;
}

pmm_status_t pmm_get_stats(pmm_stats_t *out)
{
    uint32_t flags = pmm_irq_save();
    pmm_status_t st = pmm_state_get_stats(&g_pmm, out);
    pmm_irq_restore(flags);
    return st;
}

void pmm_report(const pmm_stats_t *stats, mmap_write_fn write_fn)
{
    char buf[11];

    if (write_fn == NULL) {
        return;
    }
    if (stats == NULL) {
        write_fn("PMM: disabled (null stats)\n");
        return;
    }
    if (!stats->initialized) {
        write_fn("PMM: disabled (");
        write_fn(pmm_status_str(stats->status));
        write_fn(")\n");
        return;
    }

    write_fn("PMM: initialized total_frames=");
    fmt_dec_u32(stats->total_frames, buf);
    write_fn(buf);
    write_fn(" used=");
    fmt_dec_u32(stats->used_frames, buf);
    write_fn(buf);
    write_fn(" free=");
    fmt_dec_u32(stats->free_frames, buf);
    write_fn(buf);
    write_fn("\n");

    write_fn("PMM: bitmap addr=");
    fmt_hex_u32(stats->bitmap_phys_addr, buf);
    write_fn(buf);
    write_fn(" size=");
    fmt_dec_u32(stats->bitmap_size_bytes, buf);
    write_fn(buf);
    write_fn(" bytes (");
    fmt_dec_u32(stats->bitmap_frames, buf);
    write_fn(buf);
    write_fn(" frames)\n");

    if (stats->ignored_above_4g) {
        write_fn("PMM: note: memory above 4 GiB ignored (32-bit physical limit)\n");
    }
}
