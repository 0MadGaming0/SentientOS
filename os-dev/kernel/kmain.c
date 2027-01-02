#include <stdint.h>

#include "gdt.h"
#include "heap.h"
#include "idt.h"
#include "memory_map.h"
#include "pic.h"
#include "pit.h"
#include "pmm.h"
#include "serial.h"
#include "vga.h"
#include "vmm.h"

extern uint8_t _kernel_start[];
extern uint8_t _kernel_end[];
extern uint8_t _rodata_end[];
extern uint8_t stack_bottom[];
extern uint8_t stack_top[];

static void klog(const char *msg)
{
    vga_write(msg);
    serial_write(msg);
}

void kmain(uint32_t multiboot_magic, uint32_t multiboot_info_addr)
{
    static mmap_info_t g_mmap;

    vga_init();
    vga_set_color(VGA_COLOR_AMBER);
    (void)serial_init();

    klog("SentientOS Kernel Started\n");
    vga_set_color(VGA_COLOR_LIGHT_GREY);
    klog("Phase 4.2 freestanding 32-bit kernel initialized.\n");

    if (multiboot_magic == MULTIBOOT_BOOTLOADER_MAGIC) {
        klog("Boot protocol: Multiboot v1 verified.\n");
    } else {
        klog("Boot protocol: non-Multiboot handoff.\n");
    }

    if (serial_is_ready()) {
        vga_write("Serial COM1 (0x3F8): ready.\n");
        serial_write("Serial COM1 (0x3F8): ready.\n");
    } else {
        vga_write("Serial COM1 (0x3F8): unavailable.\n");
    }

    /* Phase 4.4.1: parse and report validated Multiboot v1 memory map (COM1 only). */
    (void)mmap_parse_multiboot(
        multiboot_magic,
        (const multiboot_info_t *)(uintptr_t)multiboot_info_addr,
        &g_mmap);
    mmap_report(&g_mmap, serial_write);
    mmap_report_reservations(
        (uint32_t)(uintptr_t)_kernel_start,
        (uint32_t)(uintptr_t)_kernel_end,
        (uint32_t)(uintptr_t)stack_bottom,
        (uint32_t)(uintptr_t)stack_top,
        multiboot_info_addr,
        &g_mmap,
        serial_write);

    /* Phase 4.4.2: initialize bitmap PMM only if memory map is validated. */
    if (g_mmap.valid) {
        pmm_config_t pmm_cfg;
        pmm_stats_t pmm_stats;
        pmm_status_t pmm_st;

        pmm_cfg.multiboot_magic = multiboot_magic;
        pmm_cfg.mbi_addr = multiboot_info_addr;
        pmm_cfg.kernel_start = (uint32_t)(uintptr_t)_kernel_start;
        pmm_cfg.kernel_end = (uint32_t)(uintptr_t)_kernel_end;
        pmm_cfg.stack_start = (uint32_t)(uintptr_t)stack_bottom;
        pmm_cfg.stack_end = (uint32_t)(uintptr_t)stack_top;
        pmm_cfg.bitmap_storage = NULL;
        pmm_cfg.bitmap_storage_size = 0U;
        pmm_cfg.phys_reader = NULL;
        pmm_cfg.phys_reader_ctx = NULL;

        pmm_st = pmm_init(&g_mmap,
                          (const multiboot_info_t *)(uintptr_t)multiboot_info_addr,
                          &pmm_cfg);
        (void)pmm_get_stats(&pmm_stats);
        pmm_report(&pmm_stats, serial_write);

        if (pmm_st == PMM_OK) {
            uint32_t a = pmm_alloc_frame();
            uint32_t b = pmm_alloc_frame();
            if (a != PMM_ALLOC_FAIL && b != PMM_ALLOC_FAIL && a != b &&
                pmm_free_frame(a) == PMM_OK && pmm_free_frame(b) == PMM_OK) {
                serial_write("PMM: self-test alloc/free passed.\n");
            } else {
                serial_write("PMM: self-test alloc/free FAILED.\n");
            }
        }
    } else {
        serial_write("PMM: disabled (memory map unavailable).\n");
    }

    /* Phase 4.3: initialize descriptor tables, PIC, and PIT with IRQs disabled. */
    gdt_init();
    klog("GDT: initialized (null, kcode=0x08, kdata=0x10).\n");

    idt_init();
    klog("IDT: initialized (exceptions 0-31, IRQs 32-47).\n");

    pic_init();
    klog("PIC: remapped (master=32-39, slave=40-47, all masked).\n");

    pit_init(PIT_DEFAULT_HZ);
    pic_unmask_irq(0U);
    klog("PIT: configured at 100 Hz (IRQ0 unmasked).\n");

    /* Phase 4.4.3: initialize 32-bit non-PAE VMM and safely activate paging. */
    {
        pmm_stats_t pmm_stats;
        if (pmm_get_stats(&pmm_stats) == PMM_OK && pmm_stats.initialized) {
            vmm_layout_params_t layout;
            vmm_stats_t vmm_stats;
            vmm_status_t vst;

            layout.vga_phys = VGA_MEMORY;
            layout.vga_size = VGA_WIDTH * VGA_HEIGHT * 2U;
            layout.kernel_start = (uint32_t)(uintptr_t)_kernel_start;
            layout.kernel_end = (uint32_t)(uintptr_t)_kernel_end;
            layout.kernel_ro_end = (uint32_t)(uintptr_t)_rodata_end;
            layout.stack_start = (uint32_t)(uintptr_t)stack_bottom;
            layout.stack_end = (uint32_t)(uintptr_t)stack_top;
            layout.bitmap_phys = pmm_stats.bitmap_phys_addr;
            layout.bitmap_size = pmm_stats.bitmap_frames * PMM_FRAME_SIZE;
            layout.mbi_addr = multiboot_info_addr;
            layout.mbi_size = (uint32_t)sizeof(multiboot_info_t);
            layout.mmap_addr = g_mmap.source_mmap_addr;
            layout.mmap_size = g_mmap.source_mmap_length;

            vst = vmm_init();
            if (vst == VMM_OK) {
                vst = vmm_setup_kernel_layout(&layout);
            }
            if (vst == VMM_OK) {
                vst = vmm_activate();
            }
            (void)vmm_get_stats(&vmm_stats);
            vmm_report(&vmm_stats, serial_write);

            if (vst == VMM_OK) {
                uint32_t phys_check = 0U;
                klog("VMM: paging active (VGA/COM1 verified).\n");
                if (vmm_translate(VGA_MEMORY, &phys_check) == VMM_OK &&
                    phys_check == VGA_MEMORY &&
                    vmm_translate((uint32_t)(uintptr_t)_kernel_start, &phys_check) == VMM_OK &&
                    phys_check == (uint32_t)(uintptr_t)_kernel_start) {
                    serial_write("VMM: translation check passed.\n");
                } else {
                    serial_write("VMM: translation check FAILED.\n");
                }

                /* Phase 4.4.5: initialize fixed 64 KiB kernel heap after paging is active. */
                {
                    heap_status_t hst = heap_init();
                    heap_stats_t hstats;

                    (void)heap_get_stats(&hstats);
                    heap_report(&hstats, serial_write);

                    if (hst == HEAP_OK) {
                        uint8_t *p1 = (uint8_t *)kmalloc(24U);
                        uint8_t *p2 = (uint8_t *)kmalloc(256U);
                        uint8_t *p3 = (uint8_t *)kmalloc(4096U);
                        heap_stats_t h_after;
                        int ok = 0;

                        if (p1 != NULL && p2 != NULL && p3 != NULL &&
                            ((uintptr_t)p1 % HEAP_ALIGNMENT) == 0U &&
                            ((uintptr_t)p2 % HEAP_ALIGNMENT) == 0U &&
                            ((uintptr_t)p3 % HEAP_ALIGNMENT) == 0U) {
                            p1[0] = 0xA1U; p1[23] = 0xB2U;
                            p2[0] = 0xC3U; p2[255] = 0xD4U;
                            p3[0] = 0xE5U; p3[4095] = 0xF6U;
                            if (p1[0] == 0xA1U && p1[23] == 0xB2U &&
                                p2[0] == 0xC3U && p2[255] == 0xD4U &&
                                p3[0] == 0xE5U && p3[4095] == 0xF6U &&
                                kfree(p2) == HEAP_OK &&
                                kfree(p1) == HEAP_OK &&
                                kfree(p3) == HEAP_OK &&
                                heap_validate() == HEAP_OK &&
                                heap_get_stats(&h_after) == HEAP_OK &&
                                h_after.alloc_count == 0U &&
                                h_after.free_payload_bytes == hstats.free_payload_bytes) {
                                ok = 1;
                            }
                        }
                        serial_write(ok ? "HEAP: self-test alloc/rw/free/validate passed.\n"
                                        : "HEAP: self-test FAILED.\n");
                    }
                }
            } else {
                serial_write("VMM: paging NOT enabled (");
                serial_write(vmm_status_str(vst));
                serial_write(").\n");
            }
        } else {
            serial_write("VMM: skipped (PMM disabled).\n");
        }
    }

#ifdef TEST_EXCEPTION_DIV0
    klog("[TEST] Triggering controlled divide-by-zero exception.\n");
    {
        volatile uint32_t num = 1U;
        volatile uint32_t den = 0U;
        volatile uint32_t q = num / den;
        (void)q;
    }
#endif

#ifdef TEST_PF_NONPRESENT
    klog("[TEST] Triggering controlled non-present page fault at 0x00500000.\n");
    {
        volatile uint32_t *unmapped = (volatile uint32_t *)0x00500000U;
        volatile uint32_t val = *unmapped;
        (void)val;
    }
#endif

#ifdef TEST_PF_READONLY
    klog("[TEST] Triggering controlled read-only write page fault at 0x00600000.\n");
    {
        /* Allocates a brand-new PT in previously unused PDE 1 via recursive mapping. */
        uint32_t ro_phys = pmm_alloc_frame();
        if (ro_phys != PMM_ALLOC_FAIL &&
            vmm_map_page(0x00600000U, ro_phys, VMM_FLAG_PRESENT) == VMM_OK) {
            volatile uint32_t *ro_page = (volatile uint32_t *)0x00600000U;
            *ro_page = 0x12345678U;
        } else {
            klog("[TEST] Failed to map read-only test page.\n");
        }
    }
#endif

#ifdef TEST_VMM_DYNAMIC
    klog("[TEST] Running dynamic post-paging VMM test across unused PDEs.\n");
    {
        static const uint32_t test_vaddrs[3] = { 0x00600000U, 0x00800000U, 0x01000000U };
        pmm_stats_t before, after;
        vmm_stats_t vbefore, vafter;
        uint32_t i;
        int ok = 1;

        (void)pmm_get_stats(&before);
        (void)vmm_get_stats(&vbefore);

        for (i = 0U; i < 3U; i++) {
            uint32_t va = test_vaddrs[i];
            uint32_t phys = 0U;
            uint32_t frame;
            uint32_t pattern = 0x5A5A0000U | (i + 1U);

            if (vmm_is_mapped(va)) {
                ok = 0;
                break;
            }
            frame = pmm_alloc_frame();
            if (frame == PMM_ALLOC_FAIL) {
                ok = 0;
                break;
            }
            if (vmm_map_page(va, frame, VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) != VMM_OK) {
                (void)pmm_free_frame(frame);
                ok = 0;
                break;
            }
            if (vmm_translate(va, &phys) != VMM_OK || phys != frame) {
                ok = 0;
                break;
            }
            *(volatile uint32_t *)(uintptr_t)va = pattern;
            if (*(volatile uint32_t *)(uintptr_t)va != pattern) {
                ok = 0;
                break;
            }
            if (vmm_unmap_page(va) != VMM_OK || vmm_is_mapped(va)) {
                ok = 0;
                break;
            }
            if (pmm_free_frame(frame) != PMM_OK) {
                ok = 0;
                break;
            }
        }

        (void)pmm_get_stats(&after);
        (void)vmm_get_stats(&vafter);

        if (ok &&
            after.used_frames == before.used_frames &&
            after.free_frames == before.free_frames &&
            vafter.page_table_count == vbefore.page_table_count &&
            vafter.mapped_pages == vbefore.mapped_pages) {
            klog("[TEST] Dynamic VMM multi-PDE alloc/rw/unmap/reclaim PASSED.\n");
        } else {
            klog("[TEST] Dynamic VMM multi-PDE test FAILED.\n");
        }
    }
#endif

#ifdef TEST_HEAP_QEMU
    klog("[TEST] Running QEMU heap integration test.\n");
    {
        heap_stats_t h0, h1;
        uint32_t phys = 0U;
        uint8_t *big;
        uint8_t *p[8];
        uint32_t i, round;
        int ok = 1;

        if (heap_get_stats(&h0) != HEAP_OK || !h0.initialized) {
            ok = 0;
        }
        if (ok && (vmm_translate(HEAP_BASE_ADDR, &phys) != VMM_OK || phys == 0U)) {
            ok = 0;
        }
        if (ok && vmm_is_mapped(HEAP_BASE_ADDR + HEAP_INITIAL_BYTES)) {
            ok = 0; /* Upper guard page must remain unmapped. */
        }

        /* Multi-page allocation (12 KiB). */
        big = ok ? (uint8_t *)kmalloc(12U * 1024U) : NULL;
        if (big == NULL || ((uintptr_t)big % HEAP_ALIGNMENT) != 0U) {
            ok = 0;
        } else {
            big[0] = 0x5AU;
            big[12U * 1024U - 1U] = 0xA5U;
            if (big[0] != 0x5AU || big[12U * 1024U - 1U] != 0xA5U) {
                ok = 0;
            }
            if (kfree(big + 1U) != HEAP_ERR_INVALID_PTR) {
                ok = 0;
            }
            if (kfree(big) != HEAP_OK || kfree(big) != HEAP_ERR_DOUBLE_FREE) {
                ok = 0;
            }
        }

        /* Exhaustion check preserves existing allocation. */
        if (ok && kmalloc(HEAP_INITIAL_BYTES * 2U) != NULL) {
            ok = 0;
        }

        /* Repeated split/coalesce stress. */
        for (round = 0U; ok && round < 10U; round++) {
            for (i = 0U; i < 8U; i++) {
                p[i] = (uint8_t *)kmalloc((size_t)(i + 1U) * 128U);
                if (p[i] == NULL) {
                    ok = 0;
                    break;
                }
                p[i][0] = (uint8_t)(round + i);
            }
            for (i = 0U; ok && i < 8U; i += 2U) {
                if (kfree(p[i]) != HEAP_OK) {
                    ok = 0;
                }
            }
            for (i = 1U; ok && i < 8U; i += 2U) {
                if (kfree(p[i]) != HEAP_OK) {
                    ok = 0;
                }
            }
        }

        if (ok &&
            heap_validate() == HEAP_OK &&
            heap_get_stats(&h1) == HEAP_OK &&
            h1.alloc_count == 0U &&
            h1.block_count == 1U &&
            h1.free_payload_bytes == h0.free_payload_bytes) {
            klog("[TEST] Heap QEMU integration test PASSED.\n");
        } else {
            klog("[TEST] Heap QEMU integration test FAILED.\n");
        }
    }
#endif

#ifdef TEST_MEMORY_INTEGRATION
    klog("[TEST] Running 100-cycle integrated PMM/VMM/heap stress test.\n");
    {
        static const uint32_t test_vas[3] = { 0x00600000U, 0x00800000U, 0x01000000U };
        pmm_stats_t p0, p1;
        vmm_stats_t v0, v1;
        heap_stats_t h0, h1;
        uint32_t cycle;
        int ok = 1;

        (void)pmm_get_stats(&p0);
        (void)vmm_get_stats(&v0);
        (void)heap_get_stats(&h0);

        for (cycle = 0U; ok && cycle < 100U; cycle++) {
            uint32_t frames[3];
            uint8_t *hptrs[4];
            uint32_t i;

            for (i = 0U; i < 3U; i++) {
                uint32_t phys = 0U;
                uint32_t pat = 0xA5000000U ^ (cycle << 4U) ^ i;

                frames[i] = pmm_alloc_frame();
                if (frames[i] == PMM_ALLOC_FAIL) {
                    ok = 0;
                    break;
                }
                if (vmm_map_page(test_vas[i], frames[i],
                                 VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE) != VMM_OK) {
                    (void)pmm_free_frame(frames[i]);
                    ok = 0;
                    break;
                }
                if (vmm_translate(test_vas[i], &phys) != VMM_OK || phys != frames[i]) {
                    ok = 0;
                    break;
                }
                *(volatile uint32_t *)(uintptr_t)test_vas[i] = pat;
                if (*(volatile uint32_t *)(uintptr_t)test_vas[i] != pat) {
                    ok = 0;
                    break;
                }
            }

            if (ok) {
                for (i = 0U; i < 4U; i++) {
                    size_t sz = (size_t)((i + 1U) * 64U);
                    hptrs[i] = (uint8_t *)kmalloc(sz);
                    if (hptrs[i] == NULL || ((uintptr_t)hptrs[i] % HEAP_ALIGNMENT) != 0U) {
                        ok = 0;
                        break;
                    }
                    hptrs[i][0] = (uint8_t)(cycle + i);
                    hptrs[i][sz - 1U] = (uint8_t)(~(cycle + i));
                }
                if (ok) {
                    for (i = 0U; i < 4U; i++) {
                        uint32_t idx = (i + cycle) & 3U;
                        size_t sz = (size_t)((idx + 1U) * 64U);
                        if (hptrs[idx][0] != (uint8_t)(cycle + idx) ||
                            hptrs[idx][sz - 1U] != (uint8_t)(~(cycle + idx))) {
                            ok = 0;
                        }
                        if (kfree(hptrs[idx]) != HEAP_OK) {
                            ok = 0;
                        }
                    }
                }
            }

            for (i = 0U; ok && i < 3U; i++) {
                if (vmm_unmap_page(test_vas[i]) != VMM_OK ||
                    pmm_free_frame(frames[i]) != PMM_OK) {
                    ok = 0;
                }
            }
            if (ok && heap_validate() != HEAP_OK) {
                ok = 0;
            }
        }

        (void)pmm_get_stats(&p1);
        (void)vmm_get_stats(&v1);
        (void)heap_get_stats(&h1);

        if (ok &&
            p1.used_frames == p0.used_frames &&
            p1.free_frames == p0.free_frames &&
            v1.page_table_count == v0.page_table_count &&
            v1.mapped_pages == v0.mapped_pages &&
            h1.alloc_count == 0U &&
            h1.block_count == 1U &&
            h1.free_payload_bytes == h0.free_payload_bytes) {
            klog("[TEST] Memory integration 100 cycles PASSED.\n");
        } else {
            klog("[TEST] Memory integration test FAILED.\n");
        }
    }
#endif

    klog("Kernel entering safe halt loop.\n");
    __asm__ volatile ("sti");

    for (;;) {
        __asm__ volatile ("hlt");
    }
}
