#include "heap.h"
#include "idt.h"
#include "io.h"
#include "mem.h"
#include "shell.h"
#include <stdint.h>

void kmain(uint32_t boot_drive) {
  void *a;
  void *b;

  io_init();
  clear_screen();

  puts("\r\nSentientOS Stage 2 (32-bit C) loaded!\r\n");
  puts("Boot drive: 0x");
  print_hex8((uint8_t)boot_drive);
  puts("\r\n");

  pmm_init();
  puts("PMM pages (free/total): 0x");
  print_hex32(pmm_get_free_pages());
  puts(" / 0x");
  print_hex32(pmm_get_total_pages());
  puts("\r\n");

  heap_init();
  puts("Heap init pages: 0x");
  print_hex32(heap_get_pages());
  puts(", free bytes: 0x");
  print_hex32(heap_get_free_bytes());
  puts("\r\n");

  a = kmalloc(64);
  b = kmalloc(128);
  puts("kmalloc(64)=0x");
  print_hex32((uint32_t)a);
  puts(" kmalloc(128)=0x");
  print_hex32((uint32_t)b);
  puts("\r\nHeap free after alloc: 0x");
  print_hex32(heap_get_free_bytes());
  kfree(a);
  kfree(b);
  puts(", after free: 0x");
  print_hex32(heap_get_free_bytes());
  puts("\r\n");

  idt_init();
  puts("IDT + PIC ready, enabling interrupts...\r\n");
  __asm__ volatile("sti");

  while (get_timer_ticks() < 3) {
    __asm__ volatile("hlt");
  }

  puts("IRQ0 ticks: 0x");
  print_hex32(get_timer_ticks());
  puts("\r\n");

  shell_run();
}
