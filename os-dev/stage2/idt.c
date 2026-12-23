#include "idt.h"
#include "io.h"

#define PIC1_CMD 0x20
#define PIC1_DATA 0x21
#define PIC2_CMD 0xA0
#define PIC2_DATA 0xA1
#define PIC_EOI 0x20

struct idt_entry {
  uint16_t base_low;
  uint16_t selector;
  uint8_t zero;
  uint8_t flags;
  uint16_t base_high;
} __attribute__((packed));

struct idt_ptr {
  uint16_t limit;
  uint32_t base;
} __attribute__((packed));

#define KBD_BUF_SIZE 64U

static struct idt_entry idt[256];
static struct idt_ptr idtr;
static volatile uint32_t timer_ticks;
static volatile uint8_t kbd_buf[KBD_BUF_SIZE];
static volatile uint32_t kbd_head;
static volatile uint32_t kbd_tail;

static const char scancode_map[128] = {
    0,   27,  '1',  '2',  '3',  '4', '5', '6',  '7', '8', '9', '0',
    '-', '=', '\b', '\t', 'q',  'w', 'e', 'r',  't', 'y', 'u', 'i',
    'o', 'p', '[',  ']',  '\n', 0,   'a', 's',  'd', 'f', 'g', 'h',
    'j', 'k', 'l',  ';',  '\'', '`', 0,   '\\', 'z', 'x', 'c', 'v',
    'b', 'n', 'm',  ',',  '.',  '/', 0,   '*',  0,   ' '};

extern void idt_load(struct idt_ptr *ptr);
extern void isr_default(void);
extern void irq0_stub(void);
extern void irq1_stub(void);

static void idt_set_gate(uint8_t num, uint32_t base, uint16_t sel,
                         uint8_t flags) {
  idt[num].base_low = (uint16_t)(base & 0xFFFF);
  idt[num].selector = sel;
  idt[num].zero = 0;
  idt[num].flags = flags;
  idt[num].base_high = (uint16_t)((base >> 16) & 0xFFFF);
}

static void pic_remap(void) {
  outb(PIC1_CMD, 0x11);
  io_wait();
  outb(PIC2_CMD, 0x11);
  io_wait();

  outb(PIC1_DATA, 0x20);
  io_wait();
  outb(PIC2_DATA, 0x28);
  io_wait();

  outb(PIC1_DATA, 0x04);
  io_wait();
  outb(PIC2_DATA, 0x02);
  io_wait();

  outb(PIC1_DATA, 0x01);
  io_wait();
  outb(PIC2_DATA, 0x01);
  io_wait();

  /* Unmask only IRQ0 (timer) and IRQ1 (keyboard) on master PIC */
  outb(PIC1_DATA, 0xFC);
  outb(PIC2_DATA, 0xFF);
}

void irq0_handler(void) {
  timer_ticks++;
  outb(PIC1_CMD, PIC_EOI);
}

void irq1_handler(void) {
  uint8_t sc = inb(0x60);
  if ((sc & 0x80U) == 0 && sc < sizeof(scancode_map)) {
    char c = scancode_map[sc];
    if (c != 0) {
      uint32_t next = (kbd_head + 1U) & (KBD_BUF_SIZE - 1U);
      if (next != kbd_tail) {
        kbd_buf[kbd_head] = (uint8_t)c;
        kbd_head = next;
      }
    }
  }
  outb(PIC1_CMD, PIC_EOI);
}

int kbd_getc(void) {
  uint8_t c;
  if (kbd_head == kbd_tail) {
    return -1;
  }
  c = kbd_buf[kbd_tail];
  kbd_tail = (kbd_tail + 1U) & (KBD_BUF_SIZE - 1U);
  return (int)c;
}

uint32_t get_timer_ticks(void) { return timer_ticks; }

void idt_init(void) {
  uint32_t i;
  timer_ticks = 0;
  kbd_head = 0;
  kbd_tail = 0;

  for (i = 0; i < 256; i++) {
    idt_set_gate((uint8_t)i, (uint32_t)isr_default, 0x08, 0x8E);
  }

  idt_set_gate(0x20, (uint32_t)irq0_stub, 0x08, 0x8E);
  idt_set_gate(0x21, (uint32_t)irq1_stub, 0x08, 0x8E);

  idtr.limit = (uint16_t)(sizeof(idt) - 1);
  idtr.base = (uint32_t)idt;

  pic_remap();
  idt_load(&idtr);
}
