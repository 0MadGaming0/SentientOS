#include <stdint.h>
void kmain(uint32_t drive) {
    volatile uint16_t *vga = (volatile uint16_t *)0xB8000;
    const char *msg = "SentientOS Stage 4 (32-bit C) OK";
    for (int i = 0; msg[i]; i++) vga[i] = (uint16_t)(0x0F00 | (uint8_t)msg[i]);
    (void)drive;
    for (;;) __asm__ volatile ("hlt");
}