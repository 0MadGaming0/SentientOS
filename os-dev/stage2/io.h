#ifndef STAGE2_IO_H
#define STAGE2_IO_H

#include <stdint.h>

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile ("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void io_wait(void) {
    outb(0x80, 0);
}

void io_init(void);
void clear_screen(void);
void putc(char c);
int serial_getc(void);
void puts(const char *s);
void print_hex8(uint8_t v);
void print_hex32(uint32_t v);

#endif
