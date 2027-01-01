#include "serial.h"

static int g_serial_ok = 0;

static inline void outb(uint16_t port, uint8_t value)
{
    __asm__ volatile ("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static int serial_wait_tx_empty(void)
{
    uint32_t tries;
    for (tries = 0; tries < SERIAL_POLL_LIMIT; tries++) {
        if ((inb(COM1_PORT + 5) & 0x20U) != 0U) {
            return 1;
        }
    }
    return 0;
}

int serial_init(void)
{
    outb(COM1_PORT + 1, 0x00U); /* Disable interrupts */
    outb(COM1_PORT + 3, 0x80U); /* Enable DLAB (set baud divisor) */
    outb(COM1_PORT + 0, 0x03U); /* Divisor low byte: 38400 baud */
    outb(COM1_PORT + 1, 0x00U); /* Divisor high byte */
    outb(COM1_PORT + 3, 0x03U); /* 8 bits, no parity, 1 stop bit */
    outb(COM1_PORT + 2, 0xC7U); /* Enable FIFO, clear, 14-byte threshold */
    outb(COM1_PORT + 4, 0x0BU); /* IRQs enabled, RTS/DSR set */

    /* Loopback self-test */
    outb(COM1_PORT + 4, 0x1EU);
    outb(COM1_PORT + 0, 0xAEU);
    if (inb(COM1_PORT + 0) != 0xAEU) {
        g_serial_ok = 0;
        return 0;
    }

    /* Normal operation mode */
    outb(COM1_PORT + 4, 0x0FU);
    g_serial_ok = 1;
    return 1;
}

int serial_is_ready(void)
{
    return g_serial_ok;
}

int serial_putchar(char c)
{
    if (!g_serial_ok) {
        return 0;
    }
    if (!serial_wait_tx_empty()) {
        return 0;
    }
    outb(COM1_PORT + 0, (uint8_t)c);
    return 1;
}

void serial_write_n(const char *str, size_t len)
{
    size_t i;
    if (str == NULL) {
        return;
    }
    for (i = 0; i < len; i++) {
        if (str[i] == '\0') {
            break;
        }
        if (str[i] == '\n') {
            (void)serial_putchar('\r');
        }
        (void)serial_putchar(str[i]);
    }
}

void serial_write(const char *str)
{
    size_t i = 0;
    if (str == NULL) {
        return;
    }
    while (str[i] != '\0') {
        if (str[i] == '\n') {
            (void)serial_putchar('\r');
        }
        (void)serial_putchar(str[i]);
        i++;
    }
}
