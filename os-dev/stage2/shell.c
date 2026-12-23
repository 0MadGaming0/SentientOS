#include "shell.h"
#include "io.h"
#include "idt.h"
#include "mem.h"
#include "heap.h"

#define CMD_BUF_SIZE 64U

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static void shell_exec(const char *cmd) {
    if (cmd[0] == '\0') {
        return;
    }
    if (str_eq(cmd, "help")) {
        puts("Commands: help, mem, heap, ticks\r\n");
    } else if (str_eq(cmd, "mem")) {
        puts("PMM pages (free/total): 0x");
        print_hex32(pmm_get_free_pages());
        puts(" / 0x");
        print_hex32(pmm_get_total_pages());
        puts("\r\n");
    } else if (str_eq(cmd, "heap")) {
        puts("Heap pages: 0x");
        print_hex32(heap_get_pages());
        puts(", free bytes: 0x");
        print_hex32(heap_get_free_bytes());
        puts("\r\n");
    } else if (str_eq(cmd, "ticks")) {
        puts("IRQ0 ticks: 0x");
        print_hex32(get_timer_ticks());
        puts("\r\n");
    } else {
        puts("Unknown: ");
        puts(cmd);
        puts("\r\n");
    }
}

void shell_run(void) {
    char buf[CMD_BUF_SIZE];
    uint32_t len = 0;

    puts("sentient> ");
    for (;;) {
        int ch = kbd_getc();
        if (ch < 0) {
            ch = serial_getc();
        }
        if (ch < 0) {
            __asm__ volatile ("hlt");
            continue;
        }
        if (ch == '\r' || ch == '\n') {
            puts("\r\n");
            buf[len] = '\0';
            shell_exec(buf);
            len = 0;
            puts("sentient> ");
        } else if (ch == '\b' || ch == 0x7F) {
            if (len > 0) {
                len--;
                puts("\b \b");
            }
        } else if (ch >= 32 && ch < 127 && len + 1U < CMD_BUF_SIZE) {
            buf[len++] = (char)ch;
            putc((char)ch);
        }
    }
}
