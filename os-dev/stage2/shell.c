#include "shell.h"
#include "io.h"
#include "idt.h"
#include "mem.h"
#include "heap.h"
#include "policy.h"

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

static int str_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s != *prefix) {
            return 0;
        }
        s++;
        prefix++;
    }
    return 1;
}

static int parse_u32(const char *s, uint32_t *out) {
    uint32_t val = 0;
    if (*s == '\0') {
        return -1;
    }
    while (*s) {
        if (*s < '0' || *s > '9') {
            return -1;
        }
        val = val * 10U + (uint32_t)(*s - '0');
        s++;
    }
    *out = val;
    return 0;
}

static void shell_exec(const char *cmd) {
    if (cmd[0] == '\0') {
        return;
    }
    if (str_eq(cmd, "help")) {
        puts("Commands: help, mem, heap, ticks, ticket <act>, approve <id>, deny <id>, audit\r\n");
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
    } else if (str_starts_with(cmd, "ticket ")) {
        const char *action = cmd + 7;
        uint32_t id = policy_propose(action);
        puts("Ticket #0x");
        print_hex8((uint8_t)id);
        puts(" proposed (risk=");
        puts(policy_risk_name(policy_risk_of(action)));
        puts(")\r\n");
    } else if (str_starts_with(cmd, "approve ")) {
        uint32_t id = 0;
        if (parse_u32(cmd + 8, &id) == 0 && policy_approve(id) == 0) {
            puts("Approved ticket #0x");
            print_hex8((uint8_t)id);
            puts("\r\n");
        } else {
            puts("Ticket not found or not pending\r\n");
        }
    } else if (str_starts_with(cmd, "deny ")) {
        uint32_t id = 0;
        if (parse_u32(cmd + 5, &id) == 0 && policy_deny(id) == 0) {
            puts("Denied ticket #0x");
            print_hex8((uint8_t)id);
            puts("\r\n");
        } else {
            puts("Ticket not found or not pending\r\n");
        }
    } else if (str_eq(cmd, "audit")) {
        policy_audit_print();
    } else {
        puts("Unknown: ");
        puts(cmd);
        puts("\r\n");
    }
}

void shell_run(void) {
    char buf[CMD_BUF_SIZE];
    uint32_t len = 0;

    policy_init();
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
