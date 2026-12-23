#include "policy.h"
#include "io.h"
#include "idt.h"

#define POLICY_MAX_TICKETS 8U
#define POLICY_ACTION_LEN  32U

#define TICKET_PENDING  0U
#define TICKET_APPROVED 1U
#define TICKET_DENIED   2U

struct policy_ticket {
    uint32_t id;
    uint32_t risk;
    uint32_t state;
    uint32_t tick;
    char action[POLICY_ACTION_LEN];
};

static struct policy_ticket tickets[POLICY_MAX_TICKETS];
static uint32_t ticket_next_id;
static uint32_t ticket_write_idx;
static uint32_t ticket_count;

static int p_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static void p_copy(char *dst, const char *src, uint32_t max_len) {
    uint32_t i = 0;
    while (src[i] && i + 1U < max_len) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static const char *state_name(uint32_t state) {
    if (state == TICKET_APPROVED) {
        return "APPROVED";
    }
    if (state == TICKET_DENIED) {
        return "DENIED";
    }
    return "PENDING";
}

void policy_init(void) {
    uint32_t i;
    ticket_next_id = 1U;
    ticket_write_idx = 0U;
    ticket_count = 0U;
    for (i = 0; i < POLICY_MAX_TICKETS; i++) {
        tickets[i].id = 0U;
        tickets[i].risk = RISK_LOW;
        tickets[i].state = TICKET_PENDING;
        tickets[i].tick = 0U;
        tickets[i].action[0] = '\0';
    }
}

uint32_t policy_risk_of(const char *cmd) {
    if (p_streq(cmd, "help") || p_streq(cmd, "ticks") || p_streq(cmd, "audit")) {
        return RISK_LOW;
    }
    if (p_streq(cmd, "mem") || p_streq(cmd, "heap")) {
        return RISK_MEDIUM;
    }
    return RISK_HIGH;
}

const char *policy_risk_name(uint32_t risk) {
    if (risk == RISK_LOW) {
        return "LOW";
    }
    if (risk == RISK_MEDIUM) {
        return "MED";
    }
    return "HIGH";
}

uint32_t policy_propose(const char *action) {
    struct policy_ticket *t = &tickets[ticket_write_idx];
    uint32_t id = ticket_next_id++;

    t->id = id;
    t->risk = policy_risk_of(action);
    t->state = TICKET_PENDING;
    t->tick = get_timer_ticks();
    p_copy(t->action, action, POLICY_ACTION_LEN);

    ticket_write_idx = (ticket_write_idx + 1U) & (POLICY_MAX_TICKETS - 1U);
    if (ticket_count < POLICY_MAX_TICKETS) {
        ticket_count++;
    }
    return id;
}

static int policy_transition(uint32_t id, uint32_t new_state) {
    uint32_t i;
    for (i = 0; i < POLICY_MAX_TICKETS; i++) {
        if (tickets[i].id == id && tickets[i].state == TICKET_PENDING) {
            tickets[i].state = new_state;
            return 0;
        }
    }
    return -1;
}

int policy_approve(uint32_t id) {
    return policy_transition(id, TICKET_APPROVED);
}

int policy_deny(uint32_t id) {
    return policy_transition(id, TICKET_DENIED);
}

void policy_audit_print(void) {
    uint32_t i;
    uint32_t start;

    if (ticket_count == 0U) {
        puts("Audit log empty\r\n");
        return;
    }

    start = (ticket_count < POLICY_MAX_TICKETS) ? 0U : ticket_write_idx;
    for (i = 0; i < ticket_count; i++) {
        uint32_t idx = (start + i) & (POLICY_MAX_TICKETS - 1U);
        struct policy_ticket *t = &tickets[idx];
        puts("#0x");
        print_hex8((uint8_t)t->id);
        puts(" [");
        puts(policy_risk_name(t->risk));
        puts("] ");
        puts(state_name(t->state));
        puts(" t=0x");
        print_hex32(t->tick);
        puts(" ");
        puts(t->action);
        puts("\r\n");
    }
}
