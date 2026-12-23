#ifndef STAGE2_POLICY_H
#define STAGE2_POLICY_H

#include <stdint.h>

#define RISK_LOW    0U
#define RISK_MEDIUM 1U
#define RISK_HIGH   2U

void policy_init(void);
uint32_t policy_risk_of(const char *cmd);
const char *policy_risk_name(uint32_t risk);
uint32_t policy_propose(const char *action);
int policy_approve(uint32_t id);
int policy_deny(uint32_t id);
void policy_audit_print(void);

#endif
