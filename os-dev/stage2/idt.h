#ifndef STAGE2_IDT_H
#define STAGE2_IDT_H

#include <stdint.h>

void idt_init(void);
uint32_t get_timer_ticks(void);
int kbd_getc(void);

#endif
