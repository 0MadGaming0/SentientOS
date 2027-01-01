#ifndef SENTIENTOS_PIT_H
#define SENTIENTOS_PIT_H

#include <stdint.h>

#define PIT_BASE_HZ    1193182U
#define PIT_DEFAULT_HZ 100U

void pit_init(uint32_t frequency_hz);
void pit_on_tick(void);
uint32_t pit_ticks(void);

#endif /* SENTIENTOS_PIT_H */
