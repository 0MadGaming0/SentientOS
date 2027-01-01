#ifndef SENTIENTOS_SERIAL_H
#define SENTIENTOS_SERIAL_H

#include <stddef.h>
#include <stdint.h>

#define COM1_PORT         0x3F8U
#define SERIAL_POLL_LIMIT 100000U

/* Returns 1 if COM1 passed initialization loopback check, 0 otherwise. */
int serial_init(void);
int serial_is_ready(void);
/* Returns 1 if byte transmitted within bounded poll limit, 0 on timeout. */
int serial_putchar(char c);
void serial_write(const char *str);
void serial_write_n(const char *str, size_t len);

#endif /* SENTIENTOS_SERIAL_H */
