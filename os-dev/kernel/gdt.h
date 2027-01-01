#ifndef SENTIENTOS_GDT_H
#define SENTIENTOS_GDT_H

#include <stdint.h>

#define GDT_KERNEL_CODE_SEL 0x08U
#define GDT_KERNEL_DATA_SEL 0x10U

void gdt_init(void);

#endif /* SENTIENTOS_GDT_H */
