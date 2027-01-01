#ifndef SENTIENTOS_PIC_H
#define SENTIENTOS_PIC_H

#include <stdint.h>

#define PIC_MASTER_OFFSET 0x20U  /* IRQ0-IRQ7  -> vectors 32-39 */
#define PIC_SLAVE_OFFSET  0x28U  /* IRQ8-IRQ15 -> vectors 40-47 */

void pic_init(void);
void pic_unmask_irq(uint8_t irq);
void pic_mask_irq(uint8_t irq);
void pic_send_eoi(uint8_t irq);

#endif /* SENTIENTOS_PIC_H */
