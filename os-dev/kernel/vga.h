#ifndef SENTIENTOS_VGA_H
#define SENTIENTOS_VGA_H

#include <stddef.h>
#include <stdint.h>

#define VGA_WIDTH  80U
#define VGA_HEIGHT 25U
#define VGA_MEMORY 0xB8000U

#define VGA_COLOR_LIGHT_GREY 0x07U
#define VGA_COLOR_AMBER      0x0EU

void vga_init(void);
void vga_clear(void);
void vga_set_color(uint8_t color);
void vga_putchar(char c);
void vga_write(const char *str);
void vga_write_n(const char *str, size_t len);
size_t vga_row(void);
size_t vga_col(void);

#endif /* SENTIENTOS_VGA_H */
