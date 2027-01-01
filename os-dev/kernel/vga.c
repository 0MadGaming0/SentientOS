#include "vga.h"

static volatile uint16_t *const g_vga_buf = (volatile uint16_t *)VGA_MEMORY;
static size_t g_row = 0;
static size_t g_col = 0;
static uint8_t g_color = VGA_COLOR_LIGHT_GREY;

static uint16_t vga_entry(char c, uint8_t color)
{
    return (uint16_t)(uint8_t)c | ((uint16_t)color << 8);
}

static void vga_scroll(void)
{
    size_t r;
    size_t c;
    for (r = 1; r < VGA_HEIGHT; r++) {
        for (c = 0; c < VGA_WIDTH; c++) {
            g_vga_buf[(r - 1) * VGA_WIDTH + c] = g_vga_buf[r * VGA_WIDTH + c];
        }
    }
    for (c = 0; c < VGA_WIDTH; c++) {
        g_vga_buf[(VGA_HEIGHT - 1) * VGA_WIDTH + c] = vga_entry(' ', g_color);
    }
    g_row = VGA_HEIGHT - 1;
}

void vga_init(void)
{
    g_color = VGA_COLOR_LIGHT_GREY;
    vga_clear();
}

void vga_clear(void)
{
    size_t i;
    const uint16_t blank = vga_entry(' ', g_color);
    for (i = 0; i < VGA_WIDTH * VGA_HEIGHT; i++) {
        g_vga_buf[i] = blank;
    }
    g_row = 0;
    g_col = 0;
}

void vga_set_color(uint8_t color)
{
    g_color = color;
}

void vga_putchar(char c)
{
    if (c == '\r') {
        g_col = 0;
        return;
    }
    if (c == '\n') {
        g_col = 0;
        g_row++;
        if (g_row >= VGA_HEIGHT) {
            vga_scroll();
        }
        return;
    }

    if (g_row >= VGA_HEIGHT) {
        vga_scroll();
    }
    if (g_col >= VGA_WIDTH) {
        g_col = 0;
        g_row++;
        if (g_row >= VGA_HEIGHT) {
            vga_scroll();
        }
    }

    g_vga_buf[g_row * VGA_WIDTH + g_col] = vga_entry(c, g_color);
    g_col++;
    if (g_col >= VGA_WIDTH) {
        g_col = 0;
        g_row++;
        if (g_row >= VGA_HEIGHT) {
            vga_scroll();
        }
    }
}

void vga_write_n(const char *str, size_t len)
{
    size_t i;
    if (str == NULL) {
        return;
    }
    for (i = 0; i < len; i++) {
        if (str[i] == '\0') {
            break;
        }
        vga_putchar(str[i]);
    }
}

void vga_write(const char *str)
{
    size_t i = 0;
    if (str == NULL) {
        return;
    }
    while (str[i] != '\0') {
        vga_putchar(str[i]);
        i++;
    }
}

size_t vga_row(void)
{
    return g_row;
}

size_t vga_col(void)
{
    return g_col;
}
