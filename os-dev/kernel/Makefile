# SentientOS Phase 4.2 / 4.3 — Freestanding 32-bit C Kernel Makefile
ASM     = nasm
CC      = gcc
LD      = ld
QEMU    = qemu-system-i386

BUILD       = build
KERNEL      = $(BUILD)/sentientos-kernel.elf
KERNEL_EXC  = $(BUILD)/sentientos-kernel-test-exc.elf

ASFLAGS = -f elf32
CFLAGS  = -m32 -ffreestanding -fno-pie -fno-stack-protector -nostdlib \
          -fno-asynchronous-unwind-tables -Wall -Wextra -Werror -O2
LDFLAGS = -m elf_i386 -T linker.ld -nostdlib -z noexecstack

COMMON_OBJS = $(BUILD)/entry.o $(BUILD)/interrupts.o $(BUILD)/vga.o $(BUILD)/serial.o \
              $(BUILD)/gdt.o $(BUILD)/idt.o $(BUILD)/pic.o $(BUILD)/pit.o
OBJS        = $(COMMON_OBJS) $(BUILD)/kmain.o

all: $(KERNEL)

test-exc: $(KERNEL_EXC)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/entry.o: entry.asm | $(BUILD)
	$(ASM) $(ASFLAGS) entry.asm -o $@

$(BUILD)/interrupts.o: interrupts.asm | $(BUILD)
	$(ASM) $(ASFLAGS) interrupts.asm -o $@

$(BUILD)/kmain.o: kmain.c gdt.h idt.h pic.h pit.h serial.h vga.h | $(BUILD)
	$(CC) $(CFLAGS) -c kmain.c -o $@

$(BUILD)/kmain_exc.o: kmain.c gdt.h idt.h pic.h pit.h serial.h vga.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_EXCEPTION_DIV0 -c kmain.c -o $@

$(BUILD)/vga.o: vga.c vga.h | $(BUILD)
	$(CC) $(CFLAGS) -c vga.c -o $@

$(BUILD)/serial.o: serial.c serial.h | $(BUILD)
	$(CC) $(CFLAGS) -c serial.c -o $@

$(BUILD)/gdt.o: gdt.c gdt.h | $(BUILD)
	$(CC) $(CFLAGS) -c gdt.c -o $@

$(BUILD)/idt.o: idt.c idt.h gdt.h pic.h pit.h serial.h vga.h | $(BUILD)
	$(CC) $(CFLAGS) -c idt.c -o $@

$(BUILD)/pic.o: pic.c pic.h | $(BUILD)
	$(CC) $(CFLAGS) -c pic.c -o $@

$(BUILD)/pit.o: pit.c pit.h serial.h vga.h | $(BUILD)
	$(CC) $(CFLAGS) -c pit.c -o $@

$(KERNEL): $(OBJS) linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(OBJS) -o $@

$(KERNEL_EXC): $(COMMON_OBJS) $(BUILD)/kmain_exc.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_exc.o -o $@

inspect: $(KERNEL)
	readelf -h -S $(KERNEL)
	objdump -s -j .text $(KERNEL) | head -n 20

run: $(KERNEL)
	$(QEMU) -kernel $(KERNEL) -serial stdio -display none

clean:
	rm -rf $(BUILD)

.PHONY: all test-exc inspect run clean
