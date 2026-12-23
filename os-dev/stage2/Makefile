ASM = nasm
CC = gcc
LD = ld
BUILD = build

CFLAGS = -m32 -ffreestanding -nostdlib -fno-pic -fno-pie -fno-stack-protector -O2 -Wall -Wextra
LDFLAGS = -m elf_i386 -T linker.ld --oformat binary

OBJS = $(BUILD)/entry.o $(BUILD)/idt_asm.o $(BUILD)/main.o $(BUILD)/io.o $(BUILD)/idt.o $(BUILD)/mem.o $(BUILD)/heap.o $(BUILD)/policy.o $(BUILD)/shell.o

all: $(BUILD)/stage2.bin

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/entry.o: entry.asm | $(BUILD)
	$(ASM) -f elf32 entry.asm -o $(BUILD)/entry.o

$(BUILD)/idt_asm.o: idt.asm | $(BUILD)
	$(ASM) -f elf32 idt.asm -o $(BUILD)/idt_asm.o

$(BUILD)/main.o: main.c io.h idt.h mem.h heap.h shell.h | $(BUILD)
	$(CC) $(CFLAGS) -c main.c -o $(BUILD)/main.o

$(BUILD)/io.o: io.c io.h | $(BUILD)
	$(CC) $(CFLAGS) -c io.c -o $(BUILD)/io.o

$(BUILD)/idt.o: idt.c idt.h io.h | $(BUILD)
	$(CC) $(CFLAGS) -c idt.c -o $(BUILD)/idt.o

$(BUILD)/mem.o: mem.c mem.h | $(BUILD)
	$(CC) $(CFLAGS) -c mem.c -o $(BUILD)/mem.o

$(BUILD)/heap.o: heap.c heap.h mem.h | $(BUILD)
	$(CC) $(CFLAGS) -c heap.c -o $(BUILD)/heap.o

$(BUILD)/policy.o: policy.c policy.h io.h idt.h | $(BUILD)
	$(CC) $(CFLAGS) -c policy.c -o $(BUILD)/policy.o

$(BUILD)/shell.o: shell.c shell.h io.h idt.h mem.h heap.h policy.h | $(BUILD)
	$(CC) $(CFLAGS) -c shell.c -o $(BUILD)/shell.o

$(BUILD)/stage2.bin: $(OBJS) linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(OBJS) -o $(BUILD)/stage2.bin

clean:
	rm -rf $(BUILD)

.PHONY: all clean