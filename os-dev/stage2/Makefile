ASM = nasm
CC = gcc
LD = ld
BUILD = build

CFLAGS = -m32 -ffreestanding -nostdlib -fno-pic -fno-pie -fno-stack-protector -O2 -Wall -Wextra
LDFLAGS = -m elf_i386 -T linker.ld --oformat binary

all: $(BUILD)/stage2.bin

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/entry.o: entry.asm | $(BUILD)
	$(ASM) -f elf32 entry.asm -o $(BUILD)/entry.o

$(BUILD)/main.o: main.c | $(BUILD)
	$(CC) $(CFLAGS) -c main.c -o $(BUILD)/main.o

$(BUILD)/stage2.bin: $(BUILD)/entry.o $(BUILD)/main.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(BUILD)/entry.o $(BUILD)/main.o -o $(BUILD)/stage2.bin

clean:
	rm -rf $(BUILD)

.PHONY: all clean