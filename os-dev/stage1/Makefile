
ASM = nasm
BUILD = build

all: $(BUILD)/boot.bin

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/boot.bin: boot.asm | $(BUILD)
	$(ASM) -f bin boot.asm -o $(BUILD)/boot.bin

run: all
	qemu-system-i386 -drive format=raw,file=$(BUILD)/boot.bin

clean:
	rm -rf $(BUILD)

.PHONY: all run clean
