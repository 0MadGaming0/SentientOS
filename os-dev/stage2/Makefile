ASM = nasm
BUILD = build

all: $(BUILD)/stage2.bin

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/stage2.bin: stage2.asm | $(BUILD)
	$(ASM) -f bin stage2.asm -o $(BUILD)/stage2.bin

clean:
	rm -rf $(BUILD)

.PHONY: all clean