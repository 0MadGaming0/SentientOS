MAKE = make
BUILD = build
IMG = $(BUILD)/sentientos.img
STAGE1_BIN = stage1/build/boot.bin
STAGE2_BIN = stage2/build/stage2.bin

all: $(IMG)

$(BUILD):
	mkdir -p $(BUILD)

stage1:
	$(MAKE) -C stage1

stage2:
	$(MAKE) -C stage2

$(IMG): stage1 stage2 | $(BUILD)
	dd if=/dev/zero of=$(IMG) bs=512 count=2880 status=none
	mkfs.fat -F 12 -n "SENTIENTOS" $(IMG) >/dev/null
	dd if=$(STAGE1_BIN) of=$(IMG) bs=512 count=1 conv=notrunc status=none
	mcopy -i $(IMG) $(STAGE2_BIN) ::STAGE2.BIN

run: $(IMG)
	qemu-system-i386 -fda $(IMG)

inspect: $(IMG)
	mdir -i $(IMG)

clean:
	$(MAKE) -C stage1 clean
	$(MAKE) -C stage2 clean
	rm -rf $(BUILD)

.PHONY: all stage1 stage2 run inspect clean