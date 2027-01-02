# SentientOS Phase 4.2 / 4.3 — Freestanding 32-bit C Kernel Makefile
ASM     = nasm
CC      = gcc
LD      = ld
QEMU    = qemu-system-i386

BUILD       = build
KERNEL      = $(BUILD)/sentientos-kernel.elf
KERNEL_EXC  = $(BUILD)/sentientos-kernel-test-exc.elf
KERNEL_PF_NP = $(BUILD)/sentientos-kernel-test-pf-np.elf
KERNEL_PF_RO = $(BUILD)/sentientos-kernel-test-pf-ro.elf
KERNEL_VMM_DYN = $(BUILD)/sentientos-kernel-test-vmm-dyn.elf
KERNEL_HEAP_QEMU = $(BUILD)/sentientos-kernel-test-heap.elf
KERNEL_MEM_INT = $(BUILD)/sentientos-kernel-test-mem.elf

ASFLAGS = -f elf32
CFLAGS  = -m32 -ffreestanding -fno-pie -fno-stack-protector -nostdlib \
          -fno-asynchronous-unwind-tables -Wall -Wextra -Werror -O2
LDFLAGS = -m elf_i386 -T linker.ld -nostdlib -z noexecstack

COMMON_OBJS = $(BUILD)/entry.o $(BUILD)/interrupts.o $(BUILD)/paging.o \
              $(BUILD)/vga.o $(BUILD)/serial.o \
              $(BUILD)/gdt.o $(BUILD)/idt.o $(BUILD)/pic.o $(BUILD)/pit.o \
              $(BUILD)/memory_map.o $(BUILD)/pmm.o $(BUILD)/vmm.o $(BUILD)/heap.o
OBJS        = $(COMMON_OBJS) $(BUILD)/kmain.o
MMAP_TEST   = $(BUILD)/test_memory_map
PMM_TEST    = $(BUILD)/test_pmm
VMM_TEST    = $(BUILD)/test_vmm
HEAP_TEST   = $(BUILD)/test_heap

all: $(KERNEL)

test-exc: $(KERNEL_EXC)

test-pf: $(KERNEL_PF_NP) $(KERNEL_PF_RO)

test-vmm-dyn: $(KERNEL_VMM_DYN)

test-heap-qemu: $(KERNEL_HEAP_QEMU)
	timeout 3s $(QEMU) -kernel $(KERNEL_HEAP_QEMU) -serial stdio -display none || true

test-memory: $(KERNEL_MEM_INT)
	@out=$$(timeout 5s $(QEMU) -kernel $(KERNEL_MEM_INT) -serial stdio -display none || true); \
	echo "$$out"; \
	echo "$$out" | grep -q "\[TEST\] Memory integration 100 cycles PASSED\." && \
	echo "$$out" | grep -q "PIT tick=25"

test-memory-all: test-heap test-vmm test-pmm test-mmap all test-exc test-pf test-vmm-dyn $(KERNEL_HEAP_QEMU) test-memory
	@out=$$(timeout 3s $(QEMU) -kernel $(KERNEL) -serial stdio -display none || true); \
	echo "$$out" | grep -q "HEAP: self-test alloc/rw/free/validate passed\." && \
	echo "$$out" | grep -q "PIT tick=25"
	@out=$$(timeout 3s $(QEMU) -kernel $(KERNEL_HEAP_QEMU) -serial stdio -display none || true); \
	echo "$$out" | grep -q "\[TEST\] Heap QEMU integration test PASSED\."
	@out=$$(timeout 3s $(QEMU) -kernel $(KERNEL_VMM_DYN) -serial stdio -display none || true); \
	echo "$$out" | grep -q "\[TEST\] Dynamic VMM multi-PDE alloc/rw/unmap/reclaim PASSED\."
	@out=$$(timeout 2s $(QEMU) -kernel $(KERNEL_PF_NP) -serial stdio -display none || true); \
	echo "$$out" | grep -q "cr2=0x00500000 err=0x00000000"
	@out=$$(timeout 2s $(QEMU) -kernel $(KERNEL_PF_RO) -serial stdio -display none || true); \
	echo "$$out" | grep -q "cr2=0x00600000 err=0x00000003"
	@out=$$(timeout 2s $(QEMU) -kernel $(KERNEL_EXC) -serial stdio -display none || true); \
	echo "$$out" | grep -q "\[EXCEPTION\] vector=0"
	@echo "ALL MEMORY REGRESSIONS PASSED."

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/entry.o: entry.asm | $(BUILD)
	$(ASM) $(ASFLAGS) entry.asm -o $@

$(BUILD)/interrupts.o: interrupts.asm | $(BUILD)
	$(ASM) $(ASFLAGS) interrupts.asm -o $@

$(BUILD)/paging.o: paging.asm | $(BUILD)
	$(ASM) $(ASFLAGS) paging.asm -o $@

$(BUILD)/kmain.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -c kmain.c -o $@

$(BUILD)/kmain_exc.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_EXCEPTION_DIV0 -c kmain.c -o $@

$(BUILD)/kmain_pf_np.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_PF_NONPRESENT -c kmain.c -o $@

$(BUILD)/kmain_pf_ro.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_PF_READONLY -c kmain.c -o $@

$(BUILD)/kmain_vmm_dyn.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_VMM_DYNAMIC -c kmain.c -o $@

$(BUILD)/kmain_heap.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_HEAP_QEMU -c kmain.c -o $@

$(BUILD)/kmain_mem.o: kmain.c gdt.h heap.h idt.h memory_map.h pic.h pit.h pmm.h serial.h vga.h vmm.h | $(BUILD)
	$(CC) $(CFLAGS) -DTEST_MEMORY_INTEGRATION -c kmain.c -o $@

$(BUILD)/memory_map.o: memory_map.c memory_map.h | $(BUILD)
	$(CC) $(CFLAGS) -c memory_map.c -o $@

$(BUILD)/pmm.o: pmm.c pmm.h memory_map.h | $(BUILD)
	$(CC) $(CFLAGS) -c pmm.c -o $@

$(BUILD)/vmm.o: vmm.c vmm.h pmm.h memory_map.h | $(BUILD)
	$(CC) $(CFLAGS) -c vmm.c -o $@

$(BUILD)/heap.o: heap.c heap.h vmm.h pmm.h memory_map.h | $(BUILD)
	$(CC) $(CFLAGS) -c heap.c -o $@

$(MMAP_TEST): tests/test_memory_map.c memory_map.c memory_map.h | $(BUILD)
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 memory_map.c tests/test_memory_map.c -o $@

test-mmap: $(MMAP_TEST)
	./$(MMAP_TEST)

$(PMM_TEST): tests/test_pmm.c pmm.c pmm.h memory_map.c memory_map.h | $(BUILD)
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 pmm.c memory_map.c tests/test_pmm.c -o $@

test-pmm: $(PMM_TEST)
	./$(PMM_TEST)

$(VMM_TEST): tests/test_vmm.c vmm.c vmm.h pmm.c pmm.h memory_map.c memory_map.h | $(BUILD)
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 vmm.c pmm.c memory_map.c tests/test_vmm.c -o $@

test-vmm: $(VMM_TEST)
	./$(VMM_TEST)

$(HEAP_TEST): tests/test_heap.c heap.c heap.h vmm.c vmm.h pmm.c pmm.h memory_map.c memory_map.h | $(BUILD)
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 heap.c vmm.c pmm.c memory_map.c tests/test_heap.c -o $@

test-heap: $(HEAP_TEST)
	./$(HEAP_TEST)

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

$(KERNEL_PF_NP): $(COMMON_OBJS) $(BUILD)/kmain_pf_np.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_pf_np.o -o $@

$(KERNEL_PF_RO): $(COMMON_OBJS) $(BUILD)/kmain_pf_ro.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_pf_ro.o -o $@

$(KERNEL_VMM_DYN): $(COMMON_OBJS) $(BUILD)/kmain_vmm_dyn.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_vmm_dyn.o -o $@

$(KERNEL_HEAP_QEMU): $(COMMON_OBJS) $(BUILD)/kmain_heap.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_heap.o -o $@

$(KERNEL_MEM_INT): $(COMMON_OBJS) $(BUILD)/kmain_mem.o linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) $(COMMON_OBJS) $(BUILD)/kmain_mem.o -o $@

inspect: $(KERNEL)
	readelf -h -S $(KERNEL)
	objdump -s -j .text $(KERNEL) | head -n 20

run: $(KERNEL)
	$(QEMU) -kernel $(KERNEL) -serial stdio -display none

clean:
	rm -rf $(BUILD)

.PHONY: all test-exc test-pf test-vmm-dyn test-heap test-heap-qemu test-memory test-memory-all test-mmap test-pmm test-vmm inspect run clean
