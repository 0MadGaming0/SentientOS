; SentientOS Phase 4.4.3 — 32-bit non-PAE paging control helpers
[BITS 32]

section .text

global paging_load_cr3
global paging_enable
global paging_read_cr0
global paging_read_cr3
global paging_invlpg

; void paging_load_cr3(uint32_t pd_phys)
paging_load_cr3:
    mov eax, [esp + 4]
    mov cr3, eax
    ret

; void paging_enable(void)
paging_enable:
    mov eax, cr0
    or  eax, 0x80010000             ; Set CR0.PG (bit 31) and CR0.WP (bit 16)
    mov cr0, eax
    ret

; uint32_t paging_read_cr0(void)
paging_read_cr0:
    mov eax, cr0
    ret

; uint32_t paging_read_cr3(void)
paging_read_cr3:
    mov eax, cr3
    ret

; void paging_invlpg(uint32_t virt_addr)
paging_invlpg:
    mov eax, [esp + 4]
    invlpg [eax]
    ret
