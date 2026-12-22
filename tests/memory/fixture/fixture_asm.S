// Device fixture helpers. Trapping words are emitted with .inst so the
// assembler needs no ARMv8.1+ support. Native helpers use ARMv8.0 only.
        .text

// Same shape as the claude first initializer at +0x480c: xpaci x30 then an
// ldapr from a guard variable. Returns the loaded value.
        .p2align 2
        .globl _init_probe
_init_probe:
        stp     x20, x19, [sp, #-32]!
        stp     x29, x30, [sp, #16]
        add     x29, sp, #16
        .inst   0xdac143fe              // xpaci x30
        adrp    x8, _g_guard@PAGE
        add     x8, x8, _g_guard@PAGEOFF
        .inst   0xf8bfc109              // ldapr x9, [x8]
        mov     x0, x9
        ldp     x29, x30, [sp, #16]
        ldp     x20, x19, [sp], #32
        ret

// uint64_t trap_ldaddal(uint64_t *p, uint64_t v): ldaddal x1, x0, [x2]
        .p2align 2
        .globl _trap_ldaddal
_trap_ldaddal:
        mov     x2, x0
        .inst   0xf8e10040
        ret

// uint64_t native_ldaddal(uint64_t *p, uint64_t v)
        .p2align 2
        .globl _native_ldaddal
_native_ldaddal:
1:      ldaxr   x2, [x0]
        add     x3, x2, x1
        stlxr   w4, x3, [x0]
        cbnz    w4, 1b
        mov     x0, x2
        ret

// uint64_t trap_casal(uint64_t *p, uint64_t expected, uint64_t desired): casal x0, x2, [x3]
        .p2align 2
        .globl _trap_casal
_trap_casal:
        mov     x3, x0
        mov     x0, x1
        .inst   0xc8e0fc62
        ret

// uint64_t native_casal(uint64_t *p, uint64_t expected, uint64_t desired)
        .p2align 2
        .globl _native_casal
_native_casal:
1:      ldaxr   x3, [x0]
        cmp     x3, x1
        b.ne    2f
        stlxr   w4, x2, [x0]
        cbnz    w4, 1b
        mov     x0, x3
        ret
2:      clrex
        mov     x0, x3
        ret

// uint32_t trap_ldapr_w(uint32_t *p): ldapr w0, [x0]
        .p2align 2
        .globl _trap_ldapr_w
_trap_ldapr_w:
        .inst   0xb8bfc000
        ret

// uint32_t native_ldar_w(uint32_t *p)
        .p2align 2
        .globl _native_ldar_w
_native_ldar_w:
        ldar    w0, [x0]
        ret

// void trap_stlur_w(uint32_t *p, uint32_t v): stlur w1, [x0]
        .p2align 2
        .globl _trap_stlur_w
_trap_stlur_w:
        .inst   0x99000001
        ret

        .p2align 2
        .globl _native_stlr_w
_native_stlr_w:
        stlr    w1, [x0]
        ret

// uint64_t trap_xpaci(uint64_t v): xpaci x0
        .p2align 2
        .globl _trap_xpaci
_trap_xpaci:
        .inst   0xdac143e0
        ret

        .p2align 2
        .globl _native_nop
_native_nop:
        nop
        ret

// uint8_t trap_swpb(uint8_t *p, uint8_t v): swpb w1, w0, [x2]
        .p2align 2
        .globl _trap_swpb
_trap_swpb:
        mov     x2, x0
        .inst   0x38218040
        ret

// uint64_t trap_unknown(void): udf #0 (unrecognized everywhere)
        .p2align 2
        .globl _trap_unknown
_trap_unknown:
        mov     x0, #0x1234
        .inst   0x00000000
        ret

// uint64_t trap_stack_probe(uint64_t pattern, uint64_t *valid):
// fill [sp-4096, sp) with pattern, trap once (ldapr x11, [x1]), then count
// changed words. Returns below_bad | redzone_bad << 32 where the red zone is
// [sp-128, sp) and "below" is [sp-4096, sp-128).
        .p2align 2
        .globl _trap_stack_probe
_trap_stack_probe:
        mov     x9, sp
        sub     x10, x9, #4096
1:      str     x0, [x10], #8
        cmp     x10, x9
        b.lo    1b
        .inst   0xf8bfc02b              // ldapr x11, [x1]
        mov     x9, sp
        sub     x10, x9, #4096
        sub     x12, x9, #128
        mov     x13, #0
        mov     x14, #0
2:      ldr     x15, [x10], #8
        cmp     x15, x0
        b.eq    3f
        cmp     x10, x12
        b.hi    4f
        add     x13, x13, #1
        b       3f
4:      add     x14, x14, #1
3:      cmp     x10, x9
        b.lo    2b
        orr     x0, x13, x14, lsl #32
        ret

// void brk_probe(uint64_t out[4]): nzcv = 0, q5 = 0, fpsr = 0, brk #0x77,
// then out = {nzcv, q5.lo, q5.hi, fpsr}. A fixture SIGTRAP handler edits the
// saved state; this shows which edits survive sigreturn.
        .p2align 2
        .globl _brk_probe
_brk_probe:
        msr     nzcv, xzr
        movi    v5.16b, #0
        msr     fpsr, xzr
        brk     #0x77
        mrs     x1, nzcv
        str     x1, [x0]
        mov     x1, v5.d[0]
        str     x1, [x0, #8]
        mov     x1, v5.d[1]
        str     x1, [x0, #16]
        mrs     x1, fpsr
        str     x1, [x0, #24]
        ret
