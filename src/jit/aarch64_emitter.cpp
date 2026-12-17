//
// aarch64_emitter.cpp — AArch64-specific JIT code emission implementation.
//
// 寄存器分配方案详见 aarch64_emitter.h 顶部注释。
// 编码常量经 V8 constants-arm64.h 交叉验证。
//

#include "aarch64_emitter.h"
#include "include/bpf_fp.h"
#include "insn.h"

#include <algorithm>
#include <cassert>
#include <cstring>

#if defined(__aarch64__)

using namespace ARM;

static inline bool is_simple_mov(const bpf_insn& ins) {
    uint8_t cls = ins.code & 0x07;
    uint8_t op  = ins.code & 0xf0;
    return (cls == BPF_ALU || cls == BPF_ALU64) && op == BPF_MOV &&
           ins.off == 0 && ins.dst_reg < 10;
}

static inline bool is_cond_jmp_skip1(const bpf_insn& ins) {
    uint8_t cls = ins.code & 0x07;
    uint8_t op  = ins.code & 0xf0;
    if (cls != BPF_JMP && cls != BPF_JMP32) return false;
    if (op == BPF_JA || op == BPF_CALL || op == BPF_EXIT) return false;
    return ins.off == 1;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

void AArch64Emitter::emit_insn(uint32_t insn) {
    buf_.push_back(insn & 0xFF);
    buf_.push_back((insn >> 8) & 0xFF);
    buf_.push_back((insn >> 16) & 0xFF);
    buf_.push_back((insn >> 24) & 0xFF);
}

static inline uint32_t rd(uint8_t r) { return r & 0x1F; }

// ---------------------------------------------------------------------------
// MOVZ / MOVK  (hw=shift/16, imm16 at bits 20:5)
// MOVZ_x=0xD2800000 MOVK_x=0xF2800000  MOVZ_w=0x52800000 MOVK_w=0x72800000
// ---------------------------------------------------------------------------

void AArch64Emitter::movz(uint8_t dst, uint16_t imm, int shift, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    uint32_t hw = (shift >= 16) ? (uint32_t)(shift / 16) : 0u;
    emit_insn((sf << 31) | (1u << 30) | (0x25u << 23) | (hw << 21) | ((uint32_t)imm << 5) | rd(dst));
}
void AArch64Emitter::movk(uint8_t dst, uint16_t imm, int shift, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    uint32_t hw = (shift >= 16) ? (uint32_t)(shift / 16) : 0u;
    emit_insn((sf << 31) | (1u << 30) | (1u << 29) | (0x25u << 23) | (hw << 21) | ((uint32_t)imm << 5) | rd(dst));
}
void AArch64Emitter::mov_imm(uint8_t dst, uint64_t val, bool is_64) {
    const int N = is_64 ? 4 : 2;
    uint16_t p[4] = {
        (uint16_t)(val & 0xFFFF), (uint16_t)((val >> 16) & 0xFFFF),
        (uint16_t)((val >> 32) & 0xFFFF), (uint16_t)((val >> 48) & 0xFFFF)
    };
    // nz = non-zero chunks, nf = non-0xFFFF chunks
    int nz = 0, nf = 0;
    for (int i = 0; i < N; i++) {
        if (p[i] != 0) nz++;
        if (p[i] != 0xFFFF) nf++;
    }
    // MOVZ needs max(nz,1) insns, MOVN needs max(nf,1) insns — pick cheaper
    bool use_movn = nf < nz;
    bool first = true;
    if (use_movn) {
        uint32_t base = is_64 ? 0x92800000u : 0x12800000u;
        for (int i = 0; i < N; i++) {
            if (p[i] != 0xFFFF) {
                if (first) {
                    emit_insn(base | ((uint32_t)i << 21) | ((uint32_t)(~p[i] & 0xFFFF) << 5) | rd(dst));
                    first = false;
                } else {
                    movk(dst, p[i], i * 16, is_64);
                }
            }
        }
        if (first) emit_insn(base | rd(dst)); // all 0xFFFF -> MOVN #0
    } else {
        for (int i = 0; i < N; i++) {
            if (p[i]) {
                if (first) { movz(dst, p[i], i * 16, is_64); first = false; }
                else movk(dst, p[i], i * 16, is_64);
            }
        }
        if (first) movz(dst, 0, 0, is_64); // all zero -> MOVZ #0
    }
}

// ---------------------------------------------------------------------------
// MOV register: ORR Rd, XZR, Rm
// ---------------------------------------------------------------------------

void AArch64Emitter::mov_reg(uint8_t dst, uint8_t src, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (1u << 29) | (0x0Au << 24) | ((uint32_t)src << 16) | (0x1Fu << 5) | rd(dst));
}

// ---------------------------------------------------------------------------
// ALU register-register  (sf opc 01011 00 0 Rm 000000 Rn Rd)
// ADD_x=0x8B SUB_x=0xCB AND_x=0x8A ORR_x=0xAA EOR_x=0xCA
// ---------------------------------------------------------------------------

void AArch64Emitter::add_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x0Bu << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::add_reg_lsl(uint8_t d, uint8_t n, uint8_t m, uint8_t shift, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    uint32_t imm6 = (uint32_t)shift & (is_64 ? 0x3Fu : 0x1Fu);
    emit_insn((sf << 31) | (0x0Bu << 24) | ((uint32_t)m << 16) | (imm6 << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::adds_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x2Bu << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::adc_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x1Au << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::sub_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (1u << 30) | (0x0Bu << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::subs_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x6Bu << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::and_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x0Au << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::orr_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (1u << 29) | (0x0Au << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::eor_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (1u << 30) | (0x0Au << 24) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::mul_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x1Bu << 24) | ((uint32_t)m << 16) | (0x1Fu << 10) | ((uint32_t)n << 5) | rd(d));
}
// UMULH：64x64->128 的高 64 位。Data Processing 3-source，bit[23:22]=11 区分于 MUL(=00)。
void AArch64Emitter::umulh_reg(uint8_t d, uint8_t n, uint8_t m) {
    emit_insn((1u << 31) | (0x1Bu << 24) | (0x3u << 22) | ((uint32_t)m << 16)
              | (0x1Fu << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::msub_reg(uint8_t d, uint8_t n, uint8_t m, uint8_t a, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    emit_insn((sf << 31) | (0x1Bu << 24) | ((uint32_t)m << 16) | (1u << 15)
              | ((uint32_t)a << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::udiv_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0x9AC00800u : 0x1AC00800u) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::sdiv_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0x9AC00C00u : 0x1AC00C00u) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::neg_reg(uint8_t d, uint8_t s, bool is_64) { sub_reg(d, 31, s, is_64); }
void AArch64Emitter::lsl_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0x9AC02000u : 0x1AC02000u) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::lsr_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0x9AC02400u : 0x1AC02400u) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::asr_reg(uint8_t d, uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0x9AC02800u : 0x1AC02800u) | ((uint32_t)m << 16) | ((uint32_t)n << 5) | rd(d));
}

// ---------------------------------------------------------------------------
// ALU immediate  ADD_i_x=0x91000000 SUB_i_x=0xD1000000
// ---------------------------------------------------------------------------

void AArch64Emitter::add_imm(uint8_t d, uint8_t n, int64_t imm, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    if (imm >= 0 && imm <= 4095) {
        emit_insn((sf << 31) | (0x11u << 24) | ((uint32_t)imm << 10) | ((uint32_t)n << 5) | rd(d));
    } else if (imm < 0 && imm >= -4095) {
        emit_insn((sf << 31) | (1u << 30) | (0x11u << 24) | ((uint32_t)(-imm) << 10) | ((uint32_t)n << 5) | rd(d));
    } else {
        assert(d != SP && n != SP && n != X2);
        mov_imm(X2, (uint64_t)imm, is_64);
        add_reg(d, n, X2, is_64);
    }
}
void AArch64Emitter::sub_imm(uint8_t d, uint8_t n, int64_t imm, bool is_64) {
    if (imm >= -4095 && imm <= 4095) add_imm(d, n, -imm, is_64);
    else { assert(d != SP && n != SP && n != X2); mov_imm(X2, (uint64_t)imm, is_64); sub_reg(d, n, X2, is_64); }
}
void AArch64Emitter::subs_imm(uint8_t d, uint8_t n, uint32_t imm, bool is_64) {
    if (imm <= 4095) {
        uint32_t sf = is_64 ? 1u : 0u;
        emit_insn((sf << 31) | (0x71u << 24) | (imm << 10) | ((uint32_t)n << 5) | rd(d));
    } else {
        assert(n != SP && n != X2);
        mov_imm(X2, imm, is_64);
        subs_reg(d, n, X2, is_64);
    }
}
void AArch64Emitter::and_imm(uint8_t d, uint8_t n, uint64_t imm, bool is_64) {
    mov_imm(X2, imm, is_64); and_reg(d, n, X2, is_64);
}
void AArch64Emitter::orr_imm(uint8_t d, uint8_t n, uint64_t imm, bool is_64) {
    mov_imm(X2, imm, is_64); orr_reg(d, n, X2, is_64);
}
void AArch64Emitter::eor_imm(uint8_t d, uint8_t n, uint64_t imm, bool is_64) {
    mov_imm(X2, imm, is_64); eor_reg(d, n, X2, is_64);
}

// ---------------------------------------------------------------------------
// Shift immediate  UBFM/SBFM  (immr at 21:16, imms at 15:10)
// LSL = UBFM Rd,Rn,#(-shift MOD 64),#(63-shift)
// LSR = UBFM Rd,Rn,#shift,#63
// ASR = SBFM Rd,Rn,#shift,#63
// ---------------------------------------------------------------------------

void AArch64Emitter::lsl_imm(uint8_t d, uint8_t n, uint8_t c, bool is_64) {
    uint32_t bits = is_64 ? 64u : 32u;
    uint32_t immr = (-c) & (bits - 1);
    uint32_t imms = bits - 1 - c;
    emit_insn((is_64 ? 0xD3400000u : 0x53000000u) | (immr << 16) | (imms << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::lsr_imm(uint8_t d, uint8_t n, uint8_t c, bool is_64) {
    uint32_t imms = is_64 ? 63u : 31u;
    emit_insn((is_64 ? 0xD3400000u : 0x53000000u) | ((uint32_t)c << 16) | (imms << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::asr_imm(uint8_t d, uint8_t n, uint8_t c, bool is_64) {
    uint32_t imms = is_64 ? 63u : 31u;
    emit_insn((is_64 ? 0x93400000u : 0x13000000u) | ((uint32_t)c << 16) | (imms << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::ubfx(uint8_t d, uint8_t n, uint8_t lsb, uint8_t width, bool is_64) {
    uint32_t mask = is_64 ? 0x3Fu : 0x1Fu;
    uint32_t immr = (uint32_t)lsb & mask;
    uint32_t imms = (uint32_t)(lsb + width - 1) & mask;
    emit_insn((is_64 ? 0xD3400000u : 0x53000000u) | (immr << 16)
              | (imms << 10) | ((uint32_t)n << 5) | rd(d));
}

// ---------------------------------------------------------------------------
// CMP / TST
// ---------------------------------------------------------------------------

void AArch64Emitter::cmp_reg(uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0xEB00001Fu : 0x6B00001Fu) | ((uint32_t)m << 16) | ((uint32_t)n << 5));
}
void AArch64Emitter::cmp_imm(uint8_t n, int64_t imm, bool is_64) {
    uint32_t sf = is_64 ? 1u : 0u;
    if (imm >= 0 && imm <= 4095) {
        emit_insn((sf << 31) | (1u << 30) | (1u << 29) | (0x11u << 24) | ((uint32_t)imm << 10) | ((uint32_t)n << 5) | 0x1Fu);
    } else {
        assert(n != SP && n != X2);
        mov_imm(X2, (uint64_t)imm, is_64);
        cmp_reg(n, X2, is_64);
    }
}
void AArch64Emitter::tst_reg(uint8_t n, uint8_t m, bool is_64) {
    emit_insn((is_64 ? 0xEA00001Fu : 0x6A00001Fu) | ((uint32_t)m << 16) | ((uint32_t)n << 5));
}

// ---------------------------------------------------------------------------
// Branches
// ---------------------------------------------------------------------------

void AArch64Emitter::b_cond(uint8_t cond) { emit_insn(0x54000000u | (uint32_t)cond); }
void AArch64Emitter::b_uncond() { emit_insn(0x14000000u); }
void AArch64Emitter::blr(uint8_t reg) { emit_insn(0xD63F0000u | ((uint32_t)reg << 5)); }
void AArch64Emitter::ret() { emit_insn(0xD65F03C0u); }
void AArch64Emitter::cbz(uint8_t reg, bool is_64) {
    emit_insn((is_64 ? 0xB4000000u : 0x34000000u) | rd(reg));
}
void AArch64Emitter::cbnz(uint8_t reg, bool is_64) {
    emit_insn((is_64 ? 0xB5000000u : 0x35000000u) | rd(reg));
}

// ---------------------------------------------------------------------------
// Load/Store unsigned offset
// ---------------------------------------------------------------------------

void AArch64Emitter::ldr_imm(uint8_t t, uint8_t n, int32_t off, bool is_64) {
    uint32_t scale = is_64 ? 8u : 4u;
    if (off >= 0 && (off % scale) == 0 && (uint32_t)(off / scale) <= 0xFFF) {
        emit_insn((is_64 ? 0xF9400000u : 0xB9400000u) | ((uint32_t)(off / scale) << 10) | ((uint32_t)n << 5) | rd(t));
        return;
    }
    if (off >= -256 && off <= 255) {
        uint32_t imm9 = ((uint32_t)off & 0x1FFu) << 12;
        emit_insn((is_64 ? 0xF8400000u : 0xB8400000u) | imm9 | ((uint32_t)n << 5) | rd(t));
        return;
    }
    // Fallback: compute addr in X1
    add_imm(X1, n, off, true);
    emit_insn((is_64 ? 0xF9400000u : 0xB9400000u) | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::str_imm(uint8_t t, uint8_t n, int32_t off, bool is_64) {
    uint32_t scale = is_64 ? 8u : 4u;
    if (off >= 0 && (off % scale) == 0 && (uint32_t)(off / scale) <= 0xFFF) {
        emit_insn((is_64 ? 0xF9000000u : 0xB9000000u) | ((uint32_t)(off / scale) << 10) | ((uint32_t)n << 5) | rd(t));
        return;
    }
    if (off >= -256 && off <= 255) {
        uint32_t imm9 = ((uint32_t)off & 0x1FFu) << 12;
        emit_insn((is_64 ? 0xF8000000u : 0xB8000000u) | imm9 | ((uint32_t)n << 5) | rd(t));
        return;
    }
    assert(t != X1 && (t != X2 || (off >= -4095 && off <= 4095)));
    add_imm(X1, n, off, true);
    emit_insn((is_64 ? 0xF9000000u : 0xB9000000u) | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::ldrsw(uint8_t t, uint8_t n, int32_t off) {
    if (off >= 0 && (off % 4) == 0 && (uint32_t)(off / 4) <= 0xFFF) {
        emit_insn(0xB9800000u | ((uint32_t)(off / 4) << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        emit_insn(0xB8800000u | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    add_imm(X1, n, off, true); emit_insn(0xB9800000u | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::ldrsh(uint8_t t, uint8_t n, int32_t off, bool is_64) {
    uint32_t base = is_64 ? 0x79800000u : 0x79C00000u;
    if (off >= 0 && (off % 2) == 0 && (uint32_t)(off / 2) <= 0xFFF) {
        emit_insn(base | ((uint32_t)(off / 2) << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        uint32_t ubase = is_64 ? 0x78800000u : 0x78C00000u;
        emit_insn(ubase | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    add_imm(X1, n, off, true); emit_insn(base | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::ldrsb(uint8_t t, uint8_t n, int32_t off, bool is_64) {
    uint32_t base = is_64 ? 0x39800000u : 0x39C00000u;
    if (off >= 0 && (uint32_t)off <= 0xFFF) {
        emit_insn(base | ((uint32_t)off << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        uint32_t ubase = is_64 ? 0x38800000u : 0x38C00000u;
        emit_insn(ubase | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    add_imm(X1, n, off, true); emit_insn(base | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::ldrh(uint8_t t, uint8_t n, int32_t off) {
    if (off >= 0 && (off % 2) == 0 && (uint32_t)(off / 2) <= 0xFFF) {
        emit_insn(0x79400000u | ((uint32_t)(off / 2) << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        emit_insn(0x78400000u | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    add_imm(X1, n, off, true); emit_insn(0x79400000u | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::ldrb(uint8_t t, uint8_t n, int32_t off) {
    if (off >= 0 && (uint32_t)off <= 0xFFF) {
        emit_insn(0x39400000u | ((uint32_t)off << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        emit_insn(0x38400000u | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    add_imm(X1, n, off, true); emit_insn(0x39400000u | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::strh(uint8_t t, uint8_t n, int32_t off) {
    if (off >= 0 && (off % 2) == 0 && (uint32_t)(off / 2) <= 0xFFF) {
        emit_insn(0x79000000u | ((uint32_t)(off / 2) << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        emit_insn(0x78000000u | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    assert(t != X1 && (t != X2 || (off >= -4095 && off <= 4095)));
    add_imm(X1, n, off, true); emit_insn(0x79000000u | ((uint32_t)X1 << 5) | rd(t));
}
void AArch64Emitter::strb(uint8_t t, uint8_t n, int32_t off) {
    if (off >= 0 && (uint32_t)off <= 0xFFF) {
        emit_insn(0x39000000u | ((uint32_t)off << 10) | ((uint32_t)n << 5) | rd(t)); return;
    }
    if (off >= -256 && off <= 255) {
        emit_insn(0x38000000u | (((uint32_t)off & 0x1FFu) << 12) | ((uint32_t)n << 5) | rd(t)); return;
    }
    assert(t != X1 && (t != X2 || (off >= -4095 && off <= 4095)));
    add_imm(X1, n, off, true); emit_insn(0x39000000u | ((uint32_t)X1 << 5) | rd(t));
}
// STP/LDP signed offset  (imm7 at bits 21:15, scaled by 8 for 64-bit)
void AArch64Emitter::stp(uint8_t t1, uint8_t t2, uint8_t n, int32_t off, bool is_64) {
    uint32_t imm7 = (uint32_t)((int64_t)off / (is_64 ? 8 : 4)) & 0x7F;
    emit_insn((is_64 ? 0xA9000000u : 0x29000000u) | (imm7 << 15) | ((uint32_t)t2 << 10) | ((uint32_t)n << 5) | rd(t1));
}
void AArch64Emitter::ldp(uint8_t t1, uint8_t t2, uint8_t n, int32_t off, bool is_64) {
    uint32_t imm7 = (uint32_t)((int64_t)off / (is_64 ? 8 : 4)) & 0x7F;
    emit_insn((is_64 ? 0xA9400000u : 0x29400000u) | (imm7 << 15) | ((uint32_t)t2 << 10) | ((uint32_t)n << 5) | rd(t1));
}

// ---------------------------------------------------------------------------
// Sign extension  SBFM: immr at 21:16, imms at 15:10
// SXTB: immr=0,imms=7  SXTH: immr=0,imms=15  SXTW: immr=0,imms=31
// ---------------------------------------------------------------------------

void AArch64Emitter::sxtb(uint8_t d, uint8_t n, bool is_64) {
    emit_insn((is_64 ? 0x93400000u : 0x13000000u) | (7u << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::sxth(uint8_t d, uint8_t n, bool is_64) {
    emit_insn((is_64 ? 0x93400000u : 0x13000000u) | (15u << 10) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::sxtw(uint8_t d, uint8_t n) {
    emit_insn(0x93400000u | (31u << 10) | ((uint32_t)n << 5) | rd(d));
}

// ---------------------------------------------------------------------------
// Byte swap  REV=0xDAC00C00 REV32=0x5AC00800 REV16=0xDAC00400/0x5AC00400
// ---------------------------------------------------------------------------

void AArch64Emitter::rev16(uint8_t d, uint8_t n, bool is_64) {
    emit_insn((is_64 ? 0xDAC00400u : 0x5AC00400u) | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::rev32(uint8_t d, uint8_t n) {
    emit_insn(0x5AC00800u | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::rev64(uint8_t d, uint8_t n) {
    emit_insn(0xDAC00C00u | ((uint32_t)n << 5) | rd(d));
}
void AArch64Emitter::dmb() { emit_insn(0xD5033BBFu); }

void AArch64Emitter::ldr_d_imm(uint8_t vt, uint8_t base, int32_t off) {
    emit_insn(0xFD400000u | (((uint32_t)(off / 8) & 0xFFFu) << 10) | ((uint32_t)base << 5) | rd(vt));
}
void AArch64Emitter::str_d_imm(uint8_t vt, uint8_t base, int32_t off) {
    emit_insn(0xFD000000u | (((uint32_t)(off / 8) & 0xFFFu) << 10) | ((uint32_t)base << 5) | rd(vt));
}

// ---------------------------------------------------------------------------
// 标量浮点原语（供 emit_call_softfp 使用）
//
// 编码统一用 base 常量（与 LLVM AArch64.td / V8 一致），Rm/Rn/Rd 在
//   Rm: bits[20:16]   Rn: bits[9:5]   Rd: bits[4:0]
// ftype: single=00 / double=01（嵌在 base 里，故分两套 base）。
// ---------------------------------------------------------------------------

// FMOV Dx, Xn（GPR->FPR 位搬运，64 位）/ FMOV Sd, Wn（32 位）
//   FMOV Dx,Xn : 9E670000 | (Rn<<5) | Rd
//   FMOV Sd,Wn : 1E270000 | (Rn<<5) | Rd
void AArch64Emitter::fmov_v_from_x(uint8_t vd, uint8_t rn, bool is_double) {
    emit_insn((is_double ? 0x9E670000u : 0x1E270000u) | ((uint32_t)rn << 5) | rd(vd));
}
// FMOV Xd, Dn / FMOV Wd, Sn（FPR->GPR 位搬运）
//   FMOV Xd,Dn : 9E660000 | (Rn<<5) | Rd
//   FMOV Wd,Sn : 1E260000 | (Rn<<5) | Rd
void AArch64Emitter::fmov_x_from_v(uint8_t d, uint8_t vn, bool is_double) {
    emit_insn((is_double ? 0x9E660000u : 0x1E260000u) | ((uint32_t)vn << 5) | rd(d));
}

// FADD/FSUB/FMUL/FDIV (scalar two-source)
//   double base: FADD=1E602800  FSUB=1E603800  FMUL=1E600800  FDIV=1E601800
//   single base: FADD=1E202800  FSUB=1E203800  FMUL=1E200800  FDIV=1E201800
// op2 参数即 [15:10] 的 6 位字段（0x0A=add, 0x0E=sub, 0x02=mul, 0x06=div）。
void AArch64Emitter::fp_alu(uint8_t op2, uint8_t d, uint8_t n, uint8_t m, bool is_double) {
    uint32_t base = is_double ? 0x1E600000u : 0x1E200000u;
    emit_insn(base | ((uint32_t)m << 16) | ((uint32_t)op2 << 10) | ((uint32_t)n << 5) | rd(d));
}

// FNEG (scalar): 翻转符号位
//   double: 1E614000 | (Rn<<5) | Rd    single: 1E214000 | (Rn<<5) | Rd
void AArch64Emitter::fp_neg(uint8_t d, uint8_t n, bool is_double) {
    emit_insn((is_double ? 0x1E614000u : 0x1E214000u) | ((uint32_t)n << 5) | rd(d));
}

// FABS (scalar): 清符号位
//   double: 1E60C000 | (Rn<<5) | Rd    single: 1E20C000 | (Rn<<5) | Rd
void AArch64Emitter::fp_abs(uint8_t d, uint8_t n, bool is_double) {
    emit_insn((is_double ? 0x1E60C000u : 0x1E20C000u) | ((uint32_t)n << 5) | rd(d));
}

// FSQRT (scalar)
//   double: 1E61C000 | (Rn<<5) | Rd    single: 1E21C000 | (Rn<<5) | Rd
void AArch64Emitter::fp_sqrt(uint8_t d, uint8_t n, bool is_double) {
    emit_insn((is_double ? 0x1E61C000u : 0x1E21C000u) | ((uint32_t)n << 5) | rd(d));
}

// FCVT (single<->double)
//   double<-single (S->D): 1E22C000 | (Rn<<5) | Rd   (扩展)
//   single<-double (D->S): 1E624000 | (Rn<<5) | Rd   (截断)
void AArch64Emitter::fp_cvt_sd(uint8_t d, uint8_t n, bool to_double) {
    emit_insn((to_double ? 0x1E22C000u : 0x1E624000u) | ((uint32_t)n << 5) | rd(d));
}

// SCVTF（有符号整型->FP）。sf 位决定整型源是 64 还是 32 位。
//   double: 9E620000(64src)/1E620000(32src) | (Rn<<5) | Rd
//   single: 9E220000(64src)/1E220000(32src) | (Rn<<5) | Rd
void AArch64Emitter::scvtf(uint8_t d, uint8_t n, bool is_double, bool src64) {
    uint32_t base = is_double ? 0x1E620000u : 0x1E220000u;
    if (src64) base |= 0x80000000u;
    emit_insn(base | ((uint32_t)n << 5) | rd(d));
}

// UCVTF（无符号整型->FP）。
//   double: 9E630000(64src)/1E630000(32src) | (Rn<<5) | Rd
//   single: 9E230000(64src)/1E230000(32src) | (Rn<<5) | Rd
void AArch64Emitter::ucvtf(uint8_t d, uint8_t n, bool is_double, bool src64) {
    uint32_t base = is_double ? 0x1E630000u : 0x1E230000u;
    if (src64) base |= 0x80000000u;
    emit_insn(base | ((uint32_t)n << 5) | rd(d));
}

// FCVTZS（FP->有符号整型，向 0 截断）。sf 位决定整型目标是 64 还是 32 位。
//   double: 9E780000(64dst)/1E780000(32dst) | (Rn<<5) | Rd
//   single: 9E380000(64dst)/1E380000(32dst) | (Rn<<5) | Rd
void AArch64Emitter::fcvtzs(uint8_t d, uint8_t n, bool is_double, bool dst64) {
    uint32_t base = is_double ? 0x1E780000u : 0x1E380000u;
    if (dst64) base |= 0x80000000u;
    emit_insn(base | ((uint32_t)n << 5) | rd(d));
}

// FCVTZU（FP->无符号整型，向 0 截断）。
//   double: 9E790000(64dst)/1E790000(32dst) | (Rn<<5) | Rd
//   single: 9E390000(64dst)/1E390000(32dst) | (Rn<<5) | Rd
void AArch64Emitter::fcvtzu(uint8_t d, uint8_t n, bool is_double, bool dst64) {
    uint32_t base = is_double ? 0x1E790000u : 0x1E390000u;
    if (dst64) base |= 0x80000000u;
    emit_insn(base | ((uint32_t)n << 5) | rd(d));
}

// FCMP Vn, Vm（设 NZCV；无序时 CV=01，即 C=0 V=1）
//   double: 1E602000 | (Rm<<16) | (Rn<<5)        (省略 #0.0，2-op 形式)
//   single: 1E202000 | (Rm<<16) | (Rn<<5)
void AArch64Emitter::fcmp(uint8_t vn, uint8_t vm, bool is_double) {
    emit_insn((is_double ? 0x1E602000u : 0x1E202000u) | ((uint32_t)vm << 16) | ((uint32_t)vn << 5));
}

// CSET Wd, cond  (= CSINC Wd, WZR, WZR, invert(cond))
//   CSINC base: 1A800400 | (Rm<<16) | (cond<<12) | (Rn<<5) | Rd
//   CSET 条件 = invert(cond) = cond ^ 1。Rn/Rm = WZR = 31。
void AArch64Emitter::cset(uint8_t d, uint8_t cond) {
    uint32_t inv = cond ^ 1u;
    emit_insn(0x1A800400u | (31u << 16) | (inv << 12) | (31u << 5) | rd(d));
}

// CSEL Wd/Xd, Wn, Wm, cond  (sf 00 11010100 Rm cond 00 Rn Rd)
//   base 32位=1A800000  64位=9A800000，加上 (cond<<12)
void AArch64Emitter::csel(uint8_t d, uint8_t n, uint8_t m, uint8_t cond, bool is_64) {
    emit_insn((is_64 ? 0x9A800000u : 0x1A800000u) | ((uint32_t)m << 16)
              | ((uint32_t)cond << 12) | ((uint32_t)n << 5) | rd(d));
}

// ---------------------------------------------------------------------------
// BPF register access  (all in physical regs, load/store are just mov or nop)
// ---------------------------------------------------------------------------

void AArch64Emitter::load_bpf(uint8_t bpf_r, uint8_t dst) {
    uint8_t mapped = BPF_REG_MAP[bpf_r];
    if (mapped != dst) mov_reg(dst, mapped, true);
}
void AArch64Emitter::store_bpf(uint8_t bpf_r, uint8_t src, bool is_64) {
    uint8_t mapped = BPF_REG_MAP[bpf_r];
    if (!is_64) mov_reg(mapped, src, false);      // 32-bit mov zero-extends
    else if (mapped != src) mov_reg(mapped, src, true);
}

// ---------------------------------------------------------------------------
// Flush / reload
// ---------------------------------------------------------------------------

void AArch64Emitter::flush_to_vm() {
    for (int i = 0; i < 11; i++) str_imm(BPF_REG_MAP[i], X28, (int32_t)(off_reg_ + i * 8), true);
}
void AArch64Emitter::reload_from_vm() {
    for (int i = 0; i < 10; i++) ldr_imm(BPF_REG_MAP[i], X28, (int32_t)(off_reg_ + i * 8), true);
}
void AArch64Emitter::reload_caller_saved() {
    for (int i = 0; i < BPF_CALLER_SAVED_COUNT; i++)
        ldr_imm(BPF_CALLER_SAVED_ARM[i], X28, (int32_t)(off_reg_ + i * 8), true);
}
void AArch64Emitter::spill_caller_saved() {
    add_imm(SP, SP, -48, true);
    stp(X9, X10, SP, 0, true);
    stp(X11, X12, SP, 16, true);
    stp(X13, X14, SP, 32, true);
}
void AArch64Emitter::restore_caller_saved() {
    ldp(X9, X10, SP, 0, true);
    ldp(X11, X12, SP, 16, true);
    ldp(X13, X14, SP, 32, true);
    add_imm(SP, SP, 48, true);
}

// ---------------------------------------------------------------------------
// Helper call
// ---------------------------------------------------------------------------

void AArch64Emitter::call_helper(void* addr) {
    mov_imm(X15, (uint64_t)(uintptr_t)addr, true);
    blr(X15);
}

// LDR literal：重取此前 emit 的 8 字节数据（emit_call_indirect 的 IC 槽地址复用）。
// imm19 相对 ldr 自身编址（4 字节单位、有符号），同序列内重引用距离 <300B。
void AArch64Emitter::ldr_literal_at(uint8_t dst, size_t data_off) {
    int32_t imm19 = (int32_t)(data_off - size()) / 4;
    emit_insn(0x58000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | rd(dst));
}

// ---------------------------------------------------------------------------
// Patching  (B.cond/CBZ/CBNZ: imm19 at bits 23:5; B: imm26 at bits 25:0)
// ---------------------------------------------------------------------------

void AArch64Emitter::patch_branch_cond(size_t off, size_t target) {
    int32_t rel = (int32_t)(target - off) / 4;
    uint32_t insn; memcpy(&insn, data() + off, 4);
    insn = (insn & 0xFF00001Fu) | (((uint32_t)rel & 0x7FFFFu) << 5);
    memcpy(data() + off, &insn, 4);
}
size_t AArch64Emitter::emit_far_cond(uint8_t cond) {
    // imm19=2: 跳过下一条 b(imm19=1 只到 b 本身)
    emit_insn(0x54000000u | ((uint32_t)2 << 5) | (uint32_t)(cond ^ 1));
    size_t off = size();
    b_uncond();
    return off;
}

size_t AArch64Emitter::emit_far_czero(uint8_t reg, bool is_64, bool taken_when_zero) {
    size_t off = size();
    if (taken_when_zero) cbnz(reg, is_64); else cbz(reg, is_64);
    size_t b_off = size();
    b_uncond();
    patch_branch_cond(off, b_off + 4);
    return b_off;
}

void AArch64Emitter::patch_branch_uncond(size_t off, size_t target) {
    int32_t rel = (int32_t)(target - off) / 4;
    uint32_t insn; memcpy(&insn, data() + off, 4);
    insn = (insn & 0xFC000000u) | ((uint32_t)rel & 0x3FFFFFFu);
    memcpy(data() + off, &insn, 4);
}

// ---------------------------------------------------------------------------
// TLB / stack / coalescing fast path + deferred cold stubs
// ---------------------------------------------------------------------------

bool AArch64Emitter::is_inline_softfp(uint32_t imm) {
    return imm >= BPF_FP_ADD_F && imm <= BPF_FP_UMULH;
}

void AArch64Emitter::load_slot(uint8_t dst, int slot_idx) {
    ldr_imm(dst, SP, slot_idx * 8, true);
}

void AArch64Emitter::store_slot(int slot_idx, uint8_t src) {
    str_imm(src, SP, slot_idx * 8, true);
}

void AArch64Emitter::emit_ldx_at_base(uint8_t base_arm, uint8_t mode, uint8_t size_field,
                                      uint8_t dst_arm, int32_t disp) {
    if (mode == BPF_MEM) {
        switch (size_field) {
        case BPF_DW: ldr_imm(dst_arm, base_arm, disp, true); break;
        case BPF_W:  ldr_imm(dst_arm, base_arm, disp, false); break;
        case BPF_H:  ldrh(dst_arm, base_arm, disp); break;
        case BPF_B:  ldrb(dst_arm, base_arm, disp); break;
        }
    } else {
        switch (size_field) {
        case BPF_W:  ldrsw(dst_arm, base_arm, disp); break;
        case BPF_H:  ldrsh(dst_arm, base_arm, disp, true); break;
        case BPF_B:  ldrsb(dst_arm, base_arm, disp, true); break;
        }
    }
}

void AArch64Emitter::emit_st_at_base(uint8_t base_arm, uint8_t size_field,
                                     int32_t imm, int32_t disp) {
    uint8_t val_reg = 31; // XZR/WZR
    if (imm != 0) {
        val_reg = X3;
        mov_imm(X3, (uint64_t)(int64_t)imm, true);
    }
    switch (size_field) {
    case BPF_DW: str_imm(val_reg, base_arm, disp, true); break;
    case BPF_W:  str_imm(val_reg, base_arm, disp, false); break;
    case BPF_H:  strh(val_reg, base_arm, disp); break;
    case BPF_B:  strb(val_reg, base_arm, disp); break;
    }
}

void AArch64Emitter::emit_stx_at_base(uint8_t base_arm, uint8_t size_field,
                                      uint8_t src_arm, int32_t disp) {
    switch (size_field) {
    case BPF_DW: str_imm(src_arm, base_arm, disp, true); break;
    case BPF_W:  str_imm(src_arm, base_arm, disp, false); break;
    case BPF_H:  strh(src_arm, base_arm, disp); break;
    case BPF_B:  strb(src_arm, base_arm, disp); break;
    }
}

void AArch64Emitter::emit_tlb_index_x15(uint8_t addr_reg) {
    // X15 = &vm->tlb[(addr >> 12) & (TLB_SIZE - 1)]
    constexpr uint8_t tlb_bits = (uint8_t)__builtin_ctz(TLB_SIZE);
    constexpr uint8_t entry_shift = (uint8_t)__builtin_ctz(sizeof(TlbEntry));
    ubfx(X15, addr_reg, 12, tlb_bits, true);
    add_imm(X1, X28, (int64_t)off_tlb_, true);
    add_reg_lsl(X15, X1, X15, entry_shift, true);
}

std::vector<size_t> AArch64Emitter::emit_stack_fast_check(int32_t min_off, int32_t span,
                                                          uint8_t dst_host) {
    std::vector<size_t> misses;
    if (min_off == 0) mov_reg(X1, X23, true);
    else              add_imm(X1, X23, min_off, true);
    mov_imm(X2, STACK_BASE, true);
    sub_reg(X1, X1, X2, true);
    ldr_imm(X3, X28, (int32_t)off_stack_limit_w_, true);
    cmp_reg(X1, X3, true);
    misses.push_back(emit_far_cond(ARMCond::CS));
    if (span > 8) {
        add_imm(X1, X1, span - 8, true);
        cmp_reg(X1, X3, true);
        misses.push_back(emit_far_cond(ARMCond::CS));
    }
    ldr_imm(X1, X28, (int32_t)off_stack_host_delta_, true);
    add_reg(dst_host, X23, X1, true);
    return misses;
}

uint8_t AArch64Emitter::emit_coalesced_base(const CoalescePlanEntry& ce) {
    if (ce.mode == 1) {
        emit_coalesce_check(ce);
        return X16;
    }
    if (ce.mode == 3) {
        invalidate_flags();
        load_slot(X1, ce.guest_slot);
        cmp_reg(BPF_REG_MAP[ce.base_reg], X1, true);
        cold_guard_stubs_.push_back({emit_far_cond(ARMCond::NE), ce.insn_gpa});
    }
    if (x17_cached_slot_ == (int)ce.host_slot) {
        return X17;
    }
    if (x16_cached_slot_ != (int)ce.host_slot) {
        load_slot(X16, ce.host_slot);
        x16_cached_slot_ = ce.host_slot;
    }
    return X16;
}

MemAccessContext AArch64Emitter::begin_mem_access(uint8_t base_reg, int16_t offset,
                                                   int access_size, bool is_write) {
    x16_cached_slot_ = -1;
    x17_cached_slot_ = -1;
    invalidate_flags();
    MemAccessContext ctx{};
    ctx.access_size = access_size;
    ctx.is_write = is_write;

    if (base_reg == X23) {
        if (offset == 0) mov_reg(X0, X23, true);
        else             add_imm(X0, X23, offset, true);
        mov_imm(X2, STACK_BASE, true);
        sub_reg(X1, X0, X2, true);
        ldr_imm(X3, X28, (int32_t)off_stack_limit_w_, true);
        cmp_reg(X1, X3, true);
        ctx.miss_jumps.push_back(emit_far_cond(ARMCond::CS));
        if (access_size > 8) {
            add_imm(X1, X1, access_size - 8, true);
            cmp_reg(X1, X3, true);
            ctx.miss_jumps.push_back(emit_far_cond(ARMCond::CS));
        }
        ldr_imm(X1, X28, (int32_t)off_stack_host_delta_, true);
        add_reg(X0, X0, X1, true);
        ctx.done_offset = size();
        return ctx;
    }

    if (base_reg != X0) mov_reg(X0, base_reg, true);
    if (offset != 0) add_imm(X0, X0, offset, true);
    if (r10_private_spills_) {
        size_t ov_cc = emit_r10_overlap_jb(X0, access_size, X4, X5);
        cold_guard_stubs_.push_back({ov_cc, entry_gpa_ + (uint64_t)cur_bpf_idx_ * sizeof(bpf_insn)});
    }

    emit_tlb_index_x15(X0);

    constexpr int32_t off_gb = (int32_t)offsetof(TlbEntry, guest_base);
    int32_t off_lim = is_write ? (int32_t)offsetof(TlbEntry, limit_w)
                               : (int32_t)offsetof(TlbEntry, limit_r);
    constexpr int32_t off_hd = (int32_t)offsetof(TlbEntry, host_delta);

    ldr_imm(X1, X15, off_gb, true);
    sub_reg(X2, X0, X1, true);
    ldr_imm(X1, X15, off_lim, true);
    cmp_reg(X2, X1, true);
    ctx.miss_jumps.push_back(emit_far_cond(ARMCond::CS));
    if (access_size > 8) {
        add_imm(X2, X2, access_size - 8, true);
        cmp_reg(X2, X1, true);
        ctx.miss_jumps.push_back(emit_far_cond(ARMCond::CS));
    }

    ldr_imm(X1, X15, off_hd, true);
    add_reg(X0, X0, X1, true);

    ctx.done_offset = size();
    return ctx;
}

void AArch64Emitter::finish_mem_access(MemAccessContext& ctx,
                                          std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    (void)abort_patches;
    cold_mem_stubs_.push_back({std::move(ctx.miss_jumps), ctx.done_offset,
                               ctx.access_size, ctx.is_write, bpf_index});
}

size_t AArch64Emitter::emit_r10_overlap_jb(uint8_t addr_reg, int32_t span,
                                           uint8_t tmp_a, uint8_t tmp_b) {
    // [A0, A0 + span) overlaps [F0, F0 + S) iff (uint64_t)(A0 - (F0 - (span - 1))) < (S + span - 1).
    add_imm(tmp_a, X23, (int64_t)hoist_r10_min_off_ - (span - 1), true);
    sub_reg(tmp_b, addr_reg, tmp_a, true);
    cmp_imm(tmp_b, (int64_t)hoist_r10_span_ + span - 1, true);
    return emit_far_cond(ARMCond::CC);
}

std::vector<size_t> AArch64Emitter::emit_refresh_hoisted_r10() {
    auto misses = emit_stack_fast_check(hoist_r10_min_off_, hoist_r10_span_, X16);
    store_slot(0, X16);
    return misses;
}

void AArch64Emitter::emit_flush_v_spills() {
    int nw = 0;
    for (const auto& s : v_spills_) {
        if (s.has_write) nw++;
    }
    if (nw == 0) return;

    auto slow_misses = emit_refresh_hoisted_r10();
    size_t fast_b = size();
    b_uncond();

    size_t slow_start = size();
    for (size_t off : slow_misses) patch_branch_uncond(off, slow_start);

    spill_caller_saved();
    int alloc = (nw * 8 + 16 + 15) & ~15;
    add_imm(SP, SP, -alloc, true);
    stp(X16, X17, SP, 0, true);
    int idx = 0;
    for (const auto& s : v_spills_) {
        if (!s.has_write) continue;
        str_d_imm(s.vreg, SP, 16 + idx * 8);
        idx++;
    }
    mov_reg(X0, X28, true);
    add_imm(X1, X23, hoist_r10_min_off_, true);
    mov_imm(X2, (uint64_t)(uint32_t)hoist_r10_span_, true);
    call_helper(helpers_->mmu_w);
    mov_reg(X3, X0, true);
    idx = 0;
    for (const auto& s : v_spills_) {
        if (!s.has_write) continue;
        ldr_d_imm(s.vreg, SP, 16 + idx * 8);
        idx++;
    }
    ldp(X16, X17, SP, 0, true);
    add_imm(SP, SP, alloc, true);
    restore_caller_saved();

    size_t done_cbz = size();
    cbz(X3, true);
    if (hoist_r10_min_off_ != 0) sub_imm(X16, X3, hoist_r10_min_off_, true);
    else                         mov_reg(X16, X3, true);
    store_slot(0, X16);

    patch_branch_uncond(fast_b, size());

    for (const auto& s : v_spills_) {
        if (!s.has_write) continue;
        fmov_x_from_v(X3, s.vreg, s.is_dw);
        str_imm(X3, X16, (int32_t)s.off, s.is_dw);
    }
    patch_branch_cond(done_cbz, size());
}

void AArch64Emitter::emit_reload_v_spills() {
    if (v_spills_.empty()) return;
    load_slot(X16, 0);
    for (const auto& s : v_spills_) {
        ldr_imm(X3, X16, (int32_t)s.off, s.is_dw);
        fmov_v_from_x(s.vreg, X3, s.is_dw);
    }
}

void AArch64Emitter::emit_invalidate_seg_caches() {
    if (seg_caches_.empty()) return;
    for (int c = 0; c < (int)seg_caches_.size(); c++) {
        str_imm(31, SP, seg_lim_off(c), true);
    }
}

void AArch64Emitter::emit_entry_seg_prefetches() {
    if (seg_caches_.empty()) return;
    constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
    constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

    for (int c = 0; c < (int)seg_caches_.size(); c++) {
        if (!seg_caches_[c].prefetch_at_entry) {
            str_imm(31, SP, seg_lim_off(c), true);
            continue;
        }
        const auto& sc = seg_caches_[c];
        uint8_t base_arm = BPF_REG_MAP[sc.base_reg];
        int32_t off_lim = sc.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                       : (int32_t)offsetof(TlbEntry, limit_r);
        if (sc.min_off == 0) mov_reg(X0, base_arm, true);
        else                 add_imm(X0, base_arm, sc.min_off, true);
        emit_tlb_index_x15(X0);

        ldr_imm(X3, X15, off_gb, true);
        str_imm(X3, SP, seg_gb_off(c), true);
        sub_reg(X0, X0, X3, true); // off

        ldr_imm(X4, X15, off_delta, true);
        str_imm(X4, SP, seg_delta_off(c), true);

        ldr_imm(X4, X15, off_lim, true);
        if (r10_private_spills_) {
            add_imm(X1, X23, hoist_r10_min_off_, true);
            sub_reg(X1, X1, X3, true);             // F0 - gb
            add_imm(X5, X4, 7, true);              // lim + 7 = map.size (if lim != 0)
            cmp_reg(X1, X5, true);
            csel(X4, 31, X4, ARMCond::CC, true);   // zero X4 if F0 in [gb, gb + map.size)
        }
        if (sc.span > 8) {
            subs_imm(X4, X4, (uint32_t)(sc.span - 8), true);
            csel(X4, 31, X4, ARMCond::CC, true);
        }
        cmp_reg(X0, X4, true);
        csel(X4, 31, X4, ARMCond::CS, true);
        str_imm(X4, SP, seg_lim_off(c), true);
    }
}

void AArch64Emitter::emit_coalesce_check(const CoalescePlanEntry& entry) {
    invalidate_flags();
    uint8_t base_arm = BPF_REG_MAP[entry.base_reg];
    std::vector<size_t> miss_jumps;

    if (entry.base_reg == 10) {
        miss_jumps = emit_stack_fast_check(entry.min_off, entry.span, X16);
        store_slot(entry.host_slot, X16);
        if (entry.guest_slot >= 0) store_slot(entry.guest_slot, base_arm);
    } else if (entry.seg_cache_idx >= 0) {
        int c = entry.seg_cache_idx;
        if (entry.min_off == 0) mov_reg(X0, base_arm, true);
        else                    add_imm(X0, base_arm, entry.min_off, true);
        ldr_imm(X1, SP, seg_gb_off(c), true);
        sub_reg(X0, X0, X1, true);
        ldr_imm(X1, SP, seg_lim_off(c), true);
        cmp_reg(X0, X1, true);
        miss_jumps.push_back(emit_far_cond(ARMCond::CS));
        ldr_imm(X1, SP, seg_delta_off(c), true);
        add_reg(X16, base_arm, X1, true);
        store_slot(entry.host_slot, X16);
        if (entry.guest_slot >= 0) store_slot(entry.guest_slot, base_arm);
    } else {
        x17_cached_slot_ = -1;
        if (entry.min_off == 0) mov_reg(X0, base_arm, true);
        else                    add_imm(X0, base_arm, entry.min_off, true);
        if (r10_private_spills_) {
            size_t ov_cc = emit_r10_overlap_jb(X0, entry.span, X4, X5);
            cold_guard_stubs_.push_back({ov_cc, entry.insn_gpa});
        }
        emit_tlb_index_x15(X0);

        constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
        int32_t           off_lim   = entry.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                                      : (int32_t)offsetof(TlbEntry, limit_r);
        constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

        ldr_imm(X1, X15, off_gb, true);
        sub_reg(X0, X0, X1, true);
        ldr_imm(X1, X15, off_lim, true);
        cmp_reg(X0, X1, true);
        miss_jumps.push_back(emit_far_cond(ARMCond::CS));
        if (entry.span > 8) {
            add_imm(X0, X0, entry.span - 8, true);
            cmp_reg(X0, X1, true);
            miss_jumps.push_back(emit_far_cond(ARMCond::CS));
        }
        ldr_imm(X1, X15, off_delta, true);
        add_reg(X16, base_arm, X1, true);
        store_slot(entry.host_slot, X16);
        if (entry.guest_slot >= 0) store_slot(entry.guest_slot, base_arm);
    }

    x16_cached_slot_ = entry.host_slot;
    int8_t restore_x17 = (int8_t)x17_cached_slot_;
    if (entry.host_slot == 1) {
        mov_reg(X17, X16, true);
        x17_cached_slot_ = 1;
        restore_x17 = 1;
    }
    size_t resume_offset = size();
    cold_coalesce_stubs_.push_back({std::move(miss_jumps), resume_offset,
                                    entry.base_reg, entry.host_slot, entry.guest_slot,
                                    entry.seg_cache_idx, restore_x17,
                                    entry.min_off, entry.span, entry.has_write,
                                    /*is_entry_r10_hoist=*/false, entry.insn_gpa});
}

void AArch64Emitter::emit_entry_hoists() {
    reset_block_state();
    emit_entry_seg_prefetches();
    if (hoist_r10_) {
        CoalescePlanEntry ce{};
        ce.mode = 1;
        ce.base_reg = 10;
        ce.host_slot = 0;
        ce.guest_slot = -1;
        ce.seg_cache_idx = -1;
        ce.has_write = hoist_r10_has_write_;
        ce.min_off = hoist_r10_min_off_;
        ce.span = hoist_r10_span_;
        ce.insn_gpa = hoist_r10_entry_gpa_;
        emit_coalesce_check(ce);
        cold_coalesce_stubs_.back().is_entry_r10_hoist = true;
        emit_reload_v_spills();
        x16_cached_slot_ = -1;
    }
}

void AArch64Emitter::on_bpf_insn(int idx) {
    cur_bpf_idx_ = idx;
    if (eff_in_[idx] > 0) {
        reset_block_state();
    }
}

void AArch64Emitter::emit_cold_stubs(std::vector<AbortPatchInfo>& abort_patches) {
    for (const auto& st : cold_mem_stubs_) {
        size_t stub_start = size();
        for (size_t off : st.miss_jumps) patch_branch_uncond(off, stub_start);
        if (!v_spills_.empty()) {
            mov_reg(X17, X0, true);
            emit_flush_v_spills();
            mov_reg(X0, X17, true);
        }
        spill_caller_saved();
        mov_reg(X1, X0, true);
        mov_reg(X0, X28, true);
        mov_imm(X2, (uint64_t)st.access_size, true);
        call_helper(st.is_write ? helpers_->mmu_w : helpers_->mmu);
        restore_caller_saved();

        if (hoist_r10_) {
            std::vector<size_t> raw_deopts;
            raw_deopts.push_back(emit_far_czero(X0, true, /*taken_when_zero=*/true));
            mov_reg(X17, X0, true);
            for (size_t off : emit_refresh_hoisted_r10()) raw_deopts.push_back(off);
            if (!v_spills_.empty()) emit_reload_v_spills();
            mov_reg(X0, X17, true);
            size_t back_b = size(); b_uncond();
            patch_branch_uncond(back_b, st.resume_offset);

            size_t raw_deopt = size();
            for (size_t off : raw_deopts) patch_branch_uncond(off, raw_deopt);
            emit_set_pc_imm(entry_gpa_ + (uint64_t)st.bpf_index * sizeof(bpf_insn));
            size_t db = size(); b_uncond();
            patch_branch_uncond(db, raw_flush_and_exit_offset_);
        } else {
            abort_patches.push_back({emit_far_czero(X0, true, /*taken_when_zero=*/true), st.bpf_index});
            size_t back_b = size(); b_uncond();
            patch_branch_uncond(back_b, st.resume_offset);
        }
    }

    for (const auto& st : cold_coalesce_stubs_) {
        size_t stub_start = size();
        for (size_t off : st.miss_jumps) patch_branch_uncond(off, stub_start);
        uint8_t base_arm = BPF_REG_MAP[st.base_reg];
        std::vector<size_t> slow_jumps;
        std::vector<size_t> deopt_jumps;
        if (st.seg_cache_idx >= 0) {
            int c = st.seg_cache_idx;
            constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
            int32_t           off_lim   = st.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                                       : (int32_t)offsetof(TlbEntry, limit_r);
            constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

            if (st.min_off == 0) mov_reg(X0, base_arm, true);
            else                 add_imm(X0, base_arm, st.min_off, true);
            emit_tlb_index_x15(X0);

            ldr_imm(X3, X15, off_gb, true);
            sub_reg(X0, X0, X3, true);
            ldr_imm(X4, X15, off_lim, true);
            if (st.span > 8) {
                subs_imm(X4, X4, (uint32_t)(st.span - 8), true);
                slow_jumps.push_back(size()); b_cond(ARMCond::CC);
            }
            cmp_reg(X0, X4, true);
            slow_jumps.push_back(size()); b_cond(ARMCond::CS);

            str_imm(X3, SP, seg_gb_off(c), true);
            ldr_imm(X5, X15, off_delta, true);
            str_imm(X5, SP, seg_delta_off(c), true);

            if (r10_private_spills_) {
                int32_t size_bias = (st.span > 8) ? (st.span - 1) : 7;
                add_imm(X1, X23, hoist_r10_min_off_, true);
                sub_reg(X1, X1, X3, true);
                add_imm(X2, X4, size_bias, true);
                cmp_reg(X1, X2, true);
                size_t diff_b = size(); b_cond(ARMCond::CS);

                if (st.min_off == 0) mov_reg(X0, base_arm, true);
                else                 add_imm(X0, base_arm, st.min_off, true);
                deopt_jumps.push_back(emit_r10_overlap_jb(X0, st.span, X4, X1));
                str_imm(31, SP, seg_lim_off(c), true);
                size_t done_b = size(); b_uncond();

                patch_branch_cond(diff_b, size());
                str_imm(X4, SP, seg_lim_off(c), true);
                patch_branch_uncond(done_b, size());
            } else {
                str_imm(X4, SP, seg_lim_off(c), true);
            }

            add_reg(X16, base_arm, X5, true);
            store_slot(st.host_slot, X16);
            if (st.guest_slot >= 0) store_slot(st.guest_slot, base_arm);
            if (st.restore_x17_slot >= 0) {
                if (st.restore_x17_slot == (int)st.host_slot) mov_reg(X17, X16, true);
                else load_slot(X17, st.restore_x17_slot);
            }
            size_t hit_b = size(); b_uncond();
            patch_branch_uncond(hit_b, st.resume_offset);

            size_t slow_start = size();
            for (size_t off : slow_jumps) patch_branch_cond(off, slow_start);
        }

        if (r10_private_spills_ && !st.is_entry_r10_hoist) {
            if (st.min_off == 0) mov_reg(X0, base_arm, true);
            else                 add_imm(X0, base_arm, st.min_off, true);
            deopt_jumps.push_back(emit_r10_overlap_jb(X0, st.span, X4, X5));
        }
        if (!st.is_entry_r10_hoist && !v_spills_.empty()) {
            emit_flush_v_spills();
        }
        if (st.min_off == 0) mov_reg(X1, base_arm, true);
        else                 add_imm(X1, base_arm, st.min_off, true);
        spill_caller_saved();
        mov_reg(X0, X28, true);
        mov_imm(X2, (uint64_t)(uint32_t)st.span, true);
        call_helper((st.has_write || st.is_entry_r10_hoist) ? helpers_->mmu_w : helpers_->mmu_stable);
        restore_caller_saved();

        std::vector<size_t> raw_deopt_jumps;
        raw_deopt_jumps.push_back(emit_far_czero(X0, true, /*taken_when_zero=*/true));

        if (!st.is_entry_r10_hoist && hoist_r10_) {
            mov_reg(X17, X0, true);
            for (size_t off : emit_refresh_hoisted_r10()) raw_deopt_jumps.push_back(off);
            if (!v_spills_.empty()) emit_reload_v_spills();
            mov_reg(X0, X17, true);
        }

        if (st.min_off != 0) sub_imm(X16, X0, st.min_off, true);
        else                 mov_reg(X16, X0, true);
        store_slot(st.host_slot, X16);
        if (st.guest_slot >= 0) store_slot(st.guest_slot, base_arm);
        if (st.restore_x17_slot >= 0) {
            if (st.restore_x17_slot == (int)st.host_slot) mov_reg(X17, X16, true);
            else load_slot(X17, st.restore_x17_slot);
        }
        size_t back_b = size(); b_uncond();
        patch_branch_uncond(back_b, st.resume_offset);

        if (!deopt_jumps.empty()) {
            size_t deopt_target = size();
            for (size_t dj : deopt_jumps) patch_branch_uncond(dj, deopt_target);
            emit_set_pc_imm(st.first_gpa);
            size_t db = size(); b_uncond();
            patch_branch_uncond(db, flush_and_exit_offset_);
        }

        size_t raw_deopt_target = size();
        for (size_t dj : raw_deopt_jumps) patch_branch_uncond(dj, raw_deopt_target);
        emit_set_pc_imm(st.first_gpa);
        size_t rdb = size(); b_uncond();
        patch_branch_uncond(rdb, raw_flush_and_exit_offset_);
    }

    for (const auto& g : cold_guard_stubs_) {
        patch_branch_uncond(g.fail_jump, size());
        emit_set_pc_imm(g.insn_gpa);
        size_t db = size(); b_uncond();
        patch_branch_uncond(db, flush_and_exit_offset_);
    }

    for (const auto& cc : cold_cont_stubs_) {
        size_t stub_start = size();
        patch_branch_uncond(cc.mismatch_jump, stub_start);
        patch_branch_uncond(cc.flags_jump, stub_start);
        patch_branch_uncond(emit_far_czero(X16, true, /*taken_when_zero=*/true), vm_exit_offset);
        str_imm(X16, X28, (int32_t)off_pc_, true);
        mov_reg(X23, X17, true);
        size_t fl_b = size(); b_uncond();
        patch_branch_uncond(fl_b, flush_and_exit_offset_);
    }

    for (const auto& sp : cold_safepoint_stubs_) {
        size_t stub_start = size();
        patch_branch_uncond(sp.flags_jump, stub_start);

        flush_to_vm();
        emit_flush_v_spills();
        mov_imm(X2, sp.insn_gpa, true);
        str_imm(X2, X28, (int32_t)off_pc_, true);
        mov_reg(X0, X28, true);
        call_helper(helpers_->safepoint);
        patch_branch_uncond(emit_far_czero(X0, false, /*taken_when_zero=*/false), vm_exit_offset);
        reload_caller_saved();
        emit_invalidate_seg_caches();

        if (hoist_r10_) {
            auto sp_misses = emit_refresh_hoisted_r10();
            emit_reload_v_spills();
            size_t back_b = size(); b_uncond();
            patch_branch_uncond(back_b, sp.resume_offset);

            size_t sp_deopt = size();
            for (size_t off : sp_misses) patch_branch_uncond(off, sp_deopt);
            emit_set_pc_imm(sp.insn_gpa);
            size_t db = size(); b_uncond();
            patch_branch_uncond(db, raw_flush_and_exit_offset_);
        } else {
            size_t back_b = size(); b_uncond();
            patch_branch_uncond(back_b, sp.resume_offset);
        }
    }
}

void AArch64Emitter::prepare_coalescing(const bpf_insn* entry_pc, uint64_t entry_gpa, int num_insns,
                                          const std::vector<bool>& reachable,
                                          const std::vector<uint32_t>& branch_in_count) {
    coalesce_plan_.assign(num_insns, CoalescePlanEntry{});
    eff_in_ = branch_in_count;
    orig_in_ = branch_in_count;
    frame_bytes_ = kBaseFrameBytes;
    hoist_r10_ = false;
    r10_private_spills_ = false;
    entry_gpa_ = entry_gpa;

    auto is_orig_target = [&](int idx) -> bool {
        return branch_in_count[idx] > 0;
    };

    std::vector<int> call_prefix(num_insns + 1, 0);
    for (int i = 0; i < num_insns; i++) {
        int has_call = 0;
        if (reachable[i]) {
            const bpf_insn& insn = entry_pc[i];
            uint8_t cls = insn.code & 0x07;
            if (cls == BPF_LD && (insn.code & 0xe0) == BPF_IMM && (insn.code & 0x18) == BPF_DW) {
                call_prefix[i + 1] = call_prefix[i];
                if (i + 1 < num_insns) {
                    call_prefix[i + 2] = call_prefix[i];
                    i++;
                }
                continue;
            }
            if (cls == BPF_JMP && (insn.code & 0xf0) == BPF_CALL) {
                bool is_x = (insn.code & 0x08) == BPF_X;
                if (is_x || insn.src_reg != 2 || !is_inline_softfp((uint32_t)insn.imm)) {
                    has_call = 1;
                }
            }
        }
        call_prefix[i + 1] = call_prefix[i] + has_call;
    }

    bool has_out_of_span_jmp = false;
    std::vector<int> loop_diff(num_insns + 1, 0);
    for (int i = 0; i < num_insns; i++) {
        if (!reachable[i]) continue;
        const bpf_insn& insn = entry_pc[i];
        uint8_t cls = insn.code & 0x07;
        uint8_t op  = insn.code & 0xf0;
        if (cls == BPF_LD && (insn.code & 0xe0) == BPF_IMM && (insn.code & 0x18) == BPF_DW) {
            i++;
            continue;
        }
        bool has_tgt = false;
        int64_t tgt = -1;
        if (cls == BPF_JMP && (op == BPF_JA || (op != BPF_CALL && op != BPF_EXIT))) {
            has_tgt = true;
            tgt = (int64_t)i + 1 + insn.off;
        } else if (cls == BPF_JMP32) {
            has_tgt = true;
            tgt = (int64_t)i + 1 + ((op == BPF_JA) ? (int64_t)insn.imm : (int64_t)insn.off);
        }
        if (has_tgt && (tgt < 0 || tgt >= num_insns)) {
            has_out_of_span_jmp = true;
        }
        if (has_tgt && tgt >= 0 && tgt <= i && (call_prefix[i + 1] - call_prefix[(size_t)tgt]) == 0) {
            loop_diff[(size_t)tgt]++;
            loop_diff[i + 1]--;
        }
    }
    std::vector<uint8_t> in_loop(num_insns, 0);
    int loop_depth = 0;
    for (int i = 0; i < num_insns; i++) {
        loop_depth += loop_diff[i];
        in_loop[i] = loop_depth > 0 ? 1 : 0;
    }

    bool is_leaf = true;
    bool r10_escapes = false;
    bool r10_all_local = true;
    int r10_count = 0;
    int32_t r10_min_off = 0, r10_max_end = 0;
    bool r10_has_write = false;
    for (int i = 0; i < num_insns; i++) {
        if (!reachable[i]) continue;
        const bpf_insn& insn = entry_pc[i];
        uint8_t cls = insn.code & 0x07;
        if (cls == BPF_LD && (insn.code & 0xe0) == BPF_IMM && (insn.code & 0x18) == BPF_DW) {
            i++;
            continue;
        }
        if ((cls == BPF_ALU || cls == BPF_ALU64) && (insn.code & 0x08) == BPF_X && insn.src_reg == 10) {
            r10_escapes = true;
        }
        if (cls == BPF_STX && insn.src_reg == 10) {
            r10_escapes = true;
        }
        if (cls == BPF_JMP && (insn.code & 0xf0) == BPF_CALL) {
            bool is_x = (insn.code & 0x08) == BPF_X;
            if (is_x || insn.src_reg != 2 || !is_inline_softfp((uint32_t)insn.imm)) {
                is_leaf = false;
            }
        } else if (cls == BPF_LDX || cls == BPF_ST || cls == BPF_STX) {
            uint8_t mode = insn.code & 0xe0;
            uint8_t szf  = insn.code & 0x18;
            if (mode == BPF_MEM || (cls == BPF_LDX && mode == BPF_MEMSX)) {
                uint8_t base = (cls == BPF_LDX) ? insn.src_reg : insn.dst_reg;
                if (base == 10) {
                    int sz = (szf == BPF_DW) ? 8 : (szf == BPF_W) ? 4 : (szf == BPF_H) ? 2 : 1;
                    int32_t lo = (int32_t)insn.off;
                    int32_t hi = lo + sz;
                    if (lo < -4096 || hi > 0) r10_all_local = false;
                    if (r10_count == 0) { r10_min_off = lo; r10_max_end = hi; }
                    else { if (lo < r10_min_off) r10_min_off = lo; if (hi > r10_max_end) r10_max_end = hi; }
                    if (cls != BPF_LDX) r10_has_write = true;
                    r10_count++;
                }
            } else if (cls == BPF_STX && mode == BPF_ATOMIC && insn.dst_reg == 10) {
                r10_all_local = false;
            }
        }
    }
    if (is_leaf && r10_all_local && r10_count >= 2 && (r10_max_end - r10_min_off) <= 4096) {
        hoist_r10_ = true;
        hoist_r10_min_off_ = r10_min_off;
        hoist_r10_span_ = r10_max_end - r10_min_off;
        hoist_r10_has_write_ = r10_has_write;
        hoist_r10_entry_gpa_ = entry_gpa;
    }
    bool r10_private_spills = hoist_r10_ && !r10_escapes && !has_out_of_span_jmp;
    r10_private_spills_ = r10_private_spills;

    // Promote uniform non-overlapping private [r10+off] slots to V16..V27 (caller-saved D regs).
    if (r10_private_spills) {
        struct SlotCand {
            int16_t off;
            int sz;
            int count;
            bool is_dw;
            bool has_write;
            bool bad;
        };
        std::vector<SlotCand> scands;
        for (int i = 0; i < num_insns; i++) {
            if (!reachable[i]) continue;
            const bpf_insn& insn = entry_pc[i];
            uint8_t cls = insn.code & 0x07;
            if (cls == BPF_LD && (insn.code & 0xe0) == BPF_IMM && (insn.code & 0x18) == BPF_DW) {
                i++;
                continue;
            }
            if (cls != BPF_LDX && cls != BPF_ST && cls != BPF_STX) continue;
            uint8_t base = (cls == BPF_LDX) ? insn.src_reg : insn.dst_reg;
            if (base != 10) continue;
            uint8_t mode = insn.code & 0xe0;
            uint8_t szf  = insn.code & 0x18;
            int sz = (szf == BPF_DW) ? 8 : (szf == BPF_W) ? 4 : (szf == BPF_H) ? 2 : 1;
            bool ok = (cls == BPF_LDX || cls == BPF_STX) && mode == BPF_MEM &&
                      (szf == BPF_DW || szf == BPF_W) && insn.off < 0;
            SlotCand* found = nullptr;
            for (auto& c : scands) {
                if (c.off == insn.off) { found = &c; break; }
            }
            if (!found) {
                scands.push_back({insn.off, sz, 1, szf == BPF_DW, cls != BPF_LDX, !ok});
            } else {
                found->count++;
                if (cls != BPF_LDX) found->has_write = true;
                if (!ok || found->sz != sz) found->bad = true;
                if (sz > found->sz) found->sz = sz;
            }
        }
        for (size_t a = 0; a < scands.size(); a++) {
            for (size_t b = a + 1; b < scands.size(); b++) {
                int32_t a0 = scands[a].off, a1 = a0 + scands[a].sz;
                int32_t b0 = scands[b].off, b1 = b0 + scands[b].sz;
                if (a0 < b1 && b0 < a1) {
                    scands[a].bad = true;
                    scands[b].bad = true;
                }
            }
        }
        std::vector<SlotCand> good;
        for (const auto& c : scands) {
            if (!c.bad && c.count >= 2) good.push_back(c);
        }
        std::sort(good.begin(), good.end(),
                  [](const SlotCand& a, const SlotCand& b) { return a.count > b.count; });
        if (good.size() > 12) good.resize(12);
        for (size_t k = 0; k < good.size(); k++) {
            v_spills_.push_back({good[k].off, (uint8_t)(16 + k), good[k].is_dw, good[k].has_write});
        }
    }

    struct VidAccess {
        int idx;
        uint8_t base_reg;
        bool needs_guard;
    };
    struct VidGroup {
        int count = 0;
        int32_t min_off = 0;
        int32_t max_end = 0;
        bool has_write = false;
        bool is_r10 = false;
        bool has_spill_access = false;
        std::vector<VidAccess> accesses;
    };

    std::vector<VidGroup> groups;
    int reg_vid[11];
    bool reg_from_spill[11];
    bool reg_guarded[11];
    std::vector<std::pair<int16_t, int>> stack_vids;

    auto new_vid = [&](bool is_r10 = false) -> int {
        int id = (int)groups.size();
        groups.push_back(VidGroup{});
        groups.back().is_r10 = is_r10;
        return id;
    };
    auto reset_block_vids = [&]() {
        groups.clear();
        stack_vids.clear();
        for (int r = 0; r < 11; r++) {
            reg_vid[r] = new_vid(r == 10);
            reg_from_spill[r] = false;
            reg_guarded[r] = false;
        }
    };
    auto set_fresh_reg = [&](int r) {
        if (r < 0 || r >= 10) return;
        reg_vid[r] = new_vid(false);
        reg_from_spill[r] = false;
        reg_guarded[r] = false;
    };
    auto invalidate_stack_range = [&](int16_t off, int sz) {
        int32_t lo = (int32_t)off, hi = lo + sz;
        for (size_t k = 0; k < stack_vids.size(); ) {
            int32_t slo = (int32_t)stack_vids[k].first;
            int32_t shi = slo + 8;
            if (lo < shi && slo < hi) {
                stack_vids[k] = stack_vids.back();
                stack_vids.pop_back();
            } else {
                k++;
            }
        }
    };
    auto find_stack_vid = [&](int16_t off) -> int {
        for (auto& kv : stack_vids) {
            if (kv.first == off) return kv.second;
        }
        return -1;
    };

    auto flush_block = [&]() {
        std::vector<int> cands;
        for (int id = 0; id < (int)groups.size(); id++) {
            auto& g = groups[id];
            if (g.count < 1) continue;
            int32_t span = g.max_end - g.min_off;
            if (span <= 0 || span > 4096) continue;
            if (g.is_r10 && !g.has_spill_access) {
                if (g.count < 2) continue;
                int first_idx = g.accesses[0].idx;
                coalesce_plan_[first_idx] = {1, 10, 0, -1, -1, g.has_write, g.min_off, span,
                                             entry_gpa + (uint64_t)first_idx * sizeof(bpf_insn)};
                for (size_t k = 1; k < g.accesses.size(); k++) {
                    int idx = g.accesses[k].idx;
                    coalesce_plan_[idx] = {2, 10, 0, -1, -1, false, 0, 0,
                                           entry_gpa + (uint64_t)idx * sizeof(bpf_insn)};
                }
            } else if (g.count >= 2 || in_loop[g.accesses[0].idx]) {
                cands.push_back(id);
            }
        }
        if (cands.size() > 6) {
            std::partial_sort(cands.begin(), cands.begin() + 6, cands.end(),
                [&](int a, int b) { return groups[a].count > groups[b].count; });
            cands.resize(6);
        }
        for (size_t s = 0; s < cands.size(); s++) {
            auto& g = groups[cands[s]];
            int first_idx = g.accesses[0].idx;
            int8_t sc_idx = -1;
            int32_t span = g.max_end - g.min_off;
            uint8_t base_r = g.accesses[0].base_reg;
            if (base_r != 10 && in_loop[first_idx] && (int)seg_caches_.size() < kMaxSegCaches) {
                sc_idx = (int8_t)seg_caches_.size();
                bool prefetch = false;
                if (base_r >= 1 && base_r <= 5) {
                    prefetch = true;
                    for (int p = 0; p < first_idx; p++) {
                        if (!reachable[p]) continue;
                        const bpf_insn& pi = entry_pc[p];
                        uint8_t pc = pi.code & 0x07;
                        if (pc == BPF_LD && (pi.code & 0xe0) == BPF_IMM && (pi.code & 0x18) == BPF_DW) {
                            if (pi.dst_reg == base_r) { prefetch = false; break; }
                            p++;
                            continue;
                        }
                        if ((pc == BPF_ALU || pc == BPF_ALU64 || pc == BPF_LDX) && pi.dst_reg == base_r) {
                            prefetch = false; break;
                        }
                        if (pc == BPF_JMP && (pi.code & 0xf0) == BPF_CALL) {
                            prefetch = false; break;
                        }
                    }
                }
                seg_caches_.push_back({base_r, g.min_off, span, g.has_write, prefetch});
            }
            if (g.count == 1 && sc_idx < 0) continue;
            uint8_t hslot = (uint8_t)(s + 1);
            bool any_guard = false;
            for (size_t k = 1; k < g.accesses.size(); k++) {
                if (g.accesses[k].needs_guard) { any_guard = true; break; }
            }
            int8_t gslot = any_guard ? (int8_t)(hslot + 6) : -1;
            coalesce_plan_[first_idx] = {1, base_r, hslot, gslot, sc_idx,
                                         g.has_write, g.min_off, span,
                                         entry_gpa + (uint64_t)first_idx * sizeof(bpf_insn)};
            for (size_t k = 1; k < g.accesses.size(); k++) {
                auto& a = g.accesses[k];
                uint8_t mode = a.needs_guard ? 3 : 2;
                coalesce_plan_[a.idx] = {mode, a.base_reg, hslot,
                                         a.needs_guard ? gslot : (int8_t)-1, -1, false, 0, 0,
                                         entry_gpa + (uint64_t)a.idx * sizeof(bpf_insn)};
            }
        }
        reset_block_vids();
    };

    auto record_mem = [&](int base_r, int16_t off, int sz, int idx, bool is_write) {
        if (base_r < 0 || base_r > 10) return;
        if (base_r == 10 && hoist_r10_) {
            coalesce_plan_[idx] = {2, 10, 0, -1, -1, false, 0, 0,
                                   entry_gpa + (uint64_t)idx * sizeof(bpf_insn)};
            return;
        }
        int vid = reg_vid[base_r];
        auto& g = groups[vid];
        int32_t lo = (int32_t)off;
        int32_t hi = lo + sz;
        if (g.count == 0) {
            g.min_off = lo;
            g.max_end = hi;
        } else {
            if (lo < g.min_off) g.min_off = lo;
            if (hi > g.max_end) g.max_end = hi;
        }
        if (is_write) g.has_write = true;
        if (reg_from_spill[base_r]) g.has_spill_access = true;
        bool need_g = (g.count > 0 && (reg_from_spill[base_r] || g.has_spill_access) && !reg_guarded[base_r]);
        if (g.count == 0 || need_g) {
            reg_guarded[base_r] = true;
        }
        g.count++;
        g.accesses.push_back({idx, (uint8_t)base_r, need_g});
    };

    reset_block_vids();

    for (int i = 0; i < num_insns; i++) {
        if (!reachable[i]) {
            flush_block();
            continue;
        }
        if (eff_in_[i] > 0) {
            flush_block();
        }
        const bpf_insn& insn = entry_pc[i];

        if (i + 2 < num_insns && !is_orig_target(i + 1) && !is_orig_target(i + 2)) {
            const bpf_insn& i1 = entry_pc[i + 1];
            const bpf_insn& i2 = entry_pc[i + 2];
            if (is_simple_mov(insn) && is_cond_jmp_skip1(i1) && is_simple_mov(i2) &&
                insn.dst_reg == i2.dst_reg) {
                uint8_t rd = insn.dst_reg;
                bool jcc_is_x = (i1.code & 0x08) == BPF_X;
                bool i2_reads_rd = ((i2.code & 0x08) == BPF_X && i2.src_reg == rd);
                if (!i2_reads_rd && rd != i1.dst_reg && (!jcc_is_x || rd != i1.src_reg)) {
                    if (i + 3 < num_insns && eff_in_[i + 3] > 0) eff_in_[i + 3]--;
                    set_fresh_reg(rd);
                    i += 2;
                    continue;
                }
            }
        }
        if (i + 1 < num_insns && !is_orig_target(i + 1)) {
            const bpf_insn& i1 = entry_pc[i + 1];
            if (is_cond_jmp_skip1(insn) && is_simple_mov(i1)) {
                if (i + 2 < num_insns && eff_in_[i + 2] > 0) eff_in_[i + 2]--;
                set_fresh_reg(i1.dst_reg);
                i += 1;
                continue;
            }
        }

        uint8_t cls = insn.code & 0x07;
        switch (cls) {
        case BPF_ALU64:
            if (insn.dst_reg < 10) {
                if (insn.code == (BPF_ALU64 | BPF_MOV | BPF_X) && insn.off == 0) {
                    reg_vid[insn.dst_reg] = reg_vid[insn.src_reg];
                    reg_from_spill[insn.dst_reg] = reg_from_spill[insn.src_reg];
                    reg_guarded[insn.dst_reg] = reg_guarded[insn.src_reg];
                } else {
                    set_fresh_reg(insn.dst_reg);
                }
            }
            break;
        case BPF_ALU:
            if (insn.dst_reg < 10) set_fresh_reg(insn.dst_reg);
            break;
        case BPF_LD:
            if ((insn.code & 0xe0) == BPF_IMM && (insn.code & 0x18) == BPF_DW) {
                if (insn.dst_reg < 10) set_fresh_reg(insn.dst_reg);
                i++;
            } else {
                flush_block();
            }
            break;
        case BPF_LDX: {
            uint8_t mode = insn.code & 0xe0;
            uint8_t szf  = insn.code & 0x18;
            if ((mode == BPF_MEM || mode == BPF_MEMSX) && insn.dst_reg < 10) {
                int sz = (szf == BPF_DW) ? 8 : (szf == BPF_W) ? 4 : (szf == BPF_H) ? 2 : 1;
                record_mem(insn.src_reg, insn.off, sz, i, false);
                if (insn.src_reg == 10 && mode == BPF_MEM && szf == BPF_DW && insn.off < 0) {
                    int svid = find_stack_vid(insn.off);
                    if (svid >= 0) {
                        reg_vid[insn.dst_reg] = svid;
                        reg_from_spill[insn.dst_reg] = !r10_private_spills;
                        reg_guarded[insn.dst_reg] = false;
                    } else {
                        int nvid = new_vid(false);
                        stack_vids.push_back({insn.off, nvid});
                        reg_vid[insn.dst_reg] = nvid;
                        reg_from_spill[insn.dst_reg] = false;
                        reg_guarded[insn.dst_reg] = false;
                    }
                } else {
                    set_fresh_reg(insn.dst_reg);
                }
            } else {
                flush_block();
            }
            break;
        }
        case BPF_ST: {
            uint8_t mode = insn.code & 0xe0;
            uint8_t szf  = insn.code & 0x18;
            if (mode == BPF_MEM) {
                int sz = (szf == BPF_DW) ? 8 : (szf == BPF_W) ? 4 : (szf == BPF_H) ? 2 : 1;
                record_mem(insn.dst_reg, insn.off, sz, i, true);
                if (insn.dst_reg == 10) {
                    invalidate_stack_range(insn.off, sz);
                } else if (!r10_private_spills) {
                    stack_vids.clear();
                }
            } else {
                flush_block();
            }
            break;
        }
        case BPF_STX: {
            uint8_t mode = insn.code & 0xe0;
            uint8_t szf  = insn.code & 0x18;
            if (mode == BPF_MEM) {
                int sz = (szf == BPF_DW) ? 8 : (szf == BPF_W) ? 4 : (szf == BPF_H) ? 2 : 1;
                record_mem(insn.dst_reg, insn.off, sz, i, true);
                if (insn.dst_reg == 10) {
                    invalidate_stack_range(insn.off, sz);
                    if (szf == BPF_DW && insn.off < 0) {
                        stack_vids.push_back({insn.off, reg_vid[insn.src_reg]});
                    }
                } else if (!r10_private_spills) {
                    stack_vids.clear();
                }
            } else if (mode == BPF_ATOMIC) {
                if (insn.dst_reg == 10) {
                    int sz = (szf == BPF_DW) ? 8 : 4;
                    invalidate_stack_range(insn.off, sz);
                } else if (!r10_private_spills) {
                    stack_vids.clear();
                }
                if (insn.imm == BPF_CMPXCHG) set_fresh_reg(0);
                else if (insn.imm & BPF_FETCH) set_fresh_reg(insn.src_reg);
            } else {
                flush_block();
            }
            break;
        }
        case BPF_JMP: {
            uint8_t op = insn.code & 0xf0;
            bool is_x = (insn.code & 0x08) == BPF_X;
            if (op == BPF_CALL && !is_x && insn.src_reg == 2 && is_inline_softfp((uint32_t)insn.imm)) {
                set_fresh_reg(0);
            } else {
                flush_block();
            }
            break;
        }
        default:
            flush_block();
            break;
        }
    }
    flush_block();

    if (!seg_caches_.empty()) {
        int need = kSegCacheBaseOff + (int)seg_caches_.size() * 24;
        frame_bytes_ = (need + 15) & ~15;
    }
}

// ---------------------------------------------------------------------------
// ALU -- direct physical-register emission
// ---------------------------------------------------------------------------

bool AArch64Emitter::emit_alu(const bpf_insn* insn, bool is_64) {
    bool prev_adc_cf = adc_cf_valid_;
    uint8_t prev_adc_reg = adc_carry_reg_;

    bool is_x = (insn->code & 0x08) == BPF_X;
    uint8_t op = insn->code & 0xf0;
    uint8_t dst_arm = BPF_REG_MAP[insn->dst_reg];
    uint8_t src_arm = is_x ? BPF_REG_MAP[insn->src_reg] : 0;

    // MOV (off == 0): preserves NZCV on AArch64
    if (op == BPF_MOV && insn->off == 0) {
        if (is_x) {
            if (!is_64) {
                mov_reg(dst_arm, src_arm, false);
                invalidate_reg_copy(insn->dst_reg);
            } else if (dst_arm != src_arm) {
                mov_reg(dst_arm, src_arm, true);
                invalidate_reg_copy(insn->dst_reg);
                copy_of_[insn->dst_reg] = (int8_t)insn->src_reg;
            }
        } else {
            uint64_t v = is_64 ? (uint64_t)(int64_t)insn->imm : (uint64_t)(uint32_t)insn->imm;
            mov_imm(dst_arm, v, is_64);
            invalidate_reg_copy(insn->dst_reg);
        }
        if (insn->dst_reg == cf_sum_) cf_valid_ = false;
        if (insn->dst_reg == cf_op1_) cf_op1_ = 255;
        if (insn->dst_reg == cf_op2_) cf_op2_ = 255;
        if (insn->dst_reg == adc_carry_reg_) adc_cf_valid_ = false;
        return true;
    }

    // NEG (SUB dst, XZR, dst preserves NZCV)
    if (op == BPF_NEG) {
        neg_reg(dst_arm, dst_arm, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }

    // MOV sign-extend (off != 0; SXTB/SXTH/SXTW preserve NZCV)
    if (op == BPF_MOV) {
        if (is_x) {
            if (is_64) {
                switch (insn->off) {
                case 8:  sxtb(dst_arm, src_arm, true); break;
                case 16: sxth(dst_arm, src_arm, true); break;
                case 32: sxtw(dst_arm, src_arm); break;
                default: return false;
                }
            } else {
                switch (insn->off) {
                case 8:  sxtb(dst_arm, src_arm, false); break;
                case 16: sxth(dst_arm, src_arm, false); break;
                default: return false;
                }
            }
        } else {
            int64_t val = insn->imm;
            if (is_64) {
                switch (insn->off) {
                case 8:  val = (int8_t)val; break;
                case 16: val = (int16_t)val; break;
                case 32: val = (int32_t)val; break;
                default: return false;
                }
                mov_imm(dst_arm, (uint64_t)val, true);
            } else {
                switch (insn->off) {
                case 8:  val = (uint32_t)(int32_t)(int8_t)val; break;
                case 16: val = (uint32_t)(int32_t)(int16_t)val; break;
                default: return false;
                }
                mov_imm(dst_arm, (uint64_t)(uint32_t)val, false);
            }
        }
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }

    // END (byte swap / zero-extend; preserves NZCV)
    if (op == BPF_END) {
        if (is_64) {
            switch (insn->imm) {
            case 16: rev16(dst_arm, dst_arm, true); and_imm(dst_arm, dst_arm, 0xFFFF, true); break;
            case 32: rev32(dst_arm, dst_arm); break;
            case 64: rev64(dst_arm, dst_arm); break;
            default: return false;
            }
        } else {
            if (!is_x && insn->imm == 64) return true;
            if (is_x) {
                switch (insn->imm) {
                case 16: rev16(dst_arm, dst_arm, false); and_imm(dst_arm, dst_arm, 0xFFFF, true); break;
                case 32: rev32(dst_arm, dst_arm); break;
                default: return false;
                }
            } else {
                switch (insn->imm) {
                case 16: and_imm(dst_arm, dst_arm, 0xFFFF, true); break;
                case 32: mov_reg(dst_arm, dst_arm, false); break;
                default: return false;
                }
            }
        }
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }

    // Peephole: skip no-op
    if (!is_x) {
        if ((insn->imm == 0 && (op == BPF_ADD || op == BPF_SUB || op == BPF_OR ||
             op == BPF_XOR || op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)) ||
            (insn->imm == 1 && (op == BPF_MUL || op == BPF_DIV))) {
            if (!is_64) {
                mov_reg(dst_arm, dst_arm, false);
                on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
            }
            return true;
        }
    }

    uint8_t mask = is_64 ? 0x3F : 0x1F;
    switch (op) {
    case BPF_ADD: {
        int8_t old_copy = copy_of_[insn->dst_reg];
        if (is_x && is_64 && prev_adc_cf && insn->src_reg == prev_adc_reg &&
            insn->dst_reg != prev_adc_reg) {
            adc_reg(dst_arm, dst_arm, 31, true);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/false);
            return true;
        }
        if (is_x) {
            adds_reg(dst_arm, dst_arm, src_arm, is_64);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/false);
            if (insn->dst_reg != insn->src_reg) {
                cf_valid_ = true;
                cf_is_sub_ = false;
                cf_sum_ = insn->dst_reg;
                cf_op1_ = (old_copy >= 0 && old_copy != insn->dst_reg) ? (uint8_t)old_copy : 255;
                cf_op2_ = insn->src_reg;
                cf_is_64_ = is_64;
            }
        } else {
            add_imm(dst_arm, dst_arm, insn->imm, is_64);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        }
        return true;
    }
    case BPF_SUB: {
        int8_t old_copy = copy_of_[insn->dst_reg];
        if (is_x) {
            subs_reg(dst_arm, dst_arm, src_arm, is_64);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/false);
            if (old_copy >= 0 && old_copy != insn->dst_reg && insn->dst_reg != insn->src_reg) {
                cf_valid_ = true;
                cf_is_sub_ = true;
                cf_sum_ = 255;
                cf_op1_ = (uint8_t)old_copy;
                cf_op2_ = insn->src_reg;
                cf_is_64_ = is_64;
            }
        } else {
            sub_imm(dst_arm, dst_arm, insn->imm, is_64);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        }
        return true;
    }
    case BPF_OR:
        is_x ? orr_reg(dst_arm, dst_arm, src_arm, is_64) : orr_imm(dst_arm, dst_arm, (uint64_t)(int64_t)insn->imm, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_AND:
        is_x ? and_reg(dst_arm, dst_arm, src_arm, is_64) : and_imm(dst_arm, dst_arm, (uint64_t)(int64_t)insn->imm, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_XOR:
        is_x ? eor_reg(dst_arm, dst_arm, src_arm, is_64) : eor_imm(dst_arm, dst_arm, (uint64_t)(int64_t)insn->imm, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_LSH:
        is_x ? lsl_reg(dst_arm, dst_arm, src_arm, is_64) : lsl_imm(dst_arm, dst_arm, (uint8_t)(insn->imm & mask), is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_RSH:
        is_x ? lsr_reg(dst_arm, dst_arm, src_arm, is_64) : lsr_imm(dst_arm, dst_arm, (uint8_t)(insn->imm & mask), is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_ARSH:
        is_x ? asr_reg(dst_arm, dst_arm, src_arm, is_64) : asr_imm(dst_arm, dst_arm, (uint8_t)(insn->imm & mask), is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_MUL:
        if (is_x) {
            mul_reg(dst_arm, dst_arm, src_arm, is_64);
        } else {
            mov_imm(X1, is_64 ? (uint64_t)(int64_t)insn->imm : (uint64_t)(uint32_t)insn->imm, is_64);
            mul_reg(dst_arm, dst_arm, X1, is_64);
        }
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    case BPF_DIV: {
        uint8_t div_reg = src_arm;
        if (!is_x) {
            if (insn->imm == 0) {
                mov_imm(dst_arm, 0, is_64);
                on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
                return true;
            }
            if (insn->off == 0 && insn->imm > 0 && (insn->imm & (insn->imm - 1)) == 0) {
                lsr_imm(dst_arm, dst_arm, (uint8_t)__builtin_ctz(insn->imm), is_64);
                on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
                return true;
            }
            mov_imm(X1, is_64 ? (uint64_t)(int64_t)insn->imm : (uint64_t)(uint32_t)insn->imm, is_64);
            div_reg = X1;
        }
        if (insn->off == 0) udiv_reg(dst_arm, dst_arm, div_reg, is_64);
        else                sdiv_reg(dst_arm, dst_arm, div_reg, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }
    case BPF_MOD: {
        uint8_t div_reg = src_arm;
        if (!is_x) {
            if (insn->imm == 0) {
                if (!is_64) {
                    mov_reg(dst_arm, dst_arm, false);
                    on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
                }
                return true;
            }
            if (insn->off == 0 && insn->imm > 0 && (insn->imm & (insn->imm - 1)) == 0) {
                and_imm(dst_arm, dst_arm, (uint64_t)(uint32_t)(insn->imm - 1), is_64);
                on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
                return true;
            }
            mov_imm(X1, is_64 ? (uint64_t)(int64_t)insn->imm : (uint64_t)(uint32_t)insn->imm, is_64);
            div_reg = X1;
        }
        if (insn->off == 0) udiv_reg(X2, dst_arm, div_reg, is_64);
        else                sdiv_reg(X2, dst_arm, div_reg, is_64);
        msub_reg(dst_arm, X2, div_reg, dst_arm, is_64);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }
    default: return false;
    }
}

// ---------------------------------------------------------------------------
// LD: load 64-bit immediate
// ---------------------------------------------------------------------------

bool AArch64Emitter::emit_ld(const bpf_insn* insn) {
    uint8_t mode = insn->code & 0xe0, sz = insn->code & 0x18;
    if (mode != BPF_IMM || sz != BPF_DW || insn->dst_reg >= 10) return false;
    uint64_t imm64 = (uint64_t)(uint32_t)(insn + 1)->imm << 32 | (uint32_t)insn->imm;
    mov_imm(BPF_REG_MAP[insn->dst_reg], imm64, true);
    on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
    return true;
}

// ---------------------------------------------------------------------------
// LDX / ST / STX
// ---------------------------------------------------------------------------

bool AArch64Emitter::emit_ldx(const bpf_insn* insn, std::vector<AbortPatchInfo>& ap, int bi) {
    uint8_t mode = insn->code & 0xe0, sf = insn->code & 0x18;
    if (mode != BPF_MEM && mode != BPF_MEMSX) return false;
    if (mode == BPF_MEMSX && sf == BPF_DW) return false;
    if (insn->dst_reg >= 10) return false;
    int as; switch (sf) { case BPF_DW: as=8; break; case BPF_W: as=4; break;
                           case BPF_H: as=2; break; case BPF_B: as=1; break; default: return false; }

    uint8_t dst = BPF_REG_MAP[insn->dst_reg];
    if (insn->src_reg == 10 && mode == BPF_MEM && (sf == BPF_DW || sf == BPF_W)) {
        if (const VSpillSlot* vs = find_v_spill(insn->off)) {
            fmov_x_from_v(dst, vs->vreg, vs->is_dw);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
            return true;
        }
    }
    if (coalesce_plan_[bi].mode != 0) {
        uint8_t base_arm = emit_coalesced_base(coalesce_plan_[bi]);
        emit_ldx_at_base(base_arm, mode, sf, dst, (int32_t)insn->off);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }

    auto ctx = begin_mem_access(BPF_REG_MAP[insn->src_reg], insn->off, as, false);
    emit_ldx_at_base(X0, mode, sf, dst, 0);
    finish_mem_access(ctx, ap, bi);
    invalidate_reg_copy(insn->dst_reg);
    return true;
}

bool AArch64Emitter::emit_st(const bpf_insn* insn, std::vector<AbortPatchInfo>& ap, int bi) {
    uint8_t mode = insn->code & 0xe0, sf = insn->code & 0x18;
    if (mode != BPF_MEM) return false;
    int as; switch (sf) { case BPF_DW: as=8; break; case BPF_W: as=4; break;
                           case BPF_H: as=2; break; case BPF_B: as=1; break; default: return false; }

    if (coalesce_plan_[bi].mode != 0) {
        uint8_t base_arm = emit_coalesced_base(coalesce_plan_[bi]);
        emit_st_at_base(base_arm, sf, insn->imm, (int32_t)insn->off);
        return true;
    }

    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, as, true);
    emit_st_at_base(X0, sf, insn->imm, 0);
    finish_mem_access(ctx, ap, bi);
    return true;
}

bool AArch64Emitter::emit_stx(const bpf_insn* insn, std::vector<AbortPatchInfo>& ap, int bi) {
    uint8_t mode = insn->code & 0xe0, sf = insn->code & 0x18;
    if (mode == BPF_ATOMIC) return emit_stx_atomic(insn, ap, bi);
    if (mode != BPF_MEM) return false;
    int as; switch (sf) { case BPF_DW: as=8; break; case BPF_W: as=4; break;
                           case BPF_H: as=2; break; case BPF_B: as=1; break; default: return false; }

    uint8_t src = BPF_REG_MAP[insn->src_reg];
    if (insn->dst_reg == 10 && (sf == BPF_DW || sf == BPF_W)) {
        if (const VSpillSlot* vs = find_v_spill(insn->off)) {
            fmov_v_from_x(vs->vreg, src, vs->is_dw);
            return true;
        }
    }
    if (coalesce_plan_[bi].mode != 0) {
        uint8_t base_arm = emit_coalesced_base(coalesce_plan_[bi]);
        emit_stx_at_base(base_arm, sf, src, (int32_t)insn->off);
        return true;
    }

    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, as, true);
    emit_stx_at_base(X0, sf, src, 0);
    finish_mem_access(ctx, ap, bi);
    return true;
}

// ---------------------------------------------------------------------------
// STX atomic: LDAXR/STLXR (LL/SC) read-modify-write
// ---------------------------------------------------------------------------

bool AArch64Emitter::emit_stx_atomic(const bpf_insn* insn,
                                       std::vector<AbortPatchInfo>& ap, int bi) {
    reset_block_state();
    uint8_t sf = insn->code & 0x18;
    if (sf != BPF_DW && sf != BPF_W) return false;
    bool is_dw = (sf == BPF_DW);
    int access_size = is_dw ? 8 : 4;

    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, access_size, true);

    // X0 = host pointer; save to X2
    mov_reg(X2, X0, true);
    // Load source value into X1
    load_bpf(insn->src_reg, X1);

    // LDAXR encoding: 32-bit = 0x885FFC00, 64-bit = 0xC85FFC00
    // STLXR encoding: 32-bit = 0x8800FC00, 64-bit = 0xC800FC00
    // Rs (status) at bits[20:16], Rn at bits[9:5], Rt at bits[4:0]
    const uint32_t ldaxr_base = is_dw ? 0xC85FFC00u : 0x885FFC00u;
    const uint32_t stlxr_base = is_dw ? 0xC800FC00u : 0x8800FC00u;

    int32_t atom_op = insn->imm;
    bool ok = true;

    // FETCH variants: ADD/OR/AND/XOR with BPF_FETCH
    if ((atom_op & BPF_FETCH) && atom_op != BPF_XCHG && atom_op != BPF_CMPXCHG) {
        uint8_t base_op = atom_op & ~BPF_FETCH;
        if (base_op != BPF_ADD && base_op != BPF_OR &&
            base_op != BPF_AND && base_op != BPF_XOR) {
            ok = false;
        } else {
            size_t loop_start = size();
            // LDAXR X0, [X2] — load current value
            emit_insn(ldaxr_base | ((uint32_t)X2 << 5) | rd(X0));
            // X3 = X0 <op> X1
            switch (base_op) {
            case BPF_ADD: add_reg(X3, X0, X1, is_dw); break;
            case BPF_OR:  orr_reg(X3, X0, X1, is_dw); break;
            case BPF_AND: and_reg(X3, X0, X1, is_dw); break;
            case BPF_XOR: eor_reg(X3, X0, X1, is_dw); break;
            }
            // STLXR W15, X3, [X2]
            emit_insn(stlxr_base | ((uint32_t)X15 << 16) | ((uint32_t)X2 << 5) | rd(X3));
            cbnz(X15, false);
            patch_branch_cond(size() - 4, loop_start);
            // FETCH: store old value (X0) to src_reg
            store_bpf(insn->src_reg, X0, true);
        }
    } else switch (atom_op) {
    case BPF_ADD:
    case BPF_OR:
    case BPF_AND:
    case BPF_XOR: {
        size_t loop_start = size();
        // LDAXR X0, [X2] — load current value
        emit_insn(ldaxr_base | ((uint32_t)X2 << 5) | rd(X0));
        // X0 = X0 <op> X1 (compute new value in-place)
        switch (atom_op) {
        case BPF_ADD: add_reg(X0, X0, X1, is_dw); break;
        case BPF_OR:  orr_reg(X0, X0, X1, is_dw); break;
        case BPF_AND: and_reg(X0, X0, X1, is_dw); break;
        case BPF_XOR: eor_reg(X0, X0, X1, is_dw); break;
        }
        // STLXR W15, X0, [X2]
        emit_insn(stlxr_base | ((uint32_t)X15 << 16) | ((uint32_t)X2 << 5) | rd(X0));
        cbnz(X15, false);
        patch_branch_cond(size() - 4, loop_start);
        break;
    }

    case BPF_XCHG: {
        size_t loop_start = size();
        // LDAXR X3, [X2] — load old value
        emit_insn(ldaxr_base | ((uint32_t)X2 << 5) | rd(X3));
        // STLXR W15, X1, [X2] — store source value
        emit_insn(stlxr_base | ((uint32_t)X15 << 16) | ((uint32_t)X2 << 5) | rd(X1));
        cbnz(X15, false);
        patch_branch_cond(size() - 4, loop_start);
        // Old value -> src_reg
        store_bpf(insn->src_reg, X3, true);
        break;
    }

    case BPF_CMPXCHG: {
        // X3 = expected value (BPF r0)
        load_bpf(0, X3);
        size_t loop_start = size();
        // LDAXR X0, [X2] — load current value
        emit_insn(ldaxr_base | ((uint32_t)X2 << 5) | rd(X0));
        // CMP X0, X3 — compare current with expected
        cmp_reg(X0, X3, is_dw);
        // B.NE skip — not equal, skip store
        b_cond(ARMCond::NE);
        size_t ne_jcc = size() - 4;
        // STLXR W15, X1, [X2] — store source
        emit_insn(stlxr_base | ((uint32_t)X15 << 16) | ((uint32_t)X2 << 5) | rd(X1));
        cbnz(X15, false);
        patch_branch_cond(size() - 4, loop_start);
        // skip:
        patch_branch_cond(ne_jcc, size());
        // Current value -> BPF r0
        store_bpf(0, X0, true);
        break;
    }

    default:
        ok = false;
        break;
    }

    finish_mem_access(ctx, ap, bi);
    return ok;
}


// ---------------------------------------------------------------------------
// Conditional jumps
// ---------------------------------------------------------------------------

bool AArch64Emitter::jmp_load_operands(const bpf_insn* insn, bool is_64, uint8_t& cc) {
    uint8_t op = insn->code & 0xf0;
    bool is_x = (insn->code & 0x08) == BPF_X;
    if (is_64 && (op == BPF_JA || op == BPF_CALL || op == BPF_EXIT)) return false;
    if (!is_64 && op == BPF_JA) return false;

    bool is_test = false;
    switch (op) {
    case BPF_JEQ:  cc = ARMCond::EQ; break;
    case BPF_JNE:  cc = ARMCond::NE; break;
    case BPF_JGT:  cc = ARMCond::HI; break;
    case BPF_JGE:  cc = ARMCond::CS; break; // unsigned >= = carry set
    case BPF_JLT:  cc = ARMCond::CC; break;
    case BPF_JLE:  cc = ARMCond::LS; break;
    case BPF_JSGT: cc = ARMCond::GT; break;
    case BPF_JSGE: cc = ARMCond::GE; break;
    case BPF_JSLT: cc = ARMCond::LT; break;
    case BPF_JSLE: cc = ARMCond::LE; break;
    case BPF_JSET: cc = ARMCond::NE; is_test = true; break;
    default: return false;
    }

    load_bpf(insn->dst_reg, X0);
    if (is_test) {
        if (is_x) { load_bpf(insn->src_reg, X1); tst_reg(X0, X1, is_64); }
        else { mov_imm(X1, (uint64_t)(uint32_t)insn->imm, is_64); tst_reg(X0, X1, is_64); }
    } else {
        if (is_x) { load_bpf(insn->src_reg, X1); cmp_reg(X0, X1, is_64); }
        else cmp_imm(X0, insn->imm, is_64);
    }
    return true;
}

bool AArch64Emitter::emit_jmp(const bpf_insn* insn, int cur, bool is_64,
                                std::vector<JumpPlaceholder>& phs) {
    invalidate_flags();
    uint8_t cc = 0;
    if (!jmp_load_operands(insn, is_64, cc)) return false;
    size_t off = emit_far_cond(cc);
    phs.push_back({off, cur + 1 + insn->off, PlaceholderKind::Unconditional});
    return true;
}

// deopt 前置:vm->pc_ = imm64(与 x86 对应;X0 为调用间 scratch)
void AArch64Emitter::emit_set_pc_imm(uint64_t gpa) {
    invalidate_flags();
    mov_imm(X0, gpa);
    str_imm(X0, X28, (int32_t)off_pc_, true);
}

// 越界条件跳转的 deopt(与 x86 emit_jmp_deopt 语义对齐):条件成立走桩(写 vm->pc_
// 后跳 flush_and_exit),不成立反转 b.cond 跳过桩顺序继续。不能无条件先写 pc_:
// 条件不成立时留下脏 pc_,后续任意退出路径都会把它当真。
// 桩体长度可变(emit_set_pc_imm 的 movz/movk 条数随立即数变化),反转 b.cond 必须
// 先发占位、桩 emit 完再 patch_branch_cond 回填——B.cond 位移相对分支指令自身,
// 手数桩内指令条数一旦与实际不符,"跳过桩"会落进桩中间(如桩尾 b),未跳转路径
// 也会带着脏 pc_ 走 deopt 出口。
bool AArch64Emitter::emit_jmp_deopt(const bpf_insn* insn, bool is_64, uint64_t target_gpa,
                                    std::vector<JumpPlaceholder>& phs) {
    invalidate_flags();
    uint8_t cc = 0;
    if (!jmp_load_operands(insn, is_64, cc)) return false;
    size_t skip = size();
    b_cond(cc ^ 1);
    emit_set_pc_imm(target_gpa);
    size_t off = size();
    b_uncond();
    phs.push_back({off, -1, PlaceholderKind::Unconditional, /*deopt=*/true});
    patch_branch_cond(skip, off + 4);
    return true;
}

void AArch64Emitter::emit_ja(const bpf_insn* insn, int cur, std::vector<JumpPlaceholder>& phs) {
    reset_block_state();
    size_t off = size(); b_uncond();
    phs.push_back({off, cur + 1 + insn->off, PlaceholderKind::Unconditional});
}
void AArch64Emitter::emit_ja32(const bpf_insn* insn, int cur, std::vector<JumpPlaceholder>& phs) {
    reset_block_state();
    size_t off = size(); b_uncond();
    phs.push_back({off, cur + 1 + insn->imm, PlaceholderKind::Unconditional});
}

// ---------------------------------------------------------------------------
// CALL / EXIT
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 虚拟浮点指令的 JIT 实现（AArch64）。
//
// scratch：X0/X1/X2（整数 caller-saved）、V0/V1（FP caller-saved）。
// 位模式搬运用 FMOV；float 也按 i64 整体搬，低 32 位有效，单精度结果用
// FMOV Wd,Sn 取低 32 位零扩展。
//
// 与 x86 的差别：AArch64 有 FCVTZU/UCVTF，uint 转换也能原生实现（x86 需
// AVX-512）。故全部 BPF_FP_* 都在此原生处理，无回退路径。
// ---------------------------------------------------------------------------
bool AArch64Emitter::emit_call_softfp(const bpf_insn* insn) {
    const uint32_t imm = (uint32_t)insn->imm;
    if (!is_inline_softfp(imm)) return false;

    bool touches_flags = (imm == BPF_FP_CMP_D || imm == BPF_FP_CMP_F ||
                          imm == BPF_FP_UNORD_D || imm == BPF_FP_UNORD_F);
    on_reg_written(0, /*preserves_flags=*/!touches_flags);

    // BPF 寄存器 -> AArch64 寄存器（与 BPF_REG_MAP 一致）。
    const uint8_t R_R0 = ARM::X9;    // 结果
    const uint8_t R_R1 = ARM::X10;   // 操作数 a
    const uint8_t R_R2 = ARM::X11;   // 操作数 b
    const uint8_t V_A = 0;           // V0
    const uint8_t V_B = 1;           // V1

    // op2 字段（[15:10] 的 6 位）：FADD=0x0A, FSUB=0x0E, FMUL=0x02, FDIV=0x06。
    // 双精度二元算术：V0 = a (op) b
    auto emit_d_binop = [&](uint8_t op2) {
        fmov_v_from_x(V_A, R_R1, true);
        fmov_v_from_x(V_B, R_R2, true);
        fp_alu(op2, V_A, V_A, V_B, true);
        fmov_x_from_v(R_R0, V_A, true);
    };
    // 单精度二元算术：位模式同样整 8 字节搬进 V0/V1，结果取低 32 位零扩展。
    auto emit_f_binop = [&](uint8_t op2) {
        fmov_v_from_x(V_A, R_R1, true);
        fmov_v_from_x(V_B, R_R2, true);
        fp_alu(op2, V_A, V_A, V_B, false);
        fmov_x_from_v(R_R0, V_A, false);   // FMOV W9, S0：32 位，高位清零
    };

    // 比较：GCC 软浮点 ABI 返回 int 三态（<0/=0/>0）。完全无分支：
    //   FCMP a,b 设 NZCV：a<b -> LT；a==b -> EQ；a>b -> GT；无序(NaN) -> CV=01。
    //   序列：先默认 0，再 CSET GT 覆盖成 1（a>b），最后 CSEL LT 用 -1 覆盖（a<b）。
    //   注：三态 CMP 的 NaN 返回值不再单独决定比较谓词——NaN 信息由独立的
    //   UNORD（emit_unord）携带，BpfSoftFp pass 用 CMP+UNORD 还原每个谓词，
    //   故 AArch64（NaN->-1）与 x86（NaN->0）的差异已无影响。
    //     FCMP NZCV 真值：a<b -> N=1,C=0,V=0；a==b -> N=0,Z=1,C=1；
    //                      a>b -> N=0,C=1,V=0；无序 -> N=0,Z=0,C=1,V=1
    auto emit_cmp = [&](bool is_double) {
        fmov_v_from_x(V_A, R_R1, true);
        fmov_v_from_x(V_B, R_R2, true);
        fcmp(V_A, V_B, is_double);
        mov_imm(R_R0, 0, false);                 // W9 = 0（默认：相等）
        cset(R_R0, ARMCond::GT);                 // a>b -> W9 = 1
        mov_imm(X0, (uint64_t)(int64_t)-1, true);// X0 = -1
        csel(R_R0, X0, R_R0, ARMCond::LT, true); // a<b -> X9 = -1，否则保持
    };
    // 无序判定（__unordXX2）：任一操作数为 NaN -> r0=1，否则 r0=0。
    // FCMP 在无序（NaN）时置 V=1，VS 条件恰好成立——一行 CSET VS 即得结果。
    auto emit_unord = [&](bool is_double) {
        fmov_v_from_x(V_A, R_R1, true);
        fmov_v_from_x(V_B, R_R2, true);
        fcmp(V_A, V_B, is_double);
        cset(R_R0, ARMCond::VS);                 // VS=1(无序) -> W9 = 1
    };

    switch (imm) {
    // —— 双精度算术 ——
    case BPF_FP_ADD_D: emit_d_binop(0x0A); return true;
    case BPF_FP_SUB_D: emit_d_binop(0x0E); return true;
    case BPF_FP_MUL_D: emit_d_binop(0x02); return true;
    case BPF_FP_DIV_D: emit_d_binop(0x06); return true;

    // —— 单精度算术 ——
    case BPF_FP_ADD_F: emit_f_binop(0x0A); return true;
    case BPF_FP_SUB_F: emit_f_binop(0x0E); return true;
    case BPF_FP_MUL_F: emit_f_binop(0x02); return true;
    case BPF_FP_DIV_F: emit_f_binop(0x06); return true;

    // —— 取负（FNEG 翻转符号位，比 x86 的 xorps 更直接）——
    case BPF_FP_NEG_D:
        fmov_v_from_x(V_A, R_R1, true);
        fp_neg(V_A, V_A, true);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_NEG_F:
        fmov_v_from_x(V_A, R_R1, true);
        fp_neg(V_A, V_A, false);
        fmov_x_from_v(R_R0, V_A, false);
        return true;

    // —— 平方根 ——
    case BPF_FP_SQRT_D:
        fmov_v_from_x(V_A, R_R1, true);
        fp_sqrt(V_A, V_A, true);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_SQRT_F:
        fmov_v_from_x(V_A, R_R1, true);
        fp_sqrt(V_A, V_A, false);
        fmov_x_from_v(R_R0, V_A, false);
        return true;

    // —— 绝对值（FABS：原生清符号位）——
    case BPF_FP_FABS_D:
        fmov_v_from_x(V_A, R_R1, true);
        fp_abs(V_A, V_A, true);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_FABS_F:
        fmov_v_from_x(V_A, R_R1, true);
        fp_abs(V_A, V_A, false);
        fmov_x_from_v(R_R0, V_A, false);
        return true;

    // —— copysign(x, y)：取 y 的符号位并到 x 上。
    //   走 GPR 位运算（避开 FP 条件取负的复杂度）：
    //   (x & 0x7FFF...F) | (y & 0x8000...0)。R_R1=x, R_R2=y。
    //   double: 64 位掩码；float: 32 位掩码（高位同形态，32 位操作即正确）。 ——
    case BPF_FP_COPYSIGN_D: {
        // X0 = x & mag_mask（清符号位）
        mov_imm(X0, 0x7FFFFFFFFFFFFFFFULL, true);
        and_reg(X0, R_R1, X0, true);
        // X1 = y & sign_mask（仅符号位）
        mov_imm(X1, 0x8000000000000000ULL, true);
        and_reg(X1, R_R2, X1, true);
        orr_reg(R_R0, X0, X1, true);
        return true;
    }
    case BPF_FP_COPYSIGN_F: {
        // 32 位操作：mag_mask=0x7FFFFFFF, sign_mask=0x80000000。
        mov_imm(X0, 0x7FFFFFFFu, false);
        and_reg(X0, R_R1, X0, false);
        mov_imm(X1, 0x80000000u, false);
        and_reg(X1, R_R2, X1, false);
        orr_reg(R_R0, X0, X1, false);   // 32 位写零扩展进 X9
        return true;
    }

    // —— double -> 有符号整型（FCVTZS 向 0 截断）——
    case BPF_FP_D2SI:   // -> int32
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzs(R_R0, V_A, true, false);   // 32 位结果，W 写零扩展进 X9
        return true;
    case BPF_FP_D2DI:   // -> int64
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzs(R_R0, V_A, true, true);
        return true;
    // —— float -> 有符号整型 ——
    case BPF_FP_F2SI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzs(R_R0, V_A, false, false);
        return true;
    case BPF_FP_F2DI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzs(R_R0, V_A, false, true);
        return true;
    // —— double/float -> 无符号整型（FCVTZU；x86 无此能力）——
    case BPF_FP_D2USI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzu(R_R0, V_A, true, false);
        return true;
    case BPF_FP_D2UDI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzu(R_R0, V_A, true, true);
        return true;
    case BPF_FP_F2USI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzu(R_R0, V_A, false, false);
        return true;
    case BPF_FP_F2UDI:
        fmov_v_from_x(V_A, R_R1, true);
        fcvtzu(R_R0, V_A, false, true);
        return true;

    // —— 有符号整型 -> double ——
    case BPF_FP_DI2D:   // int64 -> double
        scvtf(V_A, R_R1, true, true);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_SI2D:   // int32 -> double（源按 W 解释，SCVTF 用 32 位源）
        scvtf(V_A, R_R1, true, false);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    // —— 有符号整型 -> float ——
    case BPF_FP_DI2F:
        scvtf(V_A, R_R1, false, true);
        fmov_x_from_v(R_R0, V_A, false);
        return true;
    case BPF_FP_SI2F:
        scvtf(V_A, R_R1, false, false);
        fmov_x_from_v(R_R0, V_A, false);
        return true;
    // —— 无符号整型 -> double（UCVTF）——
    case BPF_FP_UDI2D:
        ucvtf(V_A, R_R1, true, true);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_USI2D:
        ucvtf(V_A, R_R1, true, false);
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    // —— 无符号整型 -> float ——
    case BPF_FP_UDI2F:
        ucvtf(V_A, R_R1, false, true);
        fmov_x_from_v(R_R0, V_A, false);
        return true;
    case BPF_FP_USI2F:
        ucvtf(V_A, R_R1, false, false);
        fmov_x_from_v(R_R0, V_A, false);
        return true;

    // —— 单/双精度互转 ——
    case BPF_FP_EXTEND:  // float -> double
        fmov_v_from_x(V_A, R_R1, true);   // 8 字节搬进 V0（低 32 位是 float）
        fp_cvt_sd(V_A, V_A, true);        // S->D 扩展
        fmov_x_from_v(R_R0, V_A, true);
        return true;
    case BPF_FP_TRUNC:   // double -> float
        fmov_v_from_x(V_A, R_R1, true);
        fp_cvt_sd(V_A, V_A, false);       // D->S 截断
        fmov_x_from_v(R_R0, V_A, false);  // 取低 32 位零扩展
        return true;

    // —— 比较 ——
    case BPF_FP_CMP_D: emit_cmp(true);  return true;
    case BPF_FP_CMP_F: emit_cmp(false); return true;

    // —— 无序判定 ——
    case BPF_FP_UNORD_D: emit_unord(true);  return true;
    case BPF_FP_UNORD_F: emit_unord(false); return true;

    // 整数宽乘取高半：r0 = (a*b)>>64。aarch64 原生 UMULH 一条指令。
    case BPF_FP_UMULH:
        umulh_reg(R_R0, R_R1, R_R2);       // X9 = (X10 * X11) >> 64
        return true;

    default:
        return false;
    }
}

void AArch64Emitter::emit_call_syscall(const bpf_insn* insn, int cur, uint64_t entry_gpa) {
    reset_block_state();
    flush_to_vm();
    // Save pc (guest address)。用 X2 作写 pc 的临时：X0 留作 helper 第一参数，且
    // str_imm 的 fallback 会 clobber X1。X2 虽是参数寄存器，但这些 helper 最多
    // 2 参（X0/X1），且写 pc 在设参数之前，无冲突。
    mov_imm(X2, entry_gpa + (uint64_t)cur * sizeof(bpf_insn), true);
    str_imm(X2, X28, (int32_t)off_pc_, true);
    // Call helper_do_syscall(vm*, call_id)
    mov_reg(X0, X28, true);
    mov_imm(X1, (uint64_t)(uint32_t)insn->imm, true);
    call_helper(helpers_->do_syscall);
    // Check return (w0 != 0 means ok)
    patch_branch_uncond(emit_far_czero(X0, false, /*taken_when_zero=*/true), vm_exit_offset);
    reload_from_vm();
    emit_invalidate_seg_caches();
}

// FP 虚拟指令（src_reg=2）的 JIT 回退路径：emit_call_softfp 无法原生 lower 时
// 走此路径。结构同 emit_call_syscall，但调 helper_do_softfp（只读 r1/r2、写 r0，
// 不会 VM exit），故无需检查返回值。
void AArch64Emitter::emit_call_softfp_slow(const bpf_insn* insn, int cur, uint64_t entry_gpa) {
    reset_block_state();
    flush_to_vm();
    // Save pc：用 X2 作写 pc 的临时（同 emit_call_syscall 的理由）。
    mov_imm(X2, entry_gpa + (uint64_t)cur * sizeof(bpf_insn), true);
    str_imm(X2, X28, (int32_t)off_pc_, true);
    // Call helper_do_softfp(vm*, call_id)
    mov_reg(X0, X28, true);
    mov_imm(X1, (uint64_t)(uint32_t)insn->imm, true);
    call_helper(helpers_->do_softfp);
    reload_from_vm();
    emit_invalidate_seg_caches();
}

// ---------------------------------------------------------------------------
// CALL BPF-to-BPF (src_reg==1)
//
// fast path（flags==0、callee 已缓存）零 C 调用、零 flush/reload：
//   flags-check -> 内联 push_frame -> inline cache -> 命中 blr X16 进 entry_fast
//   -> callee 经 vm_exit ret 回 .cont（只 reload r10 + flag-check + pc-check）。
//   r0=X9（vm_exit 不 ldp X9）、r6-r9/X28（callee-saved 由 ldp 还原）；r1-r5 是
//   caller-saved，物理连续性直接携带 callee 终值（EXIT 亦写回 vm->reg[]，两边一致），故无 reload。
//   inline cache 槽用 ldr Xn,[pc,#8] + b .+12 跳过 8 字节内联数据（aarch64 不能像 x86 用
//   mov reg,imm64 占位：ldr-literal 后 PC 会落入数据，须 b 跳过）。
//
// .slow_resolve（cache miss）：spill r0-r5 护参 -> helper_resolve_and_cache（查 callee、
//   命中填槽）-> restore -> blr X16。
// .not_compiled：未编译 -> flush + vm_exit 回 step() 编译 callee。
// .slow：flags!=0 -> helper_call_bpf（push_frame+设 pc）-> vm_exit。
// .overflow：栈溢出 -> VM_KILLED（LDAXR/STLXR 原子 or）-> vm_exit。
// ---------------------------------------------------------------------------

size_t AArch64Emitter::emit_call_flags_check() {
    ldr_imm(X0, X28, (int32_t)off_flags_, false);  // W0 = flags (32-bit load)
    size_t flags_cbnz = size(); cbnz(X0, false);   // CBNZ W0, .slow
    return flags_cbnz;
}

AArch64Emitter::PushFrameJumps AArch64Emitter::emit_push_frame_inline(
    const FrameSrc& src, uint64_t ret_gpa) {
    // 仅用 X0/X1/X2/X15 scratch，不碰 r0-r5(X9-X14)/r6-r9(X19-X22)/r10(X23)。
    // 主栈非 CoW 快路径单次校验 cur_frame 与 frame_base 均落在 [STACK_BASE, STACK_BASE+STACK_SIZE)。
    mov_imm(X2, STACK_BASE, true);
    sub_reg(X1, X23, X2, true);
    ldr_imm(X2, X28, (int32_t)off_stack_limit_w_, true);
    cmp_reg(X1, X2, true);
    size_t slow_cs = size();
    b_cond(ARMCond::CS);                         // B.hs .slow

    ldr_imm(X1, X28, (int32_t)off_stack_host_delta_, true);
    add_reg(X0, X23, X1, true);                  // X0 = cur_frame_host

    ldr_imm(X1, X0, 0, true);                    // X1 = cur_frame[0]
    ubfx(X15, X1, FRAME_ALLOCA_SHIFT, 24, true); // X15 = alloca_len
    ubfx(X1, X1, 0, 24, true);                   // X1 = stack_size
    add_reg(X1, X1, X15, true);                  // X1 = caller_total_len
    add_imm(X1, X1, 64, true);                   // X1 = caller_total_len + 64
    sub_reg(X15, X23, X1, true);                 // X15 = frame_base = r10 - (total_len + 64)
    mov_imm(X2, STACK_BASE, true);
    cmp_reg(X15, X2, true);
    size_t overflow_cc = size();
    b_cond(ARMCond::CC);                         // B.cc .overflow
    sub_reg(X0, X0, X1, true);                   // X0 = frame_base_host

    if (src.from_slot) {
        ldr_literal_at(X1, src.lit_off);
        ldr_imm(X2, X1, 16, true);
        str_imm(X2, X0, 0, true);
    } else {
        mov_imm(X1, src.imm, true);
        str_imm(X1, X0, 0, true);
    }
    str_imm(X23, X0, 8, true);
    mov_imm(X1, ret_gpa, true);
    str_imm(X1, X0, 16, true);
    str_imm(X19, X0, 24, true);
    str_imm(X20, X0, 32, true);
    str_imm(X21, X0, 40, true);
    str_imm(X22, X0, 48, true);
    mov_reg(X23, X15, true);
    return {slow_cs, overflow_cc};
}

void AArch64Emitter::emit_call_overflow_stub(size_t overflow_b) {
    // .overflow：栈溢出 -> 原子 or VM_KILLED -> vm_exit
    size_t overflow = size();
    patch_branch_cond(overflow_b, overflow);
    mov_imm(X0, (uint64_t)vm::VM_KILLED, false);   // W0 = VM_KILLED(4)
    add_imm(X1, X28, (int64_t)off_flags_, true);   // X1 = &flags
    size_t ov_loop = size();
    emit_insn(0x885FFC00u | ((uint32_t)X1 << 5) | rd(X2));   // LDAXR W2, [X1]
    orr_reg(X2, X2, X0, false);                               // ORR W2, W2, W0
    emit_insn(0x8800FC00u | ((uint32_t)X15 << 16) | ((uint32_t)X1 << 5) | rd(X2)); // STLXR W15, W2, [X1]
    cbnz(X15, false);
    patch_branch_cond(size() - 4, ov_loop);
    size_t ov_b = size(); b_uncond();
    patch_branch_uncond(ov_b, vm_exit_offset);
}

void AArch64Emitter::emit_call_cont_tail(uint64_t ret_gpa, std::initializer_list<size_t> cont_jmps) {
    // .cont：callee 经 vm_exit_fast 返回（X16=ret_addr, X17=old_sp, X9=r0, r6..r9 已 ldp）。
    size_t cont_target = size();
    for (size_t jmp : cont_jmps) patch_branch_uncond(jmp, cont_target);
    mov_imm(X2, ret_gpa, true);
    cmp_reg(X16, X2, true);
    size_t mismatch_jump = emit_far_cond(ARMCond::NE);
    ldr_imm(X2, X28, (int32_t)off_flags_, false);
    size_t flags_jump = emit_far_czero(X2, false, /*taken_when_zero=*/false);
    cold_cont_stubs_.push_back({mismatch_jump, flags_jump});
    mov_reg(X23, X17, true);
    emit_invalidate_seg_caches();
}

void AArch64Emitter::emit_call_bpf(uint64_t ret_gpa, uint64_t callee_gpa, uint64_t callee_frame,
                                  std::vector<AbortPatchInfo>& abort_patches, int bpf_index,
                                  std::vector<size_t>& call_cache_offs) {
    (void)callee_gpa; (void)abort_patches; (void)bpf_index;
    reset_block_state();
    // -  调用点 safepoint：flags!=0 走 .slow。entry_fast 信任 aarch64 寄存器（见
    //    entry_fast 注释），故 fast path 无 flush。
    size_t flags_cbnz = emit_call_flags_check();

    // -  内联 push_frame（主栈快路径未命中转 .slow）
    auto pf = emit_push_frame_inline(FrameSrc{false, callee_frame, 0}, ret_gpa);

    // -  inline cache：ldr X0,[pc,#8] 取内联数据(slot_addr)；b .+12 跳过 8 字节数据；
    //    ldr X0,[X0] 取缓存 target；cbz -> .slow_resolve。数据由 compile() patch 成 &call_cache[idx]。
    emit_insn(0x58000040u);               // ldr X0, [pc, #8]   (LDR literal, imm19=2 -> +8)
    emit_insn(0x14000003u);               // b .+12            (跳过 8 字节数据)
    size_t slot_data_off = size();
    emit64(0);                            // 8 字节 slot_addr 占位
    call_cache_offs.push_back(slot_data_off);
    ldr_imm(X0, X0, 0, true);             // ldr X0, [X0]  (cached target)
    size_t cache_cbz = size(); cbz(X0, true);  // CBZ X0, .slow_resolve

    // -  cache 命中：blr X16 进 entry_fast。X28 已是 vm*，无需 mov X0,X28。
    mov_reg(X16, X0, true);               // X16 = callee entry_fast
    blr(X16);
    size_t after_call_b = size(); b_uncond();   // -> .cont

    // -  .slow_resolve（cache miss）：spill r0-r5 护参 -> helper_resolve_and_cache 填槽 -> restore -> blr
    size_t slow_resolve = size();
    patch_branch_cond(cache_cbz, slow_resolve);
    spill_caller_saved();
    mov_reg(X0, X28, true);               // X0 = vm*（helper 入参）
    mov_imm(X1, callee_gpa, true);        // X1 = callee_gpa
    ldr_literal_at(X2, slot_data_off);    // X2 = &call_cache[idx]（重取快路径字面量）
    call_helper(helpers_->resolve_and_cache);
    restore_caller_saved();
    size_t nc_cbz = size(); cbz(X0, true);  // CBZ X0, .not_compiled
    mov_reg(X16, X0, true);
    blr(X16);
    size_t sr_b = size(); b_uncond();          // -> .cont

    // -  .not_compiled：未编译。step 经正常入口从 vm->reg[] load r0-r9，故须 flush（r10 已写）。
    size_t not_compiled = size();
    patch_branch_cond(nc_cbz, not_compiled);
    flush_to_vm();
    size_t nc_b = size(); b_uncond();
    patch_branch_uncond(nc_b, vm_exit_offset);

    // -  .slow：flags!=0 或栈快路径未命中 -> helper_call_bpf（push_frame+设 pc）-> vm_exit
    size_t slow = size();
    patch_branch_cond(flags_cbnz, slow);
    patch_branch_cond(pf.slow_cs, slow);
    flush_to_vm();
    mov_reg(X0, X28, true);
    mov_imm(X1, ret_gpa, true);
    mov_imm(X2, callee_gpa, true);
    call_helper(helpers_->call_bpf);
    size_t slow_b = size(); b_uncond();
    patch_branch_uncond(slow_b, vm_exit_offset);

    emit_call_overflow_stub(pf.overflow_cc);
    emit_call_cont_tail(ret_gpa, {after_call_b, sr_b});
}

void AArch64Emitter::emit_call_indirect(const bpf_insn* insn, uint64_t ret_gpa,
                                         std::vector<AbortPatchInfo>& abort_patches,
                                         int bpf_index, std::vector<size_t>& ic_cache_offs) {
    (void)abort_patches; (void)bpf_index;
    reset_block_state();
    // -  调用点 safepoint：flags!=0 走 .slow
    size_t flags_cbnz = emit_call_flags_check();

    // -  IC 检查：X0 = target（BPF dst 寄存器）；X1 = 槽地址（字面量占位，compile()
    //    patch 成 &ic_slots[idx]）。未命中转 .slow_resolve 在 JIT 内解析。
    load_bpf(insn->dst_reg, X0);
    emit_insn(0x58000041u);               // ldr X1, [pc, #8]   (slot_addr)
    emit_insn(0x14000003u);               // b .+12             (跳过 8 字节数据)
    size_t slot_data_off = size();
    emit64(0);                            // 8 字节 slot_addr 占位
    ic_cache_offs.push_back(slot_data_off);
    ldr_imm(X2, X1, 0, true);             // X2 = tag
    cmp_reg(X2, X0, true);
    size_t miss_b = size(); b_cond(ARMCond::NE);  // B.NE .slow_resolve
    ldr_imm(X2, X1, 8, true);
    size_t entry_cbz = size(); cbz(X2, true);     // CBZ slot->entry, .slow（冷槽哨兵相撞）

    // -  .fast_push：内联 push_frame（frame[0] 的 callee_frame 从 IC 槽取）+ blr entry_fast
    size_t fast_push = size();
    auto pf = emit_push_frame_inline(FrameSrc{true, 0, slot_data_off}, ret_gpa);

    // -  cache 命中：blr X16 进 entry_fast。X28 已是 vm*，无需 mov X0,X28。
    ldr_literal_at(X16, slot_data_off);           // X16 = slot
    ldr_imm(X16, X16, 8, true);                   // X16 = slot->entry（callee entry_fast）
    blr(X16);
    size_t after_call_b = size(); b_uncond();     // -> .cont

    // -  .slow_resolve（IC miss）：spill r0-r5 -> 查已编译 callee 填槽 -> restore。
    //    已编译跳回 .fast_push 在 JIT 内完成调用；未编译/非法目标落入 .slow。
    size_t slow_resolve = size();
    patch_branch_cond(miss_b, slow_resolve);
    spill_caller_saved();
    // spill_caller_saved 只保存 X9-X14，不改动 X0(target)、X1(slot)、X28(vm*)。
    mov_reg(X2, X1, true);                        // X2 = &ic_slots[idx]
    mov_reg(X1, X0, true);                        // X1 = target
    mov_reg(X0, X28, true);                       // X0 = vm*
    call_helper(helpers_->resolve_indirect_ic);
    restore_caller_saved();
    size_t sr_hit_cbnz = size(); cbnz(X0, true);  // CBNZ X0, .fast_push
    patch_branch_cond(sr_hit_cbnz, fast_push);

    // -  .slow：flags!=0 / 冷槽哨兵相撞 / 未编译或非法目标 / 栈快路径未命中。flush + target 重读 + helper -> vm_exit
    size_t slow = size();
    patch_branch_cond(flags_cbnz, slow);
    patch_branch_cond(entry_cbz, slow);
    patch_branch_cond(pf.slow_cs, slow);
    flush_to_vm();
    ldr_imm(X2, X28, (int32_t)(off_reg_ + insn->dst_reg * 8), true);  // X2 = target
    mov_reg(X0, X28, true);                       // X0 = vm*
    mov_imm(X1, ret_gpa, true);                   // X1 = ret_gpa
    call_helper(helpers_->call_indirect);
    size_t slow_b = size(); b_uncond();
    patch_branch_uncond(slow_b, vm_exit_offset);

    emit_call_overflow_stub(pf.overflow_cc);
    emit_call_cont_tail(ret_gpa, {after_call_b});
}

void AArch64Emitter::emit_exit(std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    reset_block_state();
    // -  内联 pop_frame：读 frame[0..6]（56B）。entry_fast 入口走零 vm->reg[] 写回快返。
    auto ctx = begin_mem_access(X23, 0, 56, /*is_write=*/false);  // X0 = frame host
    ldr_imm(X1, X0, 0x10, true);           // X1 = ret_addr (frame[2])
    finish_mem_access(ctx, abort_patches, bpf_index);

    // -  栈底检查：ret_addr==0 -> 哨兵帧（程序退出），置 VM_EXITED。
    cbz(X1, true);                         // CBZ X1, .stack_bottom
    size_t stack_bottom_jcc = size() - 4;

    // -  信号帧（bit48/49）转 helper_pop_frame
    ldr_imm(X15, X0, 0, true);
    lsr_imm(X15, X15, 48, true);
    size_t sig_jnz = size();
    cbnz(X15, true);

    // -  快返分支（entry_fast 调用）：免写回 vm->reg[] 与重读 frame[3..6]
    ldr_imm(X2, SP, kFastEntryFlagOff, false);
    size_t slow_exit_je = size();
    cbz(X2, false);
    mov_reg(X16, X1, true);                // X16 = ret_addr (!= 0)
    ldr_imm(X17, X0, 0x08, true);          // X17 = old_sp
    size_t fast_ret_b = size(); b_uncond();
    patch_branch_uncond(fast_ret_b, vm_exit_fast_offset_);

    // -  .slow_exit：正常入口（vm::step 调用）退回时完整写回 vm->pc_ 和 vm->reg[0..10]。
    patch_branch_cond(slow_exit_je, size());
    str_imm(X1, X28, (int32_t)off_pc_, true);              // vm->pc_ = ret_addr
    str_imm(X9, X28, (int32_t)(off_reg_ + 0 * 8), true);   // vm->reg[0] = r0
    for (int i = 1; i <= 5; i++) str_imm(BPF_REG_MAP[i], X28, (int32_t)(off_reg_ + i * 8), true);
    ldr_imm(X2, X0, 0x08, true); str_imm(X2, X28, (int32_t)(off_reg_ + 10 * 8), true); // old_sp
    ldr_imm(X2, X0, 0x18, true); str_imm(X2, X28, (int32_t)(off_reg_ + 6 * 8), true);  // r6
    ldr_imm(X2, X0, 0x20, true); str_imm(X2, X28, (int32_t)(off_reg_ + 7 * 8), true);  // r7
    ldr_imm(X2, X0, 0x28, true); str_imm(X2, X28, (int32_t)(off_reg_ + 8 * 8), true);  // r8
    ldr_imm(X2, X0, 0x30, true); str_imm(X2, X28, (int32_t)(off_reg_ + 9 * 8), true);  // r9
    size_t exit_jmp = size(); b_uncond();
    patch_branch_uncond(exit_jmp, vm_exit_offset);

    // -  .signal_pop
    patch_branch_cond(sig_jnz, size());
    str_imm(X23, X28, (int32_t)(off_reg_ + 10 * 8), true);
    mov_reg(X0, X28, true);
    call_helper(helpers_->pop_frame);
    str_imm(X0, X28, (int32_t)off_pc_, true);
    size_t sig_jmp = size(); b_uncond();
    patch_branch_uncond(sig_jmp, vm_exit_offset);

    // -  .stack_bottom：flush 全部寄存器 + 原子 or VM_EXITED + vm_exit
    patch_branch_cond(stack_bottom_jcc, size());
    flush_to_vm();
    mov_imm(X0, (uint64_t)vm::VM_EXITED, false);            // W0 = VM_EXITED(1)
    add_imm(X1, X28, (int64_t)off_flags_, true);
    size_t atomic_loop = size();
    emit_insn(0x885FFC00u | ((uint32_t)X1 << 5) | rd(X2));   // LDAXR W2, [X1]
    orr_reg(X2, X2, X0, false);                               // ORR W2, W2, W0
    emit_insn(0x8800FC00u | ((uint32_t)X15 << 16) | ((uint32_t)X1 << 5) | rd(X2)); // STLXR W15, W2, [X1]
    cbnz(X15, false);
    patch_branch_cond(size() - 4, atomic_loop);
    size_t bottom_jmp = size(); b_uncond();
    patch_branch_uncond(bottom_jmp, vm_exit_offset);
}

// ---------------------------------------------------------------------------
// Prologue
// Entry: X0 = vm*
// ---------------------------------------------------------------------------

size_t AArch64Emitter::emit_prologue() {
    // Save callee-saved: X19-X23, X28, X29, X30 (8 regs = 64 bytes)
    add_imm(SP, SP, -64, true);
    stp(X19, X20, SP, 0, true);
    stp(X21, X22, SP, 16, true);
    stp(X23, X28, SP, 32, true);
    stp(FP, LR, SP, 48, true);
    add_imm(SP, SP, -frame_bytes_, true);
    str_imm(31, SP, kFastEntryFlagOff, false); // is_fast_entry = 0

    // X28 = vm*
    mov_reg(X28, X0, true);

    // Load all 11 BPF registers from vm->reg[]
    for (int i = 0; i < 11; i++)
        ldr_imm(BPF_REG_MAP[i], X28, (int32_t)(off_reg_ + i * 8), true);

    // B .entry (placeholder)
    size_t entry_jmp = size(); b_uncond();

    // .vm_exit: X16=0（非快返哨兵），落入 .vm_exit_fast 恢复 callee-saved 并返回
    vm_exit_offset = size();
    mov_imm(X16, 0, true);
    vm_exit_fast_offset_ = size();
    add_imm(SP, SP, frame_bytes_, true);
    ldp(X19, X20, SP, 0, true);
    ldp(X21, X22, SP, 16, true);
    ldp(X23, X28, SP, 32, true);
    ldp(FP, LR, SP, 48, true);
    add_imm(SP, SP, 64, true);
    ret();

    // .flush_and_exit: flush V spills -> write all 11 BPF regs -> B .vm_exit
    size_t flush_and_exit_offset = size();
    flush_and_exit_offset_ = flush_and_exit_offset;
    emit_flush_v_spills();
    raw_flush_and_exit_offset_ = size();
    for (int i = 0; i < 11; i++)
        str_imm(BPF_REG_MAP[i], X28, (int32_t)(off_reg_ + i * 8), true);
    size_t jmp_off = size(); b_uncond();
    patch_branch_uncond(jmp_off, vm_exit_offset);

    // .entry_fast: 跨函数直跳第二入口（caller 用 blr 进入）。
    entry_fast_offset = size();
    add_imm(SP, SP, -64, true);
    stp(X19, X20, SP, 0, true);
    stp(X21, X22, SP, 16, true);
    stp(X23, X28, SP, 32, true);
    stp(FP, LR, SP, 48, true);
    add_imm(SP, SP, -frame_bytes_, true);
    mov_imm(X0, 1, false);
    str_imm(X0, SP, kFastEntryFlagOff, false); // is_fast_entry = 1
    size_t fast_jmp = size(); b_uncond();

    // .entry: safepoint
    patch_branch_uncond(entry_jmp, size());
    flush_to_vm();
    mov_reg(X0, X28, true);
    call_helper(helpers_->safepoint);
    // helper returns 0=ok, non-zero=exit. CBNZ W0 -> vm_exit
    cbnz(X0, false);
    patch_branch_cond(size() - 4, vm_exit_offset);
    reload_caller_saved();

    // 第一条 BPF 指令从这里开始。entry_fast 直接到此。
    patch_branch_uncond(fast_jmp, size());

    return flush_and_exit_offset;
}

// ---------------------------------------------------------------------------
// Safepoint (at loop back-edge targets)
// ---------------------------------------------------------------------------

void AArch64Emitter::emit_safepoint(uint32_t loop_body_size, uint64_t insn_gpa) {
    reset_block_state();
    if (insn_count_enabled_) {
        ldr_imm(X0, X28, (int32_t)off_insn_count_, true);
        add_imm(X0, X0, (int64_t)loop_body_size, true);
        str_imm(X0, X28, (int32_t)off_insn_count_, true);

        if (budget_enabled_) {
            ldr_imm(X1, X28, (int32_t)off_insn_limit_, true);
            cmp_reg(X0, X1, true);
            size_t budget_ok_b = size();
            b_cond(ARMCond::CC);

            add_imm(X2, X28, (int64_t)off_flags_, true);
            const uint32_t ldaxr_w = 0x885FFC00u;
            const uint32_t stlxr_w = 0x8800FC00u;
            size_t retry = size();
            emit_insn(ldaxr_w | ((uint32_t)X2 << 5) | rd(X0));
            mov_imm(X15, vm::VM_BUDGET_EXCEEDED, false);
            orr_reg(X0, X0, X15, false);
            emit_insn(stlxr_w | ((uint32_t)X1 << 16) | ((uint32_t)X2 << 5) | rd(X0));
            cbnz(X1, false);
            patch_branch_cond(size() - 4, retry);
            size_t budget_exit = size();
            b_uncond();
            patch_branch_uncond(budget_exit, vm_exit_offset);

            patch_branch_cond(budget_ok_b, size());
        }
    }

    ldr_imm(X0, X28, (int32_t)off_flags_, false);
    size_t flags_jump = emit_far_czero(X0, false, /*taken_when_zero=*/false);
    cold_safepoint_stubs_.push_back({flags_jump, size(), insn_gpa});
}

// ---------------------------------------------------------------------------
// Peephole fusion: branchless select (carry idioms & CSEL) & adc carry chain
// ---------------------------------------------------------------------------

int AArch64Emitter::try_emit_peephole(const bpf_insn* entry_pc, int idx, int num_insns,
                                      std::vector<JumpPlaceholder>& placeholders) {
    auto is_orig_target = [&](int i) -> bool { return orig_in_[i] > 0; };
    auto emit_mov_val = [&](uint8_t target_arm, const bpf_insn& mov_ins) {
        bool is_64 = (mov_ins.code & 0x07) == BPF_ALU64;
        bool is_x  = (mov_ins.code & 0x08) == BPF_X;
        if (is_x) {
            uint8_t src_arm = BPF_REG_MAP[mov_ins.src_reg];
            if (!is_64) mov_reg(target_arm, src_arm, false);
            else if (target_arm != src_arm) mov_reg(target_arm, src_arm, true);
        } else {
            uint64_t v = is_64 ? (uint64_t)(int64_t)mov_ins.imm : (uint64_t)(uint32_t)mov_ins.imm;
            mov_imm(target_arm, v, is_64);
        }
    };

    // Carry-chain adc fusion (2 insns): after CSET carry into adc_carry_reg_,
    // fuse `add64 rAcc, rOther; add64 rAcc, adc_carry_reg_` -> single `adc rAcc, rAcc, rOther`.
    if (adc_cf_valid_ && idx + 1 < num_insns && !is_orig_target(idx + 1)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        if (i0.code == (BPF_ALU64 | BPF_ADD | BPF_X) &&
            i1.code == (BPF_ALU64 | BPF_ADD | BPF_X) &&
            i0.dst_reg == i1.dst_reg && i0.dst_reg < 10 &&
            i0.dst_reg != adc_carry_reg_ && i0.src_reg != adc_carry_reg_ &&
            i1.src_reg == adc_carry_reg_) {
            uint8_t dst_arm = BPF_REG_MAP[i0.dst_reg];
            uint8_t src_arm = BPF_REG_MAP[i0.src_reg];
            adc_reg(dst_arm, dst_arm, src_arm, true);
            on_reg_written(i0.dst_reg, /*preserves_flags=*/false);
            return 2;
        }
    }

    // 3-insn select fusion: mov rd, v1; jcc a, b, +1; mov rd, v2 -> cset / csel
    if (idx + 2 < num_insns && !is_orig_target(idx + 1) && !is_orig_target(idx + 2)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        const bpf_insn& i2 = entry_pc[idx + 2];
        if (is_simple_mov(i0) && is_cond_jmp_skip1(i1) && is_simple_mov(i2) &&
            i0.dst_reg == i2.dst_reg) {
            uint8_t rd = i0.dst_reg;
            bool jcc_is_x  = (i1.code & 0x08) == BPF_X;
            bool jcc_is_64 = (i1.code & 0x07) == BPF_JMP;
            bool i2_reads_rd = ((i2.code & 0x08) == BPF_X && i2.src_reg == rd);
            if (!i2_reads_rd && rd != i1.dst_reg && (!jcc_is_x || rd != i1.src_reg)) {
                uint8_t dst_arm = BPF_REG_MAP[rd];
                bool imm0 = (i0.code & 0x08) == BPF_K;
                bool imm2 = (i2.code & 0x08) == BPF_K;
                if (imm0 && imm2 &&
                    ((i0.imm == 1 && i2.imm == 0) || (i0.imm == 0 && i2.imm == 1))) {
                    uint8_t cc = 0;
                    uint8_t jop = i1.code & 0xf0;
                    bool reuse_add_cf = (cf_valid_ && !cf_is_sub_ && jcc_is_64 == cf_is_64_ && jcc_is_x &&
                                         i1.dst_reg == cf_sum_ &&
                                         (i1.src_reg == cf_op1_ || i1.src_reg == cf_op2_) &&
                                         (jop == BPF_JLT || jop == BPF_JGE));
                    bool reuse_sub_cf = (cf_valid_ && cf_is_sub_ && jcc_is_64 == cf_is_64_ && jcc_is_x &&
                                         i1.dst_reg == cf_op1_ && i1.src_reg == cf_op2_ &&
                                         (jop == BPF_JLT || jop == BPF_JGE));
                    bool ok = false;
                    if (reuse_add_cf) {
                        cc = (jop == BPF_JLT) ? ARMCond::CS : ARMCond::CC;
                        ok = true;
                    } else if (reuse_sub_cf) {
                        cc = (jop == BPF_JLT) ? ARMCond::CC : ARMCond::CS;
                        ok = true;
                    } else {
                        ok = jmp_load_operands(&i1, jcc_is_64, cc);
                    }
                    if (ok) {
                        if (i0.imm == 0) cc ^= 1;
                        cset(dst_arm, cc);
                        cf_valid_ = false;
                        adc_cf_valid_ = (cc == ARMCond::CS);
                        adc_carry_reg_ = rd;
                        invalidate_reg_copy(rd);
                        return 3;
                    }
                }
                size_t saved = size();
                emit_mov_val(X3, i0);
                emit_mov_val(X4, i2);
                uint8_t cc = 0;
                if (jmp_load_operands(&i1, jcc_is_64, cc)) {
                    csel(dst_arm, X3, X4, cc, /*is_64=*/true);
                    on_reg_written(rd, /*preserves_flags=*/false);
                    return 3;
                }
                buf_.resize(saved);
            }
        }
    }

    // Loop-tail select fusion (3 insns): jcc a, b, T; mov rd, val; ja T (same in-span target T)
    if (idx + 2 < num_insns && !is_orig_target(idx + 1) && !is_orig_target(idx + 2)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        const bpf_insn& i2 = entry_pc[idx + 2];
        uint8_t c0 = i0.code & 0x07, op0 = i0.code & 0xf0;
        if ((c0 == BPF_JMP || c0 == BPF_JMP32) &&
            op0 != BPF_JA && op0 != BPF_CALL && op0 != BPF_EXIT &&
            is_simple_mov(i1) && i2.code == (BPF_JMP | BPF_JA)) {
            int t0 = idx + 1 + i0.off;
            int t2 = idx + 3 + i2.off;
            if (t0 == t2 && t0 >= 0 && t0 < num_insns) {
                bool jcc_is_64 = (c0 == BPF_JMP);
                size_t saved = size();
                emit_mov_val(X3, i1);
                uint8_t cc = 0;
                if (jmp_load_operands(&i0, jcc_is_64, cc)) {
                    uint8_t dst_arm = BPF_REG_MAP[i1.dst_reg];
                    csel(dst_arm, X3, dst_arm, cc ^ 1, /*is_64=*/true);
                    size_t jmp_off = size();
                    b_uncond();
                    placeholders.push_back({jmp_off, t0, PlaceholderKind::Unconditional});
                    reset_block_state();
                    return 3;
                }
                buf_.resize(saved);
            }
        }
    }

    // 2-insn conditional move fusion: jcc a, b, +1; mov rd, val -> csel rd, val, rd, !cc
    if (idx + 1 < num_insns && !is_orig_target(idx + 1)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        if (is_cond_jmp_skip1(i0) && is_simple_mov(i1)) {
            bool jcc_is_64 = (i0.code & 0x07) == BPF_JMP;
            size_t saved = size();
            emit_mov_val(X3, i1);
            uint8_t cc = 0;
            if (jmp_load_operands(&i0, jcc_is_64, cc)) {
                uint8_t dst_arm = BPF_REG_MAP[i1.dst_reg];
                csel(dst_arm, X3, dst_arm, cc ^ 1, /*is_64=*/true);
                on_reg_written(i1.dst_reg, /*preserves_flags=*/false);
                return 2;
            }
            buf_.resize(saved);
        }
    }

    return 0;
}

#endif // __aarch64__
