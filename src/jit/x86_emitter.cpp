//
// x86_emitter.cpp — x86_64-specific JIT code emission implementation.
//
// 寄存器分配方案详见 x86_emitter.h 顶部注释。
// 核心思路：全部 11 个 BPF 寄存器都映射到 x86 物理寄存器，
// ALU/分支指令在纯寄存器之间操作，只在调用 helper 函数时
// 才与 vm->reg[] 内存交互。
//

#include "x86_emitter.h"
#include "include/bpf_fp.h"

#include <algorithm>
#include <cstdint>
#include <cstring>

#if defined(__x86_64__)

#include "insn.h"

// ---------------------------------------------------------------------------
// Patching: Jcc rel32 (6 bytes, disp at +2) and JMP rel32 (5 bytes, disp at +1)
// ---------------------------------------------------------------------------

void X86Emitter::patch_branch_cond(size_t off, size_t target) {
    uint32_t rel = (uint32_t)(target - (off + 6));
    memcpy(data() + off + 2, &rel, 4);
}
void X86Emitter::patch_branch_uncond(size_t off, size_t target) {
    uint32_t rel = (uint32_t)(target - (off + 5));
    memcpy(data() + off + 1, &rel, 4);
}

// ---------------------------------------------------------------------------
// Low-level x86_64 emission: memory access [RBP + disp32]
// ---------------------------------------------------------------------------

void X86Emitter::load_r64(uint8_t dst, int32_t disp) {
    // mov dst, [rbp + disp32]
    uint8_t r = rex(true, dst >= 8, false, false);
    emit8(r);
    emit8(0x8B);
    emit8(modrm(2, dst & 7, X86::RBP));
    emit32(disp);
}

void X86Emitter::store_r64(int32_t disp, uint8_t src) {
    // mov [rbp + disp32], src
    uint8_t r = rex(true, src >= 8, false, false);
    emit8(r);
    emit8(0x89);
    emit8(modrm(2, src & 7, X86::RBP));
    emit32(disp);
}

void X86Emitter::mov_rip_literal(uint8_t dst, size_t data_off) {
    // mov dst, [rip + disp32]，本指令 7 字节（REX + 8B + modrm + disp32），
    // RIP 取下一条指令地址；disp 必须在 emit 前计算（emit 会推进 size()）
    int32_t disp = (int32_t)(data_off - (size() + 7));
    emit8(rex(true, dst >= 8, false, false));
    emit8(0x8B);
    emit8(modrm(0, dst & 7, 0b101));   // mod=00, rm=101: RIP 相对寻址
    emit32((uint32_t)disp);
}

// ---------------------------------------------------------------------------
// SIB-addressed operations: [RBP + R11 + disp32]
// R11 用作 TLB 索引寄存器（scratch 寄存器）
//
// SIB 编码：
//   ModRM = mod:10 reg:xxx rm:100 (SIB follows)
//   SIB   = scale:00 index:R11(011) base:RBP(101)
//   R11 >= 8，所以需要 REX.X 位
// ---------------------------------------------------------------------------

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

void X86Emitter::sib_op_reg(uint8_t opcode, uint8_t reg, int32_t disp) {
    // op reg, [rbp + r11 + disp32]
    emit8(rex(true, reg >= 8, true, false));
    emit8(opcode);
    emit8(modrm(2, reg & 7, 4));  // mod=10, rm=100(SIB)
    emit8(0x1D);                  // SIB: scale=00, index=R11(011), base=RBP(101)
    emit32(disp);
}

// ---------------------------------------------------------------------------
// BPF register access
// ---------------------------------------------------------------------------

void X86Emitter::load_bpf(uint8_t bpf_reg, uint8_t x86_dst) {
    uint8_t mapped = BPF_REG_MAP[bpf_reg];
    if (mapped != x86_dst) {
        mov_r64(x86_dst, mapped);
    }
}

// 调用方保证 x86_src 已满足 w32 零扩展语义（32 位指令写目标寄存器自动清零高位；
// 例外路径须自行补 mov r32,r32）。
void X86Emitter::store_bpf(uint8_t bpf_reg, uint8_t x86_src) {
    uint8_t mapped = BPF_REG_MAP[bpf_reg];
    if (mapped != x86_src) {
        mov_r64(mapped, x86_src);
    }
}

// ---------------------------------------------------------------------------
// Register flush/reload — 与 vm->reg[] 内存交互
// ---------------------------------------------------------------------------

void X86Emitter::flush_to_vm() {
    for (int i = 0; i < 11; i++) {
        store_r64((int32_t)(off_reg_ + i * 8), BPF_REG_MAP[i]);
    }
}

void X86Emitter::reload_from_vm() {
    for (int i = 0; i < 10; i++) {
        load_r64(BPF_REG_MAP[i], (int32_t)(off_reg_ + i * 8));
    }
}

void X86Emitter::reload_caller_saved() {
    for (int i = 0; i < BPF_CALLER_SAVED_COUNT; i++) {
        load_r64(BPF_CALLER_SAVED_X86[i], (int32_t)(off_reg_ + i * 8));
    }
}

void X86Emitter::spill_caller_saved() {
    for (int i = 0; i < BPF_CALLER_SAVED_COUNT; i++) {
        push_reg(BPF_CALLER_SAVED_X86[i]);
    }
}

void X86Emitter::restore_caller_saved() {
    for (int i = BPF_CALLER_SAVED_COUNT - 1; i >= 0; i--) {
        pop_reg(BPF_CALLER_SAVED_X86[i]);
    }
}

// ---------------------------------------------------------------------------
// Direct physical-register x86_64 primitives
// ---------------------------------------------------------------------------

void X86Emitter::lea_reg_base_disp(uint8_t dst, uint8_t base, int32_t disp) {
    if (disp == 0) {
        if (base != dst) mov_r64(dst, base);
        return;
    }
    emit8(rex(true, dst >= 8, false, base >= 8));
    emit8(0x8D);
    bool d8 = (disp >= -128 && disp <= 127);
    emit8(modrm(d8 ? 1 : 2, dst & 7, base & 7));
    if ((base & 7) == 4) emit8(0x24); // SIB for RSP/R12
    if (d8) emit8((uint8_t)(int8_t)disp);
    else    emit32((uint32_t)disp);
}

void X86Emitter::lea_rax_base_disp(uint8_t base, int32_t disp) {
    lea_reg_base_disp(X86::RAX, base, disp);
}

void X86Emitter::emit_modrm_base_disp(uint8_t base_x86, uint8_t reg_field, int32_t disp) {
    uint8_t rm = base_x86 & 7;
    if (disp == 0 && rm != 5) {
        emit8(modrm(0, reg_field & 7, rm));
        if (rm == 4) emit8(0x24);
    } else if (disp >= -128 && disp <= 127) {
        emit8(modrm(1, reg_field & 7, rm));
        if (rm == 4) emit8(0x24);
        emit8((uint8_t)(int8_t)disp);
    } else {
        emit8(modrm(2, reg_field & 7, rm));
        if (rm == 4) emit8(0x24);
        emit32((uint32_t)disp);
    }
}

void X86Emitter::emit_rsp_mem_op(uint8_t opcode, uint8_t reg, int32_t disp) {
    emit8(rex(true, reg >= 8, false, false));
    emit8(opcode);
    emit_modrm_base_disp(X86::RSP, reg, disp);
}

void X86Emitter::load_slot(uint8_t dst, int slot_idx) {
    emit_rsp_mem_op(0x8B, dst, slot_idx * 8);
}

void X86Emitter::store_slot(int slot_idx, uint8_t src) {
    emit_rsp_mem_op(0x89, src, slot_idx * 8);
}

void X86Emitter::cmp_reg_slot(uint8_t reg, int slot_idx) {
    emit_rsp_mem_op(0x3B, reg, slot_idx * 8);
}

void X86Emitter::emit_ldx_at_base(uint8_t base_x86, uint8_t mode, uint8_t size_field, uint8_t dst, int32_t disp) {
    bool b = (base_x86 >= 8);
    if (mode == BPF_MEM) {
        switch (size_field) {
        case BPF_DW:
            emit8(rex(true, dst >= 8, false, b));
            emit8(0x8B); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        case BPF_W:
            if (dst >= 8 || b) emit8(rex(false, dst >= 8, false, b));
            emit8(0x8B); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        case BPF_H:
            if (dst >= 8 || b) emit8(rex(false, dst >= 8, false, b));
            emit8(0x0F); emit8(0xB7); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        case BPF_B:
            if (dst >= 8 || b) emit8(rex(false, dst >= 8, false, b));
            emit8(0x0F); emit8(0xB6); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        }
    } else {
        switch (size_field) {
        case BPF_W:
            emit8(rex(true, dst >= 8, false, b));
            emit8(0x63); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        case BPF_H:
            emit8(rex(true, dst >= 8, false, b));
            emit8(0x0F); emit8(0xBF); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        case BPF_B:
            emit8(rex(true, dst >= 8, false, b));
            emit8(0x0F); emit8(0xBE); emit_modrm_base_disp(base_x86, dst, disp);
            break;
        }
    }
}

void X86Emitter::emit_st_at_base(uint8_t base_x86, uint8_t size_field, int32_t imm, int32_t disp) {
    bool b = (base_x86 >= 8);
    switch (size_field) {
    case BPF_DW:
        emit8(rex(true, false, false, b));
        emit8(0xC7); emit_modrm_base_disp(base_x86, 0, disp); emit32((uint32_t)imm);
        break;
    case BPF_W:
        if (b) emit8(rex(false, false, false, true));
        emit8(0xC7); emit_modrm_base_disp(base_x86, 0, disp); emit32((uint32_t)imm);
        break;
    case BPF_H:
        emit8(0x66);
        if (b) emit8(rex(false, false, false, true));
        emit8(0xC7); emit_modrm_base_disp(base_x86, 0, disp); emit16((uint16_t)imm);
        break;
    case BPF_B:
        if (b) emit8(rex(false, false, false, true));
        emit8(0xC6); emit_modrm_base_disp(base_x86, 0, disp); emit8((uint8_t)imm);
        break;
    }
}

void X86Emitter::emit_stx_at_base(uint8_t base_x86, uint8_t size_field, uint8_t src, int32_t disp) {
    bool b = (base_x86 >= 8);
    switch (size_field) {
    case BPF_DW:
        emit8(rex(true, src >= 8, false, b));
        emit8(0x89); emit_modrm_base_disp(base_x86, src, disp);
        break;
    case BPF_W:
        if (src >= 8 || b) emit8(rex(false, src >= 8, false, b));
        emit8(0x89); emit_modrm_base_disp(base_x86, src, disp);
        break;
    case BPF_H:
        emit8(0x66);
        if (src >= 8 || b) emit8(rex(false, src >= 8, false, b));
        emit8(0x89); emit_modrm_base_disp(base_x86, src, disp);
        break;
    case BPF_B:
        if (src >= 4 || b) emit8(rex(false, src >= 8, false, b));
        emit8(0x88); emit_modrm_base_disp(base_x86, src, disp);
        break;
    }
}

bool X86Emitter::is_inline_softfp(uint32_t imm) {
    switch (imm) {
    case BPF_FP_ADD_D: case BPF_FP_SUB_D: case BPF_FP_MUL_D: case BPF_FP_DIV_D:
    case BPF_FP_ADD_F: case BPF_FP_SUB_F: case BPF_FP_MUL_F: case BPF_FP_DIV_F:
    case BPF_FP_NEG_D: case BPF_FP_NEG_F:
    case BPF_FP_SQRT_D: case BPF_FP_SQRT_F:
    case BPF_FP_FABS_D: case BPF_FP_FABS_F:
    case BPF_FP_COPYSIGN_D: case BPF_FP_COPYSIGN_F:
    case BPF_FP_D2SI: case BPF_FP_D2DI: case BPF_FP_F2SI: case BPF_FP_F2DI:
    case BPF_FP_DI2D: case BPF_FP_SI2D: case BPF_FP_DI2F: case BPF_FP_SI2F:
    case BPF_FP_EXTEND: case BPF_FP_TRUNC:
    case BPF_FP_CMP_D: case BPF_FP_CMP_F:
    case BPF_FP_UNORD_D: case BPF_FP_UNORD_F:
    case BPF_FP_UMULH:
        return true;
    default:
        return false;
    }
}

void X86Emitter::alu_rr(uint8_t opcode, uint8_t dst, uint8_t src, bool is_64) {
    if (is_64 || dst >= 8 || src >= 8)
        emit8(rex(is_64, src >= 8, false, dst >= 8));
    emit8(opcode);
    emit8(modrm(3, src & 7, dst & 7));
}

void X86Emitter::alu_ri(uint8_t slash, uint8_t dst, int32_t imm, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, false, false, dst >= 8));
    if (imm >= -128 && imm <= 127) {
        emit8(0x83);
        emit8(modrm(3, slash, dst & 7));
        emit8((uint8_t)(int8_t)imm);
    } else {
        emit8(0x81);
        emit8(modrm(3, slash, dst & 7));
        emit32((uint32_t)imm);
    }
}

void X86Emitter::imul_rr(uint8_t dst, uint8_t src, bool is_64) {
    if (is_64 || dst >= 8 || src >= 8)
        emit8(rex(is_64, dst >= 8, false, src >= 8));
    emit8(0x0F); emit8(0xAF);
    emit8(modrm(3, dst & 7, src & 7));
}

void X86Emitter::imul_ri(uint8_t dst, int32_t imm, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, dst >= 8, false, dst >= 8));
    if (imm >= -128 && imm <= 127) {
        emit8(0x6B);
        emit8(modrm(3, dst & 7, dst & 7));
        emit8((uint8_t)(int8_t)imm);
    } else {
        emit8(0x69);
        emit8(modrm(3, dst & 7, dst & 7));
        emit32((uint32_t)imm);
    }
}

void X86Emitter::shift_r_imm(uint8_t slash, uint8_t dst, uint8_t count, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, false, false, dst >= 8));
    emit8(0xC1);
    emit8(modrm(3, slash, dst & 7));
    emit8(count);
}

void X86Emitter::shift_r_cl(uint8_t slash, uint8_t dst, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, false, false, dst >= 8));
    emit8(0xD3);
    emit8(modrm(3, slash, dst & 7));
}

void X86Emitter::neg_r(uint8_t dst, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, false, false, dst >= 8));
    emit8(0xF7);
    emit8(modrm(3, 3, dst & 7));
}

void X86Emitter::mov_r_imm(uint8_t dst, int32_t imm, bool is_64) {
    if (imm == 0) {
        if (dst >= 8) emit8(rex(false, true, false, true));
        emit8(0x31);
        emit8(modrm(3, dst & 7, dst & 7));
    } else if (!is_64 || imm > 0) {
        if (dst >= 8) emit8(rex(false, false, false, true));
        emit8(0xB8 + (dst & 7));
        emit32((uint32_t)imm);
    } else {
        emit8(rex(true, false, false, dst >= 8));
        emit8(0xC7);
        emit8(modrm(3, 0, dst & 7));
        emit32((uint32_t)imm);
    }
}

void X86Emitter::mov_r_imm64(uint8_t dst, uint64_t imm) {
    if (imm == 0) {
        mov_r_imm(dst, 0, false);
    } else if (imm <= 0xFFFFFFFFULL) {
        if (dst >= 8) emit8(rex(false, false, false, true));
        emit8(0xB8 + (dst & 7));
        emit32((uint32_t)imm);
    } else {
        emit8(rex(true, false, false, dst >= 8));
        emit8(0xB8 + (dst & 7));
        emit64(imm);
    }
}

void X86Emitter::test_rr(uint8_t dst, uint8_t src, bool is_64) {
    if (is_64 || dst >= 8 || src >= 8)
        emit8(rex(is_64, src >= 8, false, dst >= 8));
    emit8(0x85);
    emit8(modrm(3, src & 7, dst & 7));
}

void X86Emitter::test_ri(uint8_t dst, int32_t imm, bool is_64) {
    if (is_64 || dst >= 8)
        emit8(rex(is_64, false, false, dst >= 8));
    emit8(0xF7);
    emit8(modrm(3, 0, dst & 7));
    emit32((uint32_t)imm);
}

// ---------------------------------------------------------------------------
// Register-to-register MOV
// ---------------------------------------------------------------------------

void X86Emitter::mov_r64(uint8_t dst, uint8_t src) {
    // mov dst, src (64-bit)
    uint8_t r = rex(true, src >= 8, false, dst >= 8);
    emit8(r);
    emit8(0x89);
    emit8(modrm(3, src & 7, dst & 7));
}

void X86Emitter::mov_r32(uint8_t dst, uint8_t src) {
    // mov r32, r32 (zero-extends to 64-bit)
    // 需要 REX 前缀仅当使用了 R8-R15
    if (src >= 8 || dst >= 8) {
        uint8_t r = rex(false, src >= 8, false, dst >= 8);
        emit8(r);
    }
    emit8(0x89);
    emit8(modrm(3, src & 7, dst & 7));
}

// --- Control flow ---

void X86Emitter::jcc_rel32(uint8_t cc) { emit8(0x0F); emit8(cc); emit32(0); }
void X86Emitter::jmp_rel32() { emit8(0xE9); emit32(0); }

// --- Immediate / common patterns ---

void X86Emitter::mov_rax_imm64(uint64_t val) {
    emit8(0x48); emit8(0xB8); emit64(val);
}

void X86Emitter::call_helper(void* addr) {
    // mov r11, imm64; call r11
    // 使用 R11 作为间接调用跳板（R11 是 scratch 寄存器）
    emit8(0x49); emit8(0xBB); emit64((uint64_t)(uintptr_t)addr);
    emit8(0x41); emit8(0xFF); emit8(0xD3);  // call r11
}

void X86Emitter::test_rax_rax() { emit8(0x48); emit8(0x85); emit8(0xC0); }
void X86Emitter::test_eax_eax() { emit8(0x85); emit8(0xC0); }
void X86Emitter::test_al_al()   { emit8(0x84); emit8(0xC0); }

// --- Prologue/epilogue helpers ---

void X86Emitter::push_rbp() { emit8(0x55); }
void X86Emitter::pop_rbp()  { emit8(0x5D); }

void X86Emitter::push_reg(uint8_t r) {
    if (r >= 8) emit8(0x41);
    emit8(0x50 + (r & 7));
}

void X86Emitter::pop_reg(uint8_t r) {
    if (r >= 8) emit8(0x41);
    emit8(0x58 + (r & 7));
}

// ---------------------------------------------------------------------------
// SSE2/SSE 浮点原语（供 emit_call_softfp 使用）。
// 这些原语在 xmm 寄存器上操作（与整数 REX 扩展约定一致：reg 字段用 R 位扩展，
// rm 字段用 B 位扩展）。浮点位模式在整数寄存器(r1/r2 -> R9/R10)与 xmm 之间用 movq/movd 搬运。
// ---------------------------------------------------------------------------

// movq xmm, r64  ——  REX.W 66 0F 6E /r   (xmm = 位模式(r64))
void X86Emitter::sse_movq_xmm_r64(uint8_t xmm, uint8_t r64) {
    // mandatory 66, REX.W(=1), reg=xmm(R), rm=r64(B)
    emit8(0x66);
    emit8(rex(true, xmm >= 8, false, r64 >= 8));
    emit8(0x0F); emit8(0x6E);
    emit8(modrm(3, xmm & 7, r64 & 7));
}

// movq r64, xmm  ——  REX.W 66 0F 7E /r   (r64 = 位模式(xmm))
void X86Emitter::sse_movq_r64_xmm(uint8_t r64, uint8_t xmm) {
    emit8(0x66);
    emit8(rex(true, xmm >= 8, false, r64 >= 8));
    emit8(0x0F); emit8(0x7E);
    emit8(modrm(3, xmm & 7, r64 & 7));
}

// movd xmm, r32  ——  66 0F 6E /r   (xmm[0:31] = r32，高位清零)
void X86Emitter::sse_movd_xmm_r32(uint8_t xmm, uint8_t r32) {
    emit8(0x66);
    emit8(rex(false, xmm >= 8, false, r32 >= 8));
    emit8(0x0F); emit8(0x6E);
    emit8(modrm(3, xmm & 7, r32 & 7));
}

// movd r32, xmm  ——  66 0F 7E /r   (r32 = xmm[0:31])
void X86Emitter::sse_movd_r32_xmm(uint8_t r32, uint8_t xmm) {
    emit8(0x66);
    emit8(rex(false, xmm >= 8, false, r32 >= 8));
    emit8(0x0F); emit8(0x7E);
    emit8(modrm(3, xmm & 7, r32 & 7));
}

// 标量算术：dst (op)= src
//   prefix=0xF2 -> 标量双精度 (addsd/subsd/mulsd/divsd)
//   prefix=0xF3 -> 标量单精度 (addss/subss/mulss/divss)
//   SSE `XX /r` 中 ModRM 的 **reg 字段 = dst，rm 字段 = src**
//   （addsd xmm_dst, xmm_src）。REX：R 位扩展 dst(reg)，B 位扩展 src(rm)。
void X86Emitter::sse_alu_scalar(uint8_t prefix, uint8_t op, uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(prefix);
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(op);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// sqrtsd/sqrtss xmm_dst, xmm_src  ——  prefix 0F 51 /r   (reg=dst, rm=src)
void X86Emitter::sse_sqrt_scalar(uint8_t prefix, uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(prefix);
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x51);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// xorps xmm_dst, xmm_src —— 0F 57 /r （位异或，用于 neg：翻转符号位）
//   ModRM reg=dst, rm=src（dst ^= src）。REX: R 位扩 dst，B 位扩 src。
void X86Emitter::sse_xorps(uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x57);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// andps xmm_dst, xmm_src —— 0F 54 /r （位与，用于 fabs：清符号位）
//   ModRM reg=dst, rm=src（dst &= src）。REX: R 位扩 dst，B 位扩 src。
void X86Emitter::sse_andps(uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x54);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// orps xmm_dst, xmm_src —— 0F 56 /r （位或，用于 copysign：置符号位）
//   ModRM reg=dst, rm=src（dst |= src）。REX: R 位扩 dst，B 位扩 src。
void X86Emitter::sse_orps(uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x56);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// cvtsi2sd xmm, r/m  —— 有符号整数 -> double
//   64位源: REX.W F2 0F 2A /r    32位源: F2 0F 2A /r
void X86Emitter::sse_cvtsi2sd(uint8_t dst_xmm, uint8_t src_x86, bool is_signed64) {
    emit8(0xF2);
    emit8(rex(is_signed64, dst_xmm >= 8, false, src_x86 >= 8));
    emit8(0x0F); emit8(0x2A);
    emit8(modrm(3, dst_xmm & 7, src_x86 & 7));
}

// cvtsi2ss xmm, r/m  —— 有符号整数 -> float
//   64位源: REX.W F3 0F 2A /r    32位源: F3 0F 2A /r
void X86Emitter::sse_cvtsi2ss(uint8_t dst_xmm, uint8_t src_x86, bool is_signed64) {
    emit8(0xF3);
    emit8(rex(is_signed64, dst_xmm >= 8, false, src_x86 >= 8));
    emit8(0x0F); emit8(0x2A);
    emit8(modrm(3, dst_xmm & 7, src_x86 & 7));
}

// cvttsd2si r64, xmm —— double -> 有符号 64 位整数（向 0 截断）
//   注意是 CVTT（trunc），不是 CVT（按 MXCSR 舍入，默认四舍六入五成双）。
//   C 的 (int)d / do_softfp 的 (int32_t)d 都是向 0 截断，必须用 CVTT。
//   REX.W F2 0F 2C /r   ModRM: reg=dst(r64), rm=src(xmm)
//   r64>=8 -> REX.R；xmm>=8 -> REX.B
void X86Emitter::sse_cvtsd2si(uint8_t dst_x86, uint8_t src_xmm) {
    emit8(0xF2);
    emit8(rex(true, dst_x86 >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x2C);
    emit8(modrm(3, dst_x86 & 7, src_xmm & 7));
}

// cvttss2si r64, xmm —— float -> 有符号 64 位整数（向 0 截断）
//   REX.W F3 0F 2C /r   ModRM: reg=dst(r64), rm=src(xmm)
void X86Emitter::sse_cvtss2si(uint8_t dst_x86, uint8_t src_xmm) {
    emit8(0xF3);
    emit8(rex(true, dst_x86 >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x2C);
    emit8(modrm(3, dst_x86 & 7, src_xmm & 7));
}

// cvtss2sd xmm, xmm —— float -> double   F3 0F 5A /r   (reg=dst, rm=src)
void X86Emitter::sse_cvtss2sd(uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(0xF3);
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x5A);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// cvtsd2ss xmm, xmm —— double -> float   F2 0F 5A /r   (reg=dst, rm=src)
void X86Emitter::sse_cvtsd2ss(uint8_t dst_xmm, uint8_t src_xmm) {
    emit8(0xF2);
    emit8(rex(false, dst_xmm >= 8, false, src_xmm >= 8));
    emit8(0x0F); emit8(0x5A);
    emit8(modrm(3, dst_xmm & 7, src_xmm & 7));
}

// ucomisd xmm_a, xmm_b —— 无序比较设置 EFLAGS。REX.W 66 0F 2E /r  (reg=a, rm=b)
void X86Emitter::sse_ucomisd(uint8_t xmm_a, uint8_t xmm_b) {
    emit8(0x66);
    emit8(rex(true, xmm_a >= 8, false, xmm_b >= 8));
    emit8(0x0F); emit8(0x2E);
    emit8(modrm(3, xmm_a & 7, xmm_b & 7));
}

// ucomiss xmm_a, xmm_b —— 无序比较设置 EFLAGS。66 不要；0F 2E /r  (reg=a, rm=b)
void X86Emitter::sse_ucomiss(uint8_t xmm_a, uint8_t xmm_b) {
    emit8(rex(false, xmm_a >= 8, false, xmm_b >= 8));
    emit8(0x0F); emit8(0x2E);
    emit8(modrm(3, xmm_a & 7, xmm_b & 7));
}

// ---------------------------------------------------------------------------
// Inline DIV/MOD — replace helper call with hardware DIV/IDIV + edge-case checks
//
// 入口假设：RAX = 被除数 (dst), RCX = 除数 (src)
// RDX 映射到 BPF r5，需要保存/恢复。
// DIV/IDIV 使用 RDX:RAX 作为被除数，商在 RAX，余数在 RDX。
// ---------------------------------------------------------------------------
//
// 代码布局：
//   [save RDX]
//   test rcx, rcx; JZ .zero
//   [signed: cmp rcx,-1; JNZ .do_div; cmp rax,INT_MIN; JNE .do_div; JMP .after_div]
//   .do_div:
//   [cqo|xor edx,edx]; [div|idiv] rcx
//   [mod: mov rax, rdx]
//   JMP .after_div
//   .zero:
//   [DIV: xor rax,rax | MOD: leave rax as-is (dst)]
//   .after_div:
//   [restore RDX]
//

void X86Emitter::emit_inline_div(bool is_64, bool is_unsigned, bool is_mod) {
    // 保存 BPF r5 (RDX)：用 push/pop 代替 store/load vm->reg[5]，
    // 栈顶几乎必然在 L1 cache，且各只需 1-2 字节编码。
    push_reg(X86::RDX);

    // 分支布局：热路径（除数非零）fall-through，冷路径（除零/溢出）跳出。
    //
    // test rcx, rcx; JZ .zero
    if (is_64) emit8(0x48);
    emit8(0x85); emit8(0xC9);
    size_t jz_zero = size();
    emit8(0x0F); emit8(0x84); emit32(0);  // JZ .zero (cold)

    if (!is_unsigned) {
        // --- Signed: INT_MIN / -1 overflow check ---
        // 热路径 fall-through 到 .do_div，溢出跳出。

        // cmp rcx/ecx, -1
        if (is_64) {
            emit8(0x48); emit8(0x83); emit8(0xF9); emit8(0xFF);  // cmp rcx, -1
        } else {
            emit8(0x83); emit8(0xF9); emit8(0xFF);  // cmp ecx, -1
        }
        size_t jnz_do_div = size();
        emit8(0x0F); emit8(0x85); emit32(0);  // JNZ .do_div (likely)

        // 除数 == -1，检查被除数 == INT_MIN
        if (is_64) {
            // mov r11, INT64_MIN; cmp rax, r11
            emit8(0x49); emit8(0xBB); emit64(0x8000000000000000ULL);
            emit8(0x4C); emit8(0x39); emit8(0xD8);
        } else {
            // cmp eax, INT32_MIN (sign-extended imm32)
            emit8(0x3D); emit32(0x80000000u);
        }
        size_t jne_do_div = size();
        emit8(0x0F); emit8(0x85); emit32(0);  // JNE .do_div (likely)

        // INT_MIN / -1: DIV 结果 = INT_MIN (已在 RAX), MOD 结果 = 0
        if (is_mod) {
            if (is_64) emit8(0x48);
            emit8(0x31); emit8(0xC0);  // xor eax, eax
        } else if (!is_64) {
            emit8(0x89); emit8(0xC0);  // mov eax, eax: w32 结果零扩展高位
        }
        // 跳过实际除法，直接到 .done
        size_t jmp_done = size();
        emit8(0xE9); emit32(0);  // JMP .done (cold)

        // .do_div: 热路径汇合点
        size_t do_div = size();
        patch_branch_cond(jnz_do_div, do_div);
        patch_branch_cond(jne_do_div, do_div);

        // sign-extend RAX -> RDX:RAX (cqo/cdq)
        if (is_64) emit8(0x48);
        emit8(0x99);

        // idiv rcx / idiv ecx
        if (is_64) {
            emit8(0x48); emit8(0xF7); emit8(0xF9);
        } else {
            emit8(0xF7); emit8(0xF9);
        }

        if (is_mod) {
            if (is_64) emit8(0x48);
            emit8(0x89); emit8(0xD0);  // mov rax, rdx
        }

        // .done: 热路径直接 fall-through 到恢复 RDX
        // patch 溢出路径的 JMP -> .done
        patch_branch_uncond(jmp_done, size());

    } else {
        // --- Unsigned: 热路径 fall-through，无溢出检查 ---

        // xor edx, edx (清零 RDX 作为无符号高位)
        if (is_64) emit8(0x48);
        emit8(0x31); emit8(0xD2);

        // div rcx / div ecx
        if (is_64) {
            emit8(0x48); emit8(0xF7); emit8(0xF1);
        } else {
            emit8(0xF7); emit8(0xF1);
        }

        if (is_mod) {
            if (is_64) emit8(0x48);
            emit8(0x89); emit8(0xD0);  // mov rax, rdx
        }
    }

    // 热路径 fall-through 到此，跳过 .zero 冷路径
    size_t jmp_restore = size();
    emit8(0xE9); emit32(0);  // JMP .restore

    // .zero: handle divide-by-zero (cold path)
    size_t zero_label = size();
    patch_branch_cond(jz_zero, zero_label);
    if (!is_mod) {
        // DIV by zero: result = 0
        if (is_64) emit8(0x48);
        emit8(0x31); emit8(0xC0);  // xor eax, eax
    } else if (!is_64) {
        // MOD by zero: result = original dst，w32 需零扩展高位
        emit8(0x89); emit8(0xC0);  // mov eax, eax
    }
    // fall through to .restore

    // .restore: 恢复 BPF r5 (RDX)
    patch_branch_uncond(jmp_restore, size());
    pop_reg(X86::RDX);
}
//
// 快速路径：单分支查 TLB（覆盖边界/回绕/写权限/CoW），命中直接加 host_delta，无 jmp；
// 慢速路径：延迟到函数末尾 emit_cold_stubs() 发射，保持热路径线性紧凑。
// ---------------------------------------------------------------------------

void X86Emitter::emit_tlb_index_r11(uint8_t addr_x86) {
    // Compute TLB byte offset into R11: ((addr >> 12) & (TLB_SIZE-1)) * 32 = (addr >> 7) & 0xFFE0
    constexpr int tlb_shift = 12 - __builtin_ctz(sizeof(TlbEntry));
    constexpr uint32_t tlb_mask = (uint32_t)((TLB_SIZE - 1) << __builtin_ctz(sizeof(TlbEntry)));
    if (addr_x86 != X86::R11) mov_r64(X86::R11, addr_x86);
    emit8(0x49); emit8(0xC1); emit8(0xEB); emit8(tlb_shift);
    emit8(0x41); emit8(0x81); emit8(0xE3); emit32(tlb_mask);
}

std::vector<size_t> X86Emitter::emit_stack_fast_check(int32_t min_off, int32_t span) {
    std::vector<size_t> misses;
    lea_reg_base_disp(X86::RCX, X86::R15, min_off - (int32_t)STACK_BASE);
    emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RCX, X86::RBP));
    emit32((uint32_t)off_stack_limit_w_);
    misses.push_back(size());
    jcc_rel32(0x83);                                         // JAE .miss
    if (span > 8) {
        alu_ri(0, X86::RCX, span - 8, true);
        emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RCX, X86::RBP));
        emit32((uint32_t)off_stack_limit_w_);
        misses.push_back(size());
        jcc_rel32(0x83);                                     // JAE .miss
    }
    mov_r64(X86::RAX, X86::R15);
    emit8(0x48); emit8(0x03); emit8(modrm(2, X86::RAX, X86::RBP));
    emit32((uint32_t)off_stack_host_delta_);
    return misses;
}

uint8_t X86Emitter::emit_coalesced_base(const CoalescePlanEntry& ce) {
    if (ce.mode == 1) {
        emit_coalesce_check(ce);
        return X86::RAX;
    }
    if (ce.mode == 3) {
        invalidate_flags();
        cmp_reg_slot(BPF_REG_MAP[ce.base_reg], ce.guest_slot);
        size_t jne_off = size();
        jcc_rel32(0x85);                                     // JNE .cold_guard
        cold_guard_stubs_.push_back({jne_off, ce.insn_gpa});
    }
    if (r11_cached_slot_ == (int)ce.host_slot) {
        return X86::R11;
    }
    if (rax_cached_slot_ != (int)ce.host_slot) {
        load_slot(X86::RAX, ce.host_slot);
        rax_cached_slot_ = ce.host_slot;
        umulh_valid_ = false;
    }
    return X86::RAX;
}

MemAccessContext X86Emitter::begin_mem_access(uint8_t base_x86_reg,
                                               int16_t offset, int access_size, bool is_write) {
    rax_cached_slot_ = -1;
    r11_cached_slot_ = -1;
    invalidate_flags();
    umulh_valid_ = false;
    MemAccessContext ctx{};
    ctx.access_size = access_size;
    ctx.is_write = is_write;

    // Fast path for stack pointer (BPF r10 = R15).
    if (base_x86_reg == X86::R15) {
        lea_reg_base_disp(X86::RCX, X86::R15, (int32_t)offset - (int32_t)STACK_BASE);
        lea_rax_base_disp(X86::R15, (int32_t)offset);
        emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RCX, X86::RBP));
        emit32((uint32_t)off_stack_limit_w_);
        ctx.miss_jumps.push_back(size());
        jcc_rel32(0x83);                                     // JAE .cold_slow
        if (access_size > 8) {
            alu_ri(0, X86::RCX, access_size - 8, true);
            emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RCX, X86::RBP));
            emit32((uint32_t)off_stack_limit_w_);
            ctx.miss_jumps.push_back(size());
            jcc_rel32(0x83);                                 // JAE .cold_slow
        }
        emit8(0x48); emit8(0x03); emit8(modrm(2, X86::RAX, X86::RBP));
        emit32((uint32_t)off_stack_host_delta_);
        ctx.done_offset = size();
        return ctx;
    }

    int32_t tlb_off = (int32_t)off_tlb_;

    // RAX = guest_addr = base + offset
    lea_rax_base_disp(base_x86_reg, (int32_t)offset);
    if (r10_private_spills_) {
        size_t ov_jb = emit_r10_overlap_jb(X86::RAX, access_size, X86::RCX, X86::R11);
        cold_guard_stubs_.push_back({ov_jb, entry_gpa_ + (uint64_t)cur_bpf_idx_ * sizeof(bpf_insn)});
    }

    emit_tlb_index_r11(X86::RAX);

    constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
    int32_t           off_lim   = is_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                           : (int32_t)offsetof(TlbEntry, limit_r);
    constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

    mov_r64(X86::RCX, X86::RAX);
    sib_op_reg(0x2B, X86::RCX, tlb_off + off_gb);            // sub rcx, tlb.guest_base
    sib_op_reg(0x3B, X86::RCX, tlb_off + off_lim);           // cmp rcx, tlb.limit
    ctx.miss_jumps.push_back(size());
    jcc_rel32(0x83);                                         // JAE .cold_slow

    if (access_size > 8) {
        alu_ri(0, X86::RCX, access_size - 8, true);
        sib_op_reg(0x3B, X86::RCX, tlb_off + off_lim);
        ctx.miss_jumps.push_back(size());
        jcc_rel32(0x83);                                     // JAE .cold_slow
    }

    // TLB hit: RAX = addr + host_delta
    sib_op_rax(0x03, tlb_off + off_delta);

    // .done: fall-through directly into load/store; cold stub jumps back here.
    ctx.done_offset = size();
    return ctx;
}

void X86Emitter::finish_mem_access(MemAccessContext& ctx,
                                     std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    (void)abort_patches;
    cold_mem_stubs_.push_back({std::move(ctx.miss_jumps), ctx.done_offset,
                               ctx.access_size, ctx.is_write, bpf_index});
}

size_t X86Emitter::emit_r10_overlap_jb(uint8_t addr_x86, int32_t span,
                                       uint8_t tmp_a, uint8_t tmp_b) {
    // Two non-wrapping ranges [A0, A0 + span) and [F0, F0 + S) overlap iff
    // (uint64_t)(A0 - (F0 - (span - 1))) < (uint64_t)(S + span - 1).
    lea_reg_base_disp(tmp_a, X86::R15, hoist_r10_min_off_ - (span - 1));
    if (tmp_b != addr_x86) mov_r64(tmp_b, addr_x86);
    alu_rr(0x29, tmp_b, tmp_a, true);
    alu_ri(7, tmp_b, hoist_r10_span_ + span - 1, true);
    size_t jb_off = size();
    jcc_rel32(0x82);                                         // JB .overlap
    return jb_off;
}

std::vector<size_t> X86Emitter::emit_refresh_hoisted_r10() {
    auto misses = emit_stack_fast_check(hoist_r10_min_off_, hoist_r10_span_);
    store_slot(0, X86::RAX);
    return misses;
}

void X86Emitter::emit_flush_xmm_spills() {
    int nw = 0;
    for (const auto& s : xmm_spills_) {
        if (s.has_write) nw++;
    }
    if (nw == 0) return;

    // Validate r10 host_base before writing so multithreaded fork() CoW cannot be
    // bypassed via a stale pre-CoW slot 0. On miss (CoW / pthread / split stack),
    // resolve CoW via helpers_->mmu_w while preserving r0..r5, R11, and writable XMMs.
    auto slow_jaes = emit_refresh_hoisted_r10();
    size_t fast_jmp = size();
    jmp_rel32();

    size_t slow_start = size();
    for (size_t off : slow_jaes) patch_branch_cond(off, slow_start);

    spill_caller_saved();                                    // 48B (16B aligned)
    push_reg(X86::R11);                                      // +8B (8 mod 16)
    int alloc = ((nw * 8 + 8 + 15) & ~15) - 8;               // 8 mod 16 -> 16B aligned
    emit8(0x48); emit8(0x83); emit8(0xEC); emit8((uint8_t)alloc);
    int idx = 0;
    for (const auto& s : xmm_spills_) {
        if (!s.has_write) continue;
        sse_movq_r64_xmm(X86::RAX, s.xmm);
        emit_rsp_mem_op(0x89, X86::RAX, idx * 8);
        idx++;
    }
    mov_r64(X86::RDI, X86::RBP);
    lea_reg_base_disp(X86::RSI, X86::R15, hoist_r10_min_off_);
    emit8(0xBA); emit32((uint32_t)hoist_r10_span_);          // mov edx, span
    call_helper(helpers_->mmu_w);
    mov_r64(X86::RCX, X86::RAX);                             // preserve host ptr in RCX
    idx = 0;
    for (const auto& s : xmm_spills_) {
        if (!s.has_write) continue;
        emit_rsp_mem_op(0x8B, X86::RAX, idx * 8);
        sse_movq_xmm_r64(s.xmm, X86::RAX);
        idx++;
    }
    emit8(0x48); emit8(0x83); emit8(0xC4); emit8((uint8_t)alloc);
    pop_reg(X86::R11);
    restore_caller_saved();
    mov_r64(X86::RAX, X86::RCX);
    test_rax_rax();
    size_t done_jz = size();
    jcc_rel32(0x84);                                         // JZ .done
    if (hoist_r10_min_off_ != 0) {
        alu_ri(5, X86::RAX, hoist_r10_min_off_, true);
    }
    store_slot(0, X86::RAX);

    patch_branch_uncond(fast_jmp, size());

    for (const auto& s : xmm_spills_) {
        if (!s.has_write) continue;
        if (s.is_dw) {
            sse_movq_r64_xmm(X86::RCX, s.xmm);
            emit_stx_at_rax(BPF_DW, X86::RCX, (int32_t)s.off);
        } else {
            sse_movd_r32_xmm(X86::RCX, s.xmm);
            emit_stx_at_rax(BPF_W, X86::RCX, (int32_t)s.off);
        }
    }
    patch_branch_cond(done_jz, size());
}

void X86Emitter::emit_reload_xmm_spills() {
    if (xmm_spills_.empty()) return;
    load_slot(X86::RAX, 0);
    for (const auto& s : xmm_spills_) {
        if (s.is_dw) {
            emit_ldx_at_rax(BPF_MEM, BPF_DW, X86::RCX, (int32_t)s.off);
            sse_movq_xmm_r64(s.xmm, X86::RCX);
        } else {
            emit_ldx_at_rax(BPF_MEM, BPF_W, X86::RCX, (int32_t)s.off);
            sse_movd_xmm_r32(s.xmm, X86::RCX);
        }
    }
}

void X86Emitter::emit_invalidate_seg_caches() {
    if (seg_caches_.empty()) return;
    mov_r_imm(X86::RAX, 0, false);
    for (int c = 0; c < (int)seg_caches_.size(); c++) {
        emit_rsp_mem_op(0x89, X86::RAX, seg_lim_off(c));
    }
}

void X86Emitter::emit_entry_seg_prefetches() {
    if (seg_caches_.empty()) return;
    int32_t tlb_off = (int32_t)off_tlb_;
    constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
    constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

    bool zeroed_r11 = false;
    for (int c = 0; c < (int)seg_caches_.size(); c++) {
        if (!seg_caches_[c].prefetch_at_entry) {
            if (!zeroed_r11) {
                mov_r_imm(X86::R11, 0, false);
                zeroed_r11 = true;
            }
            emit_rsp_mem_op(0x89, X86::R11, seg_lim_off(c));
            continue;
        }
        const auto& sc = seg_caches_[c];
        uint8_t base_x86 = BPF_REG_MAP[sc.base_reg];
        int32_t off_lim = sc.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                       : (int32_t)offsetof(TlbEntry, limit_r);
        // Branchless, non-faulting speculative TLB prefetch for entry arg pointer.
        lea_reg_base_disp(X86::RCX, base_x86, sc.min_off);
        emit_tlb_index_r11(X86::RCX);

        sib_op_rax(0x8B, tlb_off + off_gb);
        emit_rsp_mem_op(0x89, X86::RAX, seg_gb_off(c));
        alu_rr(0x29, X86::RCX, X86::RAX, true);

        sib_op_rax(0x8B, tlb_off + off_delta);
        emit_rsp_mem_op(0x89, X86::RAX, seg_delta_off(c));

        sib_op_rax(0x8B, tlb_off + off_lim);
        if (r10_private_spills_) {
            // Do not prefetch a segment containing F0 = R15 + hoist_r10_min_off_;
            // zero RAX so iteration 0 enters cold_coalesce_stubs_.
            lea_reg_base_disp(X86::R11, X86::R15, hoist_r10_min_off_);
            emit_rsp_mem_op(0x2B, X86::R11, seg_gb_off(c));
            alu_rr(0x29, X86::R11, X86::RAX, true);
            size_t z1 = size(); jcc_rel32(0x82);             // JC .zero_lim
            alu_ri(7, X86::R11, 7, true);
            size_t z2 = size(); jcc_rel32(0x82);             // JB .zero_lim
            size_t ok_jmp = size(); jmp_rel32();
            size_t zstart = size();
            patch_branch_cond(z1, zstart);
            patch_branch_cond(z2, zstart);
            mov_r_imm(X86::RAX, 0, false);
            patch_branch_uncond(ok_jmp, size());
        }
        mov_r_imm(X86::R11, 0, false);                       // zero for cmov
        zeroed_r11 = true;
        if (sc.span > 8) {
            alu_ri(5, X86::RAX, sc.span - 8, true);
            emit8(0x49); emit8(0x0F); emit8(0x42); emit8(0xC3); // cmovc rax, r11
        }
        alu_rr(0x39, X86::RCX, X86::RAX, true);
        emit8(0x49); emit8(0x0F); emit8(0x43); emit8(0xC3);     // cmovae rax, r11
        emit_rsp_mem_op(0x89, X86::RAX, seg_lim_off(c));
    }
}

void X86Emitter::emit_coalesce_check(const CoalescePlanEntry& entry) {
    invalidate_flags();
    umulh_valid_ = false;
    uint8_t base_x86 = BPF_REG_MAP[entry.base_reg];
    std::vector<size_t> miss_jumps;

    if (entry.base_reg == 10) {
        miss_jumps = emit_stack_fast_check(entry.min_off, entry.span);
        store_slot(entry.host_slot, X86::RAX);
        if (entry.guest_slot >= 0) {
            store_slot(entry.guest_slot, base_x86);
        }
    } else if (entry.seg_cache_idx >= 0) {
        int c = entry.seg_cache_idx;
        lea_reg_base_disp(X86::RCX, base_x86, entry.min_off);
        emit_rsp_mem_op(0x2B, X86::RCX, seg_gb_off(c));
        emit_rsp_mem_op(0x3B, X86::RCX, seg_lim_off(c));
        miss_jumps.push_back(size());
        jcc_rel32(0x83);                                     // JAE .cold_seg_reload
        mov_r64(X86::RAX, base_x86);
        emit_rsp_mem_op(0x03, X86::RAX, seg_delta_off(c));
        store_slot(entry.host_slot, X86::RAX);
        if (entry.guest_slot >= 0) {
            store_slot(entry.guest_slot, base_x86);
        }
    } else {
        r11_cached_slot_ = -1;
        int32_t tlb_off = (int32_t)off_tlb_;

        if (entry.min_off == 0) {
            mov_r64(X86::R11, base_x86);
            mov_r64(X86::RCX, base_x86);
        } else {
            lea_rax_base_disp(base_x86, entry.min_off);
            mov_r64(X86::R11, X86::RAX);
            mov_r64(X86::RCX, X86::RAX);
        }
        if (r10_private_spills_) {
            size_t ov_jb = emit_r10_overlap_jb(X86::RCX, entry.span, X86::RAX, X86::R11);
            cold_guard_stubs_.push_back({ov_jb, entry.insn_gpa});
            mov_r64(X86::R11, X86::RCX);
        }
        emit_tlb_index_r11(X86::R11);

        constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
        int32_t           off_lim   = entry.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                                      : (int32_t)offsetof(TlbEntry, limit_r);
        constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

        sib_op_reg(0x2B, X86::RCX, tlb_off + off_gb);
        sib_op_reg(0x3B, X86::RCX, tlb_off + off_lim);
        miss_jumps.push_back(size());
        jcc_rel32(0x83);                                     // JAE .cold_coalesce

        if (entry.span > 8) {
            alu_ri(0, X86::RCX, entry.span - 8, true);
            sib_op_reg(0x3B, X86::RCX, tlb_off + off_lim);
            miss_jumps.push_back(size());
            jcc_rel32(0x83);                                 // JAE .cold_coalesce
        }

        mov_r64(X86::RAX, base_x86);
        sib_op_rax(0x03, tlb_off + off_delta);
        store_slot(entry.host_slot, X86::RAX);
        if (entry.guest_slot >= 0) {
            store_slot(entry.guest_slot, base_x86);
        }
    }

    rax_cached_slot_ = entry.host_slot;
    int8_t restore_r11 = (int8_t)r11_cached_slot_;
    if (entry.host_slot == 1 && !r11_holds_mul_hi_) {
        mov_r64(X86::R11, X86::RAX);
        r11_cached_slot_ = 1;
        restore_r11 = 1;
    }
    size_t resume_offset = size();
    cold_coalesce_stubs_.push_back({std::move(miss_jumps), resume_offset,
                                    entry.base_reg, entry.host_slot, entry.guest_slot,
                                    entry.seg_cache_idx, restore_r11,
                                    entry.min_off, entry.span, entry.has_write,
                                    /*is_entry_r10_hoist=*/false, entry.insn_gpa});
}

void X86Emitter::emit_entry_hoists() {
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
        emit_reload_xmm_spills();
        // Loop back-edges may jump straight to pc_offsets[0], so don't assume RAX stays cached.
        rax_cached_slot_ = -1;
    }
}

void X86Emitter::on_bpf_insn(int idx) {
    cur_bpf_idx_ = idx;
    if (eff_in_[idx] > 0) {
        reset_block_state();
    }
}

void X86Emitter::emit_cold_stubs(std::vector<AbortPatchInfo>& abort_patches) {
    for (const auto& st : cold_mem_stubs_) {
        size_t stub_start = size();
        for (size_t off : st.miss_jumps) patch_branch_cond(off, stub_start);
        if (!xmm_spills_.empty()) {
            mov_r64(X86::R11, X86::RAX);
            emit_flush_xmm_spills();
            mov_r64(X86::RAX, X86::R11);
        }
        spill_caller_saved();
        mov_r64(X86::RDI, X86::RBP);
        mov_r64(X86::RSI, X86::RAX);
        emit8(0xBA); emit32((uint32_t)st.access_size);
        call_helper(st.is_write ? helpers_->mmu_w : helpers_->mmu);
        restore_caller_saved();

        test_rax_rax();
        if (hoist_r10_) {
            std::vector<size_t> raw_deopts;
            raw_deopts.push_back(size());
            jcc_rel32(0x84);                                 // JZ .raw_deopt
            mov_r64(X86::R11, X86::RAX);
            for (size_t off : emit_refresh_hoisted_r10()) raw_deopts.push_back(off);
            if (!xmm_spills_.empty()) emit_reload_xmm_spills();
            mov_r64(X86::RAX, X86::R11);
            size_t back_jmp = size(); jmp_rel32();
            patch_branch_uncond(back_jmp, st.resume_offset);

            size_t raw_deopt = size();
            for (size_t off : raw_deopts) patch_branch_cond(off, raw_deopt);
            mov_rax_imm64(entry_gpa_ + (uint64_t)st.bpf_index * sizeof(bpf_insn));
            store_r64((int32_t)off_pc_, X86::RAX);
            size_t dj = size(); jmp_rel32();
            patch_branch_uncond(dj, raw_flush_and_exit_offset_);
        } else {
            abort_patches.push_back({size(), st.bpf_index});
            jcc_rel32(0x84);                                 // JZ .flush_and_exit
            size_t back_jmp = size(); jmp_rel32();
            patch_branch_uncond(back_jmp, st.resume_offset);
        }
    }

    for (const auto& st : cold_coalesce_stubs_) {
        size_t stub_start = size();
        for (size_t off : st.miss_jumps) patch_branch_cond(off, stub_start);
        uint8_t base_x86 = BPF_REG_MAP[st.base_reg];
        std::vector<size_t> slow_jumps;
        std::vector<size_t> deopt_jumps;
        if (st.seg_cache_idx >= 0) {
            int c = st.seg_cache_idx;
            int32_t tlb_off = (int32_t)off_tlb_;
            constexpr int32_t off_gb    = (int32_t)offsetof(TlbEntry, guest_base);
            int32_t           off_lim   = st.has_write ? (int32_t)offsetof(TlbEntry, limit_w)
                                                       : (int32_t)offsetof(TlbEntry, limit_r);
            constexpr int32_t off_delta = (int32_t)offsetof(TlbEntry, host_delta);

            lea_reg_base_disp(X86::RCX, base_x86, st.min_off);
            emit_tlb_index_r11(X86::RCX);

            sib_op_reg(0x2B, X86::RCX, tlb_off + off_gb);
            sib_op_rax(0x8B, tlb_off + off_lim);
            if (st.span > 8) {
                alu_ri(5, X86::RAX, st.span - 8, true);
                slow_jumps.push_back(size());
                jcc_rel32(0x82);                             // JC .slow_helper
            }
            alu_rr(0x39, X86::RCX, X86::RAX, true);
            slow_jumps.push_back(size());
            jcc_rel32(0x83);                                 // JAE .slow_helper

            sib_op_reg(0x8B, X86::RCX, tlb_off + off_gb);
            emit_rsp_mem_op(0x89, X86::RCX, seg_gb_off(c));
            sib_op_reg(0x8B, X86::RCX, tlb_off + off_delta);
            emit_rsp_mem_op(0x89, X86::RCX, seg_delta_off(c));

            if (r10_private_spills_) {
                // Never cache a segment containing F0 = R15 + hoist_r10_min_off_: verify
                // non-overlap (deopting on alias) and leave seg_lim = 0 so stack pointers
                // stay safely checked without complex sub-range clamping.
                int32_t size_bias = (st.span > 8) ? (st.span - 1) : 7;
                lea_reg_base_disp(X86::R11, X86::R15, hoist_r10_min_off_);
                emit_rsp_mem_op(0x2B, X86::R11, seg_gb_off(c));
                alu_rr(0x29, X86::R11, X86::RAX, true);
                size_t same1 = size(); jcc_rel32(0x82);      // JC .same_seg
                alu_ri(7, X86::R11, size_bias, true);
                size_t same2 = size(); jcc_rel32(0x82);      // JB .same_seg

                emit_rsp_mem_op(0x89, X86::RAX, seg_lim_off(c));
                size_t diff_jmp = size(); jmp_rel32();

                size_t same_start = size();
                patch_branch_cond(same1, same_start);
                patch_branch_cond(same2, same_start);
                lea_reg_base_disp(X86::R11, base_x86, st.min_off);
                deopt_jumps.push_back(emit_r10_overlap_jb(X86::R11, st.span, X86::RCX, X86::R11));
                mov_r_imm(X86::RAX, 0, false);
                emit_rsp_mem_op(0x89, X86::RAX, seg_lim_off(c));
                emit_rsp_mem_op(0x8B, X86::RCX, seg_delta_off(c));

                patch_branch_uncond(diff_jmp, size());
            } else {
                emit_rsp_mem_op(0x89, X86::RAX, seg_lim_off(c));
            }

            mov_r64(X86::RAX, base_x86);
            alu_rr(0x01, X86::RAX, X86::RCX, true);
            store_slot(st.host_slot, X86::RAX);
            if (st.guest_slot >= 0) store_slot(st.guest_slot, base_x86);
            if (st.restore_r11_slot >= 0) {
                if (st.restore_r11_slot == (int)st.host_slot) mov_r64(X86::R11, X86::RAX);
                else load_slot(X86::R11, st.restore_r11_slot);
            }
            size_t hit_jmp = size(); jmp_rel32();
            patch_branch_uncond(hit_jmp, st.resume_offset);

            size_t slow_start = size();
            for (size_t off : slow_jumps) patch_branch_cond(off, slow_start);
        }

        if (r10_private_spills_ && !st.is_entry_r10_hoist) {
            lea_rax_base_disp(base_x86, st.min_off);
            deopt_jumps.push_back(emit_r10_overlap_jb(X86::RAX, st.span, X86::RCX, X86::R11));
        }
        if (!st.is_entry_r10_hoist && !xmm_spills_.empty()) {
            emit_flush_xmm_spills();
        }
        lea_rax_base_disp(base_x86, st.min_off);
        spill_caller_saved();
        mov_r64(X86::RDI, X86::RBP);
        mov_r64(X86::RSI, X86::RAX);
        emit8(0xBA); emit32((uint32_t)st.span);
        call_helper((st.has_write || st.is_entry_r10_hoist) ? helpers_->mmu_w : helpers_->mmu_stable);
        restore_caller_saved();

        std::vector<size_t> raw_deopt_jumps;
        test_rax_rax();
        raw_deopt_jumps.push_back(size());
        jcc_rel32(0x84);                                     // JZ .raw_deopt

        if (!st.is_entry_r10_hoist && hoist_r10_) {
            mov_r64(X86::R11, X86::RAX);
            for (size_t off : emit_refresh_hoisted_r10()) raw_deopt_jumps.push_back(off);
            if (!xmm_spills_.empty()) emit_reload_xmm_spills();
            mov_r64(X86::RAX, X86::R11);
        }

        if (st.min_off != 0) alu_ri(5, X86::RAX, st.min_off, true);
        store_slot(st.host_slot, X86::RAX);
        if (st.guest_slot >= 0) store_slot(st.guest_slot, base_x86);
        if (st.restore_r11_slot >= 0) {
            if (st.restore_r11_slot == (int)st.host_slot) mov_r64(X86::R11, X86::RAX);
            else load_slot(X86::R11, st.restore_r11_slot);
        }
        size_t back_jmp = size(); jmp_rel32();
        patch_branch_uncond(back_jmp, st.resume_offset);

        // .deopt (pre-helper overlap checks): flush dirty XMM spills + regs and exit at first_gpa.
        if (!deopt_jumps.empty()) {
            size_t deopt_target = size();
            for (size_t dj : deopt_jumps) patch_branch_cond(dj, deopt_target);
            mov_rax_imm64(st.first_gpa);
            store_r64((int32_t)off_pc_, X86::RAX);
            size_t deopt_jmp = size(); jmp_rel32();
            patch_branch_uncond(deopt_jmp, flush_and_exit_offset_);
        }

        // .raw_deopt (post-helper failure or r10 refresh miss): XMM spills already flushed before call.
        size_t raw_deopt_target = size();
        for (size_t dj : raw_deopt_jumps) patch_branch_cond(dj, raw_deopt_target);
        mov_rax_imm64(st.first_gpa);
        store_r64((int32_t)off_pc_, X86::RAX);
        size_t raw_deopt_jmp = size(); jmp_rel32();
        patch_branch_uncond(raw_deopt_jmp, raw_flush_and_exit_offset_);
    }

    for (const auto& g : cold_guard_stubs_) {
        patch_branch_cond(g.fail_jne, size());
        mov_rax_imm64(g.insn_gpa);
        store_r64((int32_t)off_pc_, X86::RAX);
        size_t deopt_jmp = size(); jmp_rel32();
        patch_branch_uncond(deopt_jmp, flush_and_exit_offset_);
    }

    for (const auto& cc : cold_cont_stubs_) {
        size_t stub_start = size();
        patch_branch_cond(cc.mismatch_jne, stub_start);
        patch_branch_cond(cc.flags_jnz, stub_start);
        emit8(0x4D); emit8(0x85); emit8(0xDB);               // test r11, r11
        size_t jz_exit = size(); jcc_rel32(0x84);            // JZ vm_exit_offset
        patch_branch_cond(jz_exit, vm_exit_offset);
        store_r64((int32_t)off_pc_, X86::R11);
        mov_r64(X86::R15, X86::RCX);
        size_t fl_jmp = size(); jmp_rel32();
        patch_branch_uncond(fl_jmp, flush_and_exit_offset_);
    }

    for (const auto& sp : cold_safepoint_stubs_) {
        size_t stub_start = size();
        patch_branch_cond(sp.flags_jnz, stub_start);

        flush_to_vm();
        emit_flush_xmm_spills();
        mov_rax_imm64(sp.insn_gpa);
        store_r64((int32_t)off_pc_, X86::RAX);
        mov_r64(X86::RDI, X86::RBP);
        call_helper(helpers_->safepoint);
        test_eax_eax();
        size_t sp_jne = size(); jcc_rel32(0x85);             // JNE .vm_exit
        patch_branch_cond(sp_jne, vm_exit_offset);
        reload_caller_saved();

        emit_invalidate_seg_caches();

        if (hoist_r10_) {
            auto sp_misses = emit_refresh_hoisted_r10();
            emit_reload_xmm_spills();
            size_t back_jmp = size(); jmp_rel32();
            patch_branch_uncond(back_jmp, sp.resume_offset);

            size_t sp_deopt = size();
            for (size_t off : sp_misses) patch_branch_cond(off, sp_deopt);
            mov_rax_imm64(sp.insn_gpa);
            store_r64((int32_t)off_pc_, X86::RAX);
            size_t dj = size(); jmp_rel32();
            patch_branch_uncond(dj, raw_flush_and_exit_offset_);
        } else {
            size_t back_jmp = size(); jmp_rel32();
            patch_branch_uncond(back_jmp, sp.resume_offset);
        }
    }
}

void X86Emitter::prepare_coalescing(const bpf_insn* entry_pc, uint64_t entry_gpa, int num_insns,
                                    const std::vector<bool>& reachable,
                                    const std::vector<uint32_t>& branch_in_count) {
    coalesce_plan_.assign(num_insns, CoalescePlanEntry{});
    eff_in_ = branch_in_count;
    orig_in_ = branch_in_count;
    mul_plan_.assign(num_insns, 0);
    frame_bytes_ = kBaseFrameBytes;
    hoist_r10_ = false;
    r10_private_spills_ = false;
    entry_gpa_ = entry_gpa;

    auto is_orig_target = [&](int idx) -> bool {
        return branch_in_count[idx] > 0;
    };

    // Detect instructions inside any in-span call-free loop (back-edge tgt <= i with no calls in [tgt, i]).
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

    // Leaf r10 stack host_base hoisting and r10 escape analysis.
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

    // XMM spill promotion: promote uniform non-overlapping private [r10+off] slots to xmm4..xmm15.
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
        // Reject any pair of overlapping slots.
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
            xmm_spills_.push_back({good[k].off, (uint8_t)(4 + k), good[k].is_dw, good[k].has_write});
        }
    }

    // Intra-block value-numbered base-register coalescing (across mov + [r10+off] spills).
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
    // Track local 8-byte stack spill slots [r10 + off] -> vid within the current block.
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

    struct PendingMul {
        int idx = -1;
        int vid_a = -1;
        int vid_b = -1;
    };
    PendingMul pending_mul;
    std::vector<std::pair<int, int>> mul_umulh_cands;

    auto flush_block = [&]() {
        pending_mul.idx = -1;
        // Assign slot 0 to r10 (if not hoisted) and slots 1..6 to the top 6 non-r10 groups
        // (including single-access pointers inside call-free loops when a seg_cache slot is free).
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

        // Mirror peephole fusion so fused branchless selects do NOT break basic blocks.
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
                    if (insn.code == (BPF_ALU64 | BPF_MUL | BPF_X) && insn.src_reg < 10 &&
                        (r10_private_spills || (!reg_from_spill[insn.dst_reg] && !reg_from_spill[insn.src_reg]))) {
                        pending_mul = {i, reg_vid[insn.dst_reg], reg_vid[insn.src_reg]};
                    }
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
                if ((uint32_t)insn.imm == BPF_FP_UMULH && pending_mul.idx >= 0) {
                    int v1 = reg_vid[1], v2 = reg_vid[2];
                    if ((r10_private_spills || (!reg_from_spill[1] && !reg_from_spill[2])) &&
                        ((v1 == pending_mul.vid_a && v2 == pending_mul.vid_b) ||
                         (v1 == pending_mul.vid_b && v2 == pending_mul.vid_a))) {
                        mul_umulh_cands.push_back({pending_mul.idx, i});
                    }
                    pending_mul.idx = -1;
                }
                set_fresh_reg(0);
                if ((uint32_t)insn.imm == BPF_FP_UMULH) set_fresh_reg(5);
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

    // Compute 16-byte aligned host stack frame size (56 + frame_bytes_ must be 16-byte aligned).
    if (!seg_caches_.empty()) {
        int need = kSegCacheBaseOff + (int)seg_caches_.size() * 24;
        frame_bytes_ = ((need + 8 + 15) & ~15) - 8;
    }

    // Validate mul -> UMULH pairs: ensure R11 is never clobbered between mul_idx and umulh_idx.
    for (auto [m_idx, u_idx] : mul_umulh_cands) {
        bool ok = true;
        for (int k = m_idx + 1; k < u_idx; k++) {
            if (eff_in_[k] > 0) { ok = false; break; }
            const bpf_insn& ins = entry_pc[k];
            uint8_t c = ins.code & 0x07;
            uint8_t op = ins.code & 0xf0;
            if (c == BPF_LD && (ins.code & 0xe0) == BPF_IMM && (ins.code & 0x18) == BPF_DW) {
                k++;
                continue;
            }
            if (c == BPF_ALU || c == BPF_ALU64) {
                if (op == BPF_DIV || op == BPF_MOD) { ok = false; break; }
                continue;
            }
            if (c == BPF_LDX || c == BPF_ST || c == BPF_STX) {
                uint8_t mode = ins.code & 0xe0;
                if ((mode == BPF_MEM || (c == BPF_LDX && mode == BPF_MEMSX)) &&
                    (coalesce_plan_[k].mode == 2 || coalesce_plan_[k].mode == 3)) {
                    continue;
                }
                ok = false;
                break;
            }
            if (c == BPF_JMP || c == BPF_JMP32) {
                // Allow only fused jcc +1 (skip1 followed by mov) or inline non-UMULH softfp calls.
                if (is_cond_jmp_skip1(ins) && k + 1 < u_idx && is_simple_mov(entry_pc[k + 1])) continue;
                if (c == BPF_JMP && op == BPF_CALL && (ins.code & 0x08) == BPF_K &&
                    ins.src_reg == 2 && is_inline_softfp((uint32_t)ins.imm) &&
                    (uint32_t)ins.imm != BPF_FP_UMULH) {
                    continue;
                }
                ok = false;
                break;
            }
            ok = false;
            break;
        }
        if (ok) {
            mul_plan_[m_idx] = 1;
            mul_plan_[u_idx] = 2;
        }
    }
}

// ---------------------------------------------------------------------------
// ALU (unified for ALU64 and ALU32) -- direct physical-register emission
// ---------------------------------------------------------------------------

bool X86Emitter::emit_alu(const bpf_insn* insn, bool is_64) {
    bool prev_umulh = umulh_valid_;
    bool prev_adc_cf = adc_cf_valid_;
    uint8_t prev_adc_reg = adc_carry_reg_;

    bool is_x = (insn->code & 0x08) == BPF_X;
    uint8_t op = insn->code & 0xf0;
    uint8_t dst_x86 = BPF_REG_MAP[insn->dst_reg];
    uint8_t src_x86 = is_x ? BPF_REG_MAP[insn->src_reg] : 0;

    // ── MOV (off == 0): preserves RAX (umulh_valid_) and EFLAGS (unless imm==0 xor) ──
    if (op == BPF_MOV && insn->off == 0) {
        if (is_x) {
            if (!is_64) {
                mov_r32(dst_x86, src_x86);
                invalidate_reg_copy(insn->dst_reg);
            } else if (dst_x86 != src_x86) {
                mov_r64(dst_x86, src_x86);
                invalidate_reg_copy(insn->dst_reg);
                copy_of_[insn->dst_reg] = (int8_t)insn->src_reg;
            }
        } else {
            mov_r_imm(dst_x86, insn->imm, is_64);
            invalidate_reg_copy(insn->dst_reg);
            if (insn->imm == 0) {
                cf_valid_ = false;
                adc_cf_valid_ = false;
            }
        }
        on_reg_written_umulh(insn->dst_reg);
        if (insn->dst_reg == cf_sum_) cf_valid_ = false;
        if (insn->dst_reg == cf_op1_) cf_op1_ = 255;
        if (insn->dst_reg == cf_op2_) cf_op2_ = 255;
        if (insn->dst_reg == adc_carry_reg_) adc_cf_valid_ = false;
        return true;
    }

    cf_valid_ = false;
    cf_is_sub_ = false;
    adc_cf_valid_ = false;

    // ── NEG ──
    if (op == BPF_NEG) {
        neg_r(dst_x86, is_64);
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    }

    // ── MOV with sign-extension (off != 0) ──
    if (op == BPF_MOV) {
        if (is_x) {
            if (is_64) {
                switch (insn->off) {
                case 8:
                    emit8(rex(true, dst_x86 >= 8, false, src_x86 >= 8));
                    emit8(0x0F); emit8(0xBE); emit8(modrm(3, dst_x86 & 7, src_x86 & 7));
                    break;
                case 16:
                    emit8(rex(true, dst_x86 >= 8, false, src_x86 >= 8));
                    emit8(0x0F); emit8(0xBF); emit8(modrm(3, dst_x86 & 7, src_x86 & 7));
                    break;
                case 32:
                    emit8(rex(true, dst_x86 >= 8, false, src_x86 >= 8));
                    emit8(0x63); emit8(modrm(3, dst_x86 & 7, src_x86 & 7));
                    break;
                default: return false;
                }
            } else {
                switch (insn->off) {
                case 8:
                    if (dst_x86 >= 8 || src_x86 >= 4)
                        emit8(rex(false, dst_x86 >= 8, false, src_x86 >= 8));
                    emit8(0x0F); emit8(0xBE); emit8(modrm(3, dst_x86 & 7, src_x86 & 7));
                    break;
                case 16:
                    if (dst_x86 >= 8 || src_x86 >= 8)
                        emit8(rex(false, dst_x86 >= 8, false, src_x86 >= 8));
                    emit8(0x0F); emit8(0xBF); emit8(modrm(3, dst_x86 & 7, src_x86 & 7));
                    break;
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
                mov_r_imm(dst_x86, (int32_t)val, true);
            } else {
                switch (insn->off) {
                case 8:  val = (uint32_t)(int32_t)(int8_t)val; break;
                case 16: val = (uint32_t)(int32_t)(int16_t)val; break;
                default: return false;
                }
                mov_r_imm(dst_x86, (int32_t)(uint32_t)val, false);
            }
        }
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    }

    // ── END (byte-swap / zero-extend) ──
    if (op == BPF_END) {
        umulh_valid_ = false;
        if (is_64) {
            rax_cached_slot_ = -1;
            load_bpf(insn->dst_reg, X86::RAX);
            switch (insn->imm) {
            case 16:
                emit8(0x66); emit8(0xC1); emit8(0xC0); emit8(0x08);
                emit8(0x0F); emit8(0xB7); emit8(0xC0);
                break;
            case 32:
                emit8(0x0F); emit8(0xC8);
                break;
            case 64:
                emit8(0x48); emit8(0x0F); emit8(0xC8);
                break;
            default: return false;
            }
            store_bpf(insn->dst_reg, X86::RAX);
        } else {
            if (!is_x && insn->imm == 64) return true;
            if (is_x) {
                rax_cached_slot_ = -1;
                load_bpf(insn->dst_reg, X86::RAX);
                switch (insn->imm) {
                case 16:
                    emit8(0x66); emit8(0xC1); emit8(0xC0); emit8(0x08);
                    emit8(0x0F); emit8(0xB7); emit8(0xC0);
                    break;
                case 32:
                    emit8(0x0F); emit8(0xC8);
                    break;
                default: return false;
                }
                store_bpf(insn->dst_reg, X86::RAX);
            } else {
                switch (insn->imm) {
                case 16: alu_ri(4, dst_x86, 0xFFFF, false); break;
                case 32: mov_r32(dst_x86, dst_x86); break;
                default: return false;
                }
            }
        }
        invalidate_reg_copy(insn->dst_reg);
        return true;
    }

    // ── Peephole: no-op operations ──
    if (!is_x) {
        if ((insn->imm == 0 && (op == BPF_ADD || op == BPF_SUB || op == BPF_OR ||
             op == BPF_XOR || op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)) ||
            (insn->imm == 1 && (op == BPF_MUL || op == BPF_DIV))) {
            if (!is_64) {
                mov_r32(dst_x86, dst_x86);
                on_reg_written_umulh(insn->dst_reg);
                invalidate_reg_copy(insn->dst_reg);
            }
            return true;
        }
    }

    // ── Direct register arithmetic / logic / shift ──
    constexpr uint8_t shift_mask_64 = 0x3F;
    constexpr uint8_t shift_mask_32 = 0x1F;

    switch (op) {
    case BPF_ADD: {
        int8_t old_copy = copy_of_[insn->dst_reg];
        if (is_x && is_64 && prev_adc_cf && insn->src_reg == prev_adc_reg &&
            insn->dst_reg != prev_adc_reg) {
            // Hardware CF holds exact 0/1 value of prev_adc_reg: use `adc dst, 0` to break setb->movzx latency!
            alu_ri(2, dst_x86, 0, true);
            on_reg_written_umulh(insn->dst_reg);
            invalidate_reg_copy(insn->dst_reg);
            return true;
        }
        if (is_x) alu_rr(0x01, dst_x86, src_x86, is_64);
        else      alu_ri(0, dst_x86, insn->imm, is_64);
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        if (is_x && insn->dst_reg != insn->src_reg) {
            cf_valid_ = true;
            cf_is_sub_ = false;
            cf_sum_ = insn->dst_reg;
            cf_op1_ = (old_copy >= 0 && old_copy != insn->dst_reg) ? (uint8_t)old_copy : 255;
            cf_op2_ = insn->src_reg;
            cf_is_64_ = is_64;
        }
        return true;
    }
    case BPF_SUB: {
        int8_t old_copy = copy_of_[insn->dst_reg];
        if (is_x) alu_rr(0x29, dst_x86, src_x86, is_64);
        else      alu_ri(5, dst_x86, insn->imm, is_64);
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        if (is_x && old_copy >= 0 && old_copy != insn->dst_reg && insn->dst_reg != insn->src_reg) {
            // sub dst, src sets CF=1 iff old_dst < src (unsigned).
            cf_valid_ = true;
            cf_is_sub_ = true;
            cf_sum_ = 255;
            cf_op1_ = (uint8_t)old_copy;
            cf_op2_ = insn->src_reg;
            cf_is_64_ = is_64;
        }
        return true;
    }
    case BPF_OR:  is_x ? alu_rr(0x09, dst_x86, src_x86, is_64) : alu_ri(1, dst_x86, insn->imm, is_64); on_reg_written_umulh(insn->dst_reg); invalidate_reg_copy(insn->dst_reg); return true;
    case BPF_AND: is_x ? alu_rr(0x21, dst_x86, src_x86, is_64) : alu_ri(4, dst_x86, insn->imm, is_64); on_reg_written_umulh(insn->dst_reg); invalidate_reg_copy(insn->dst_reg); return true;
    case BPF_XOR: is_x ? alu_rr(0x31, dst_x86, src_x86, is_64) : alu_ri(6, dst_x86, insn->imm, is_64); on_reg_written_umulh(insn->dst_reg); invalidate_reg_copy(insn->dst_reg); return true;
    case BPF_MUL:
        if (is_x && is_64 && cur_bpf_idx_ >= 0 && (size_t)cur_bpf_idx_ < mul_plan_.size() &&
            mul_plan_[cur_bpf_idx_] == 1) {
            // Paired with a later BPF_FP_UMULH: single hardware mul produces lo -> dst and hi -> R11.
            if (insn->dst_reg != 5) mov_r64(X86::RCX, X86::RDX);
            mov_r64(X86::RAX, dst_x86);
            uint8_t mul_src = (insn->dst_reg != 5 && insn->src_reg == 5) ? X86::RCX
                            : (insn->dst_reg == 5 && insn->src_reg == 5) ? X86::RAX
                            : src_x86;
            emit8(rex(true, false, false, mul_src >= 8));
            emit8(0xF7); emit8(modrm(3, 4, mul_src & 7));   // mul mul_src
            mov_r64(X86::R11, X86::RDX);                    // hi -> R11
            mov_r64(dst_x86, X86::RAX);                     // lo -> dst
            if (insn->dst_reg != 5) mov_r64(X86::RDX, X86::RCX);
            rax_cached_slot_ = -1;
            r11_cached_slot_ = -1;
            r11_holds_mul_hi_ = true;
            umulh_valid_ = false;
            invalidate_reg_copy(insn->dst_reg);
            return true;
        }
        if (is_x && is_64 && prev_umulh) {
            bool match_ab = ((insn->dst_reg == umulh_a1_ || insn->dst_reg == umulh_a2_) &&
                             (insn->src_reg == umulh_b1_ || insn->src_reg == umulh_b2_));
            bool match_ba = ((insn->dst_reg == umulh_b1_ || insn->dst_reg == umulh_b2_) &&
                             (insn->src_reg == umulh_a1_ || insn->src_reg == umulh_a2_));
            if (match_ab || match_ba) {
                // RAX still holds lo = r1 * r2 from the preceding BPF_FP_UMULH!
                mov_r64(dst_x86, X86::RAX);
                on_reg_written_umulh(insn->dst_reg);
                invalidate_reg_copy(insn->dst_reg);
                return true;
            }
        }
        is_x ? imul_rr(dst_x86, src_x86, is_64) : imul_ri(dst_x86, insn->imm, is_64);
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    case BPF_LSH:
        if (is_x) { mov_r64(X86::RCX, src_x86); shift_r_cl(4, dst_x86, is_64); }
        else      { shift_r_imm(4, dst_x86, (uint8_t)(insn->imm & (is_64 ? shift_mask_64 : shift_mask_32)), is_64); }
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    case BPF_RSH:
        if (is_x) { mov_r64(X86::RCX, src_x86); shift_r_cl(5, dst_x86, is_64); }
        else      { shift_r_imm(5, dst_x86, (uint8_t)(insn->imm & (is_64 ? shift_mask_64 : shift_mask_32)), is_64); }
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    case BPF_ARSH:
        if (is_x) { mov_r64(X86::RCX, src_x86); shift_r_cl(7, dst_x86, is_64); }
        else      { shift_r_imm(7, dst_x86, (uint8_t)(insn->imm & (is_64 ? shift_mask_64 : shift_mask_32)), is_64); }
        on_reg_written_umulh(insn->dst_reg);
        invalidate_reg_copy(insn->dst_reg);
        return true;
    case BPF_DIV: {
        umulh_valid_ = false;
        invalidate_reg_copy(insn->dst_reg);
        if (!is_x) {
            if (insn->imm == 0) {
                mov_r_imm(dst_x86, 0, is_64);
                return true;
            }
            if (insn->off == 0 && insn->imm > 0 && (insn->imm & (insn->imm - 1)) == 0) {
                shift_r_imm(5, dst_x86, (uint8_t)__builtin_ctz(insn->imm), is_64);
                return true;
            }
            rax_cached_slot_ = -1;
            load_bpf(insn->dst_reg, X86::RAX);
            emit8(0x48); emit8(0xC7); emit8(0xC1); emit32(insn->imm);  // mov rcx, imm32
        } else {
            rax_cached_slot_ = -1;
            load_bpf(insn->dst_reg, X86::RAX);
            load_bpf(insn->src_reg, X86::RCX);
        }
        r11_cached_slot_ = -1;
        emit_inline_div(is_64, insn->off == 0, false);
        store_bpf(insn->dst_reg, X86::RAX);
        return true;
    }
    case BPF_MOD: {
        umulh_valid_ = false;
        invalidate_reg_copy(insn->dst_reg);
        if (!is_x) {
            if (insn->imm == 0) {
                if (!is_64) mov_r32(dst_x86, dst_x86);
                return true;
            }
            if (insn->off == 0 && insn->imm > 0 && (insn->imm & (insn->imm - 1)) == 0) {
                alu_ri(4, dst_x86, insn->imm - 1, is_64);
                return true;
            }
            rax_cached_slot_ = -1;
            load_bpf(insn->dst_reg, X86::RAX);
            emit8(0x48); emit8(0xC7); emit8(0xC1); emit32(insn->imm);
        } else {
            rax_cached_slot_ = -1;
            load_bpf(insn->dst_reg, X86::RAX);
            load_bpf(insn->src_reg, X86::RCX);
        }
        r11_cached_slot_ = -1;
        emit_inline_div(is_64, insn->off == 0, true);
        store_bpf(insn->dst_reg, X86::RAX);
        return true;
    }
    default: return false;
    }
}

// ---------------------------------------------------------------------------
// LD: load 64-bit immediate
// ---------------------------------------------------------------------------

bool X86Emitter::emit_ld(const bpf_insn* insn) {
    cf_valid_ = false;
    adc_cf_valid_ = false;
    umulh_valid_ = false;
    uint8_t mode = insn->code & 0xe0;
    uint8_t sz = insn->code & 0x18;
    if (mode != BPF_IMM || sz != BPF_DW) return false;
    if (insn->dst_reg >= 10) return false;

    uint64_t imm64 = (uint64_t)(uint32_t)(insn + 1)->imm << 32 | (uint32_t)insn->imm;
    mov_r_imm64(BPF_REG_MAP[insn->dst_reg], imm64);
    invalidate_reg_copy(insn->dst_reg);
    return true;
}

// ---------------------------------------------------------------------------
// LDX: load from memory with inline TLB
// ---------------------------------------------------------------------------

bool X86Emitter::emit_ldx(const bpf_insn* insn,
                            std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    uint8_t mode = insn->code & 0xe0;
    uint8_t size_field = insn->code & 0x18;
    if (mode != BPF_MEM && mode != BPF_MEMSX) return false;
    if (mode == BPF_MEMSX && size_field == BPF_DW) return false;
    if (insn->dst_reg >= 10) return false;

    int access_size;
    switch (size_field) {
    case BPF_DW: access_size = 8; break;
    case BPF_W:  access_size = 4; break;
    case BPF_H:  access_size = 2; break;
    case BPF_B:  access_size = 1; break;
    default: return false;
    }

    uint8_t dst = BPF_REG_MAP[insn->dst_reg];
    if (insn->src_reg == 10 && mode == BPF_MEM && (size_field == BPF_DW || size_field == BPF_W)) {
        if (const XmmSpillSlot* xs = find_xmm_spill(insn->off)) {
            if (xs->is_dw) sse_movq_r64_xmm(dst, xs->xmm);
            else           sse_movd_r32_xmm(dst, xs->xmm);
            on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
            return true;
        }
    }
    if (coalesce_plan_[bpf_index].mode != 0) {
        uint8_t base_x86 = emit_coalesced_base(coalesce_plan_[bpf_index]);
        emit_ldx_at_base(base_x86, mode, size_field, dst, (int32_t)insn->off);
        on_reg_written(insn->dst_reg, /*preserves_flags=*/true);
        return true;
    }

    umulh_valid_ = false;
    invalidate_flags();
    auto ctx = begin_mem_access(BPF_REG_MAP[insn->src_reg], insn->off, access_size, /*is_write=*/false);
    emit_ldx_at_rax(mode, size_field, dst, 0);
    finish_mem_access(ctx, abort_patches, bpf_index);
    invalidate_reg_copy(insn->dst_reg);
    return true;
}

// ---------------------------------------------------------------------------
// ST: store immediate to memory with inline TLB
// ---------------------------------------------------------------------------

bool X86Emitter::emit_st(const bpf_insn* insn,
                           std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    uint8_t mode = insn->code & 0xe0;
    uint8_t size_field = insn->code & 0x18;
    if (mode != BPF_MEM) return false;

    int access_size;
    switch (size_field) {
    case BPF_DW: access_size = 8; break;
    case BPF_W:  access_size = 4; break;
    case BPF_H:  access_size = 2; break;
    case BPF_B:  access_size = 1; break;
    default: return false;
    }

    if (coalesce_plan_[bpf_index].mode != 0) {
        uint8_t base_x86 = emit_coalesced_base(coalesce_plan_[bpf_index]);
        emit_st_at_base(base_x86, size_field, insn->imm, (int32_t)insn->off);
        return true;
    }

    umulh_valid_ = false;
    invalidate_flags();
    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, access_size, /*is_write=*/true);
    emit_st_at_rax(size_field, insn->imm, 0);
    finish_mem_access(ctx, abort_patches, bpf_index);
    return true;
}

// ---------------------------------------------------------------------------
// STX: store register to memory with inline TLB
// ---------------------------------------------------------------------------

bool X86Emitter::emit_stx(const bpf_insn* insn,
                            std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    uint8_t mode = insn->code & 0xe0;
    uint8_t size_field = insn->code & 0x18;
    if (mode == BPF_ATOMIC) return emit_stx_atomic(insn, abort_patches, bpf_index);
    if (mode != BPF_MEM) return false;

    int access_size;
    switch (size_field) {
    case BPF_DW: access_size = 8; break;
    case BPF_W:  access_size = 4; break;
    case BPF_H:  access_size = 2; break;
    case BPF_B:  access_size = 1; break;
    default: return false;
    }

    uint8_t src = BPF_REG_MAP[insn->src_reg];
    if (insn->dst_reg == 10 && (size_field == BPF_DW || size_field == BPF_W)) {
        if (const XmmSpillSlot* xs = find_xmm_spill(insn->off)) {
            if (xs->is_dw) sse_movq_xmm_r64(xs->xmm, src);
            else           sse_movd_xmm_r32(xs->xmm, src);
            return true;
        }
    }
    if (coalesce_plan_[bpf_index].mode != 0) {
        uint8_t base_x86 = emit_coalesced_base(coalesce_plan_[bpf_index]);
        emit_stx_at_base(base_x86, size_field, src, (int32_t)insn->off);
        return true;
    }

    umulh_valid_ = false;
    invalidate_flags();
    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, access_size, /*is_write=*/true);
    emit_stx_at_rax(size_field, src, 0);
    finish_mem_access(ctx, abort_patches, bpf_index);
    return true;
}

// ---------------------------------------------------------------------------
// STX atomic: locked read-modify-write
// ---------------------------------------------------------------------------

bool X86Emitter::emit_stx_atomic(const bpf_insn* insn,
                                    std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    reset_block_state();
    uint8_t size_field = insn->code & 0x18;
    if (size_field != BPF_DW && size_field != BPF_W) return false;

    bool is_dw = (size_field == BPF_DW);
    int access_size = is_dw ? 8 : 4;

    auto ctx = begin_mem_access(BPF_REG_MAP[insn->dst_reg], insn->off, access_size, /*is_write=*/true);

    // 从映射寄存器加载源值到 RCX（BPF 映射寄存器在 begin_mem_access 后安全）
    load_bpf(insn->src_reg, X86::RCX);

    // host 指针转移到 R11：RAX 留作 cmpxchg 的隐式比较寄存器，RDX 是 BPF r5 的映射
    emit8(0x49); emit8(0x89); emit8(0xC3);  // mov r11, rax

    // CAS 循环（or/and/xor|fetch）拿 RDX 做临时寄存器，先写回 vm->reg[5]
    store_r64((int32_t)(off_reg_ + 5 * 8), X86::RDX);

    int32_t atom_op = insn->imm;
    bool ok = true;

    if (atom_op == (BPF_OR  | BPF_FETCH) ||
        atom_op == (BPF_AND | BPF_FETCH) ||
        atom_op == (BPF_XOR | BPF_FETCH)) {
        uint8_t alu_opcode = ((atom_op & ~BPF_FETCH) == BPF_OR)  ? 0x09
                            : ((atom_op & ~BPF_FETCH) == BPF_AND) ? 0x21
                            : 0x31;

        // CAS loop: load current, compute new, cmpxchg
        size_t loop_start = size();

        // mov rax, [r11]
        if (is_dw) {
            emit8(0x49); emit8(0x8B); emit8(0x03);
        } else {
            emit8(0x41); emit8(0x8B); emit8(0x03);
        }

        // mov rdx, rax (save old value, use RDX as temp — it will be restored later)
        // 注意：这里会覆盖 BPF r5(RDX)，但原子 FETCH 操作后会把旧值写入 src_reg
        if (is_dw) emit8(0x48);
        emit8(0x89); emit8(0xC2);  // mov rdx, rax
        // alu rdx, rcx (compute new value)
        if (is_dw) emit8(0x48);
        emit8(alu_opcode); emit8(0xCA);  // op rdx, rcx

        // lock cmpxchg [r11], rdx
        emit8(0xF0);
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(0x0F); emit8(0xB1); emit8(0x13);  // cmpxchg [r11], rdx

        // jnz loop
        emit8(0x75);
        emit8(0);
        auto loop_end = size();
        int8_t rel = (int8_t)(loop_start - loop_end);
        data()[loop_end - 1] = (uint8_t)rel;

        // FETCH: 将旧值 (RAX) 写入 src_reg
        store_bpf(insn->src_reg, X86::RAX);
    } else switch (atom_op) {
    case BPF_ADD | BPF_FETCH:
        // lock xadd [r11], rcx
        emit8(0xF0);
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(0x0F); emit8(0xC1); emit8(0x0B);  // xadd [r11], rcx
        store_bpf(insn->src_reg, X86::RCX);
        break;
    case BPF_ADD:
        // lock add [r11], rcx
        emit8(0xF0);
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(0x01); emit8(0x0B);  // add [r11], rcx
        break;

    case BPF_OR:
    case BPF_AND:
    case BPF_XOR: {
        uint8_t opcode = (atom_op == BPF_OR) ? 0x09
                       : (atom_op == BPF_AND) ? 0x21
                       : 0x31;
        emit8(0xF0);
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(opcode); emit8(0x0B);  // op [r11], rcx
        break;
    }

    case BPF_XCHG:
        // xchg [r11], rcx
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(0x87); emit8(0x0B);  // xchg [r11], rcx
        store_bpf(insn->src_reg, X86::RCX);
        break;

    case BPF_CMPXCHG:
        // RAX = BPF r0 for cmpxchg
        load_bpf(0, X86::RAX);
        emit8(0xF0);
        if (is_dw) emit8(0x49); else emit8(0x41);
        emit8(0x0F); emit8(0xB1); emit8(0x0B);  // lock cmpxchg [r11], rcx
        if (!is_dw) {
            // 成功路径 RAX 不被写，需按 RFC 9669 零扩展（失败路径 eax<-mem 硬件已清零，幂等）
            emit8(0x89); emit8(0xC0);  // mov eax, eax
        }
        store_bpf(0, X86::RAX);
        break;

    default:
        ok = false;
        break;
    }

    // 统一恢复 RDX (BPF r5) 并完成内存访问
    load_r64(X86::RDX, (int32_t)(off_reg_ + 5 * 8));
    finish_mem_access(ctx, abort_patches, bpf_index);
    return ok;
}

// ---------------------------------------------------------------------------
// Conditional jumps
// ---------------------------------------------------------------------------

bool X86Emitter::jmp_load_operands(const bpf_insn* insn, bool is_64, uint8_t& x86_cc) {
    uint8_t op = insn->code & 0xf0;
    bool is_x = (insn->code & 0x08) == BPF_X;

    if (is_64) {
        if (op == BPF_JA || op == BPF_CALL || op == BPF_EXIT) return false;
    } else {
        if (op == BPF_JA) return false;
    }

    bool is_test = false;
    switch (op) {
    case BPF_JEQ:  x86_cc = 0x84; break;
    case BPF_JNE:  x86_cc = 0x85; break;
    case BPF_JGT:  x86_cc = 0x87; break;
    case BPF_JGE:  x86_cc = 0x83; break;
    case BPF_JLT:  x86_cc = 0x82; break;
    case BPF_JLE:  x86_cc = 0x86; break;
    case BPF_JSGT: x86_cc = 0x8F; break;
    case BPF_JSGE: x86_cc = 0x8D; break;
    case BPF_JSLT: x86_cc = 0x8C; break;
    case BPF_JSLE: x86_cc = 0x8E; break;
    case BPF_JSET: x86_cc = 0x85; is_test = true; break;
    default: return false;
    }

    uint8_t dst_x86 = BPF_REG_MAP[insn->dst_reg];
    if (is_test) {
        if (is_x) {
            test_rr(dst_x86, BPF_REG_MAP[insn->src_reg], is_64);
        } else {
            test_ri(dst_x86, insn->imm, is_64);
        }
    } else {
        if (is_x) {
            alu_rr(0x39, dst_x86, BPF_REG_MAP[insn->src_reg], is_64);
        } else {
            alu_ri(7, dst_x86, insn->imm, is_64);
        }
    }
    return true;
}

bool X86Emitter::emit_jmp(const bpf_insn* insn, int current_index, bool is_64,
                            std::vector<JumpPlaceholder>& placeholders) {
    cf_valid_ = false;
    adc_cf_valid_ = false;
    umulh_valid_ = false;
    uint8_t x86_cc = 0;
    if (!jmp_load_operands(insn, is_64, x86_cc)) return false;

    size_t jcc_off = size();
    jcc_rel32(x86_cc);

    int target = current_index + 1 + insn->off;
    placeholders.push_back({jcc_off, target, PlaceholderKind::Conditional});
    return true;
}

// ---------------------------------------------------------------------------
// Unconditional jumps
// ---------------------------------------------------------------------------

// deopt 前置:vm->pc_ = imm64。配合越界跳转桩(emit 后紧跟跳 flush_and_exit 的 ja)
void X86Emitter::emit_set_pc_imm(uint64_t gpa) {
    rax_cached_slot_ = -1;
    cf_valid_ = false;
    adc_cf_valid_ = false;
    umulh_valid_ = false;
    mov_rax_imm64(gpa);
    store_r64((int32_t)off_pc_, X86::RAX);          // vm->pc_ = rax
}

// 越界条件跳转的 deopt:条件成立走桩(写 vm->pc_ 后跳 flush_and_exit,由 patch 阶段
// 把占位符改到 flush_and_exit),不成立反转 jcc 跳过桩顺序继续。不能无条件先写 pc_:
// 条件不成立时留下脏 pc_,后续任意退出路径都会把它当真。
bool X86Emitter::emit_jmp_deopt(const bpf_insn* insn, bool is_64, uint64_t target_gpa,
                                std::vector<JumpPlaceholder>& placeholders) {
    rax_cached_slot_ = -1;
    cf_valid_ = false;
    adc_cf_valid_ = false;
    umulh_valid_ = false;
    // 与 emit_jmp 相同的操作数装载 + cmp/test,拿到条件码后按反转语义发射
    uint8_t x86_cc = 0;
    if (!jmp_load_operands(insn, is_64, x86_cc)) return false;
    // 桩体 = movabs rax,imm64(10) + mov [rbp+off_pc],rax(7) + jmp rel32(5)
    const uint8_t stub_bytes = 10 + 7 + 5;
    // jcc 取反(x86 两字节条件码低半字节成对,^1 即取反) rel8 跳过桩
    emit8(0x70 | ((x86_cc ^ 1) & 0x0F));
    emit8(stub_bytes);
    mov_rax_imm64(target_gpa);
    store_r64((int32_t)off_pc_, X86::RAX);
    size_t jmp_off = size();
    jmp_rel32();
    placeholders.push_back({jmp_off, -1, PlaceholderKind::Unconditional, /*deopt=*/true});
    return true;
}

void X86Emitter::emit_ja(const bpf_insn* insn, int current_index,
                           std::vector<JumpPlaceholder>& placeholders) {
    reset_block_state();
    size_t jmp_off = size();
    jmp_rel32();
    int target = current_index + 1 + insn->off;
    placeholders.push_back({jmp_off, target, PlaceholderKind::Unconditional});
}

void X86Emitter::emit_ja32(const bpf_insn* insn, int current_index,
                             std::vector<JumpPlaceholder>& placeholders) {
    reset_block_state();
    size_t jmp_off = size();
    jmp_rel32();
    int target = current_index + 1 + insn->imm;
    placeholders.push_back({jmp_off, target, PlaceholderKind::Unconditional});
}

// ---------------------------------------------------------------------------
// CALL syscall (src_reg==0)
//
// Syscall 可能读写任意 BPF 寄存器，所以需要完整 flush + reload。
// ---------------------------------------------------------------------------

void X86Emitter::emit_call_syscall(const bpf_insn* insn, int current_index,
                                      uint64_t entry_gpa) {
    reset_block_state();
    flush_to_vm();

    // 保存当前 pc（guest 地址）到 vm->pc
    uint64_t insn_gpa = entry_gpa + (uint64_t)current_index * sizeof(bpf_insn);
    mov_rax_imm64(insn_gpa);
    emit8(0x48); emit8(0x89); emit8(0x85); emit32((uint32_t)off_pc_);  // mov [rbp+off_pc], rax

    // 调用 helper_do_syscall(vm*, call_id)
    mov_r64(X86::RDI, X86::RBP);
    emit8(0xBE); emit32((uint32_t)insn->imm);                 // mov esi, call_id
    call_helper(helpers_->do_syscall);

    // 检查返回值
    test_al_al();
    size_t jz_off = size();
    emit8(0x0F); emit8(0x84); emit32(0);  // JZ .vm_exit
    patch_branch_cond(jz_off, vm_exit_offset);

    reload_from_vm();
    emit_invalidate_seg_caches();
}

// ---------------------------------------------------------------------------
// CALL softfp_slow — FP 虚拟指令（src_reg=2）的 JIT 回退路径。
//
// 当 emit_call_softfp 无法原生 lower（如 x86 缺少 AVX-512 的 uint fp<->int 转换）
// 时走此路径：flush 寄存器 -> 调 helper_do_softfp(vm*, call_id) -> reload。
//
// 与 emit_call_syscall 结构相同，但调 do_softfp（只读 r1/r2、写 r0，不会导致
// VM exit），故无需检查返回值——helper_do_softfp 无条件返回 true。
// ---------------------------------------------------------------------------
void X86Emitter::emit_call_softfp_slow(const bpf_insn* insn, int current_index,
                                         uint64_t entry_gpa) {
    reset_block_state();
    flush_to_vm();

    // 保存当前 pc（guest 地址）到 vm->pc
    uint64_t insn_gpa = entry_gpa + (uint64_t)current_index * sizeof(bpf_insn);
    mov_rax_imm64(insn_gpa);
    store_r64((int32_t)off_pc_, X86::RAX);

    // 调用 helper_do_softfp(vm*, call_id)
    mov_r64(X86::RDI, X86::RBP);
    emit8(0xBE); emit32((uint32_t)insn->imm);                 // mov esi, call_id
    call_helper(helpers_->do_softfp);

    // do_softfp 只写 r0、不改其他寄存器语义外的东西，但 reload 以保持一致与安全。
    reload_from_vm();
    emit_invalidate_seg_caches();
}

// ---------------------------------------------------------------------------
// 虚拟浮点指令的 JIT 实现（x86_64）。
//
// 寄存器驻留：JIT 把全部 11 个 BPF 寄存器常驻在 x86 物理寄存器，纯计算路径
// 不碰 vm->reg[]。故到一条 BPF_FP_* 时 r1/r2/r0 已在 R9/R10/R8，直接读
// -> SSE 运算 -> 写回 R8 即可，无需 flush/reload 或退 JIT。
// scratch：RAX/RCX（整数）、xmm0/xmm1（浮点），均 caller-saved。
//
// float 的位模式也按 i64 整体搬（与 do_softfp 传位方式一致），低 32 位有效、
// 高位为 0，不影响算术结果。
//
// 返回 true 表示已用原生指令处理；false 表示交给通用 syscall 路径（do_softfp）。
// ---------------------------------------------------------------------------

bool X86Emitter::emit_call_softfp(const bpf_insn* insn) {
    const uint32_t imm = (uint32_t)insn->imm;
    if (!is_inline_softfp(imm)) return false;

    if (imm == BPF_FP_UMULH && cur_bpf_idx_ >= 0 &&
        (size_t)cur_bpf_idx_ < mul_plan_.size() && mul_plan_[cur_bpf_idx_] == 2) {
        // Paired with earlier BPF_MUL: high 64-bit product already in R11!
        mov_r64(X86::R8, X86::R11);
        r11_holds_mul_hi_ = false;
        umulh_valid_ = false;
        invalidate_reg_copy(0);
        if (cf_sum_ == 0) cf_valid_ = false;
        if (cf_op1_ == 0) cf_op1_ = 255;
        if (cf_op2_ == 0) cf_op2_ = 255;
        if (adc_carry_reg_ == 0) adc_cf_valid_ = false;
        return true;
    }

    int8_t c1 = copy_of_[1], c2 = copy_of_[2];
    rax_cached_slot_ = -1;
    cf_valid_ = false;
    adc_cf_valid_ = false;
    umulh_valid_ = false;
    invalidate_reg_copy(0);
    if (imm == BPF_FP_UMULH) invalidate_reg_copy(5);

    // BPF 寄存器 -> x86 寄存器（与 BPF_REG_MAP 一致）。
    const uint8_t R_R0 = X86::R8;   // 结果
    const uint8_t R_R1 = X86::R9;   // 操作数 a
    const uint8_t R_R2 = X86::R10;  // 操作数 b
    const uint8_t X0 = 0;           // xmm0
    const uint8_t X1 = 1;           // xmm1
    const uint8_t X2 = 2;           // xmm2（掩码暂存）

    // 双精度二元算术：xmm0 = a (op) b
    auto emit_d_binop = [&](uint8_t op) {
        sse_movq_xmm_r64(X0, R_R1);
        sse_movq_xmm_r64(X1, R_R2);
        sse_alu_scalar(0xF2, op, X0, X1);   // xmm0 (op)= xmm1
        sse_movq_r64_xmm(R_R0, X0);
    };
    // 单精度二元算术（操作数位模式仍在 R9/R10 低 32 位，movq 整体搬无碍）。
    auto emit_f_binop = [&](uint8_t op) {
        sse_movq_xmm_r64(X0, R_R1);
        sse_movq_xmm_r64(X1, R_R2);
        sse_alu_scalar(0xF3, op, X0, X1);
        // 结果在 xmm0 低 32 位；movd 取低 32 位到 RAX，再零扩展搬进 R8。
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
    };
    // 比较：GCC 软浮点 ABI 返回 int 三态（<0/=0/>0）。用 UCOMISx 设 EFLAGS
    // （UCOMI 对无序不触发 #IA，仅置 PF=1）。UCOMISD EFLAGS 真值表：
    //     a > b      -> ZF=0, CF=0      a == b    -> ZF=1, CF=0
    //     a < b      -> ZF=0, CF=1      无序(NaN) -> ZF=1, CF=1
    // 先置默认结果 1（仅 a>b 落到此值），再按 ZF->0、CF->-1 顺序覆盖：
    //   * a>b：JE/JB 都不跳，r8d 保持 1。
    //   * a==b：JE 命中->r8d=0。
    //   * a<b：JE 不跳(ZF=0)、JB 命中(CF=1)->r8d=-1。
    //   * 无序：JE 命中(ZF=1)->r8d=0（与 do_softfp 一致：NaN 视作相等->0）。
    // 故无序返回 0，而非默认 1——这点与下方各分支语义吻合。
    auto emit_cmp = [&](bool is_double) {
        sse_movq_xmm_r64(X0, R_R1);   // xmm0 = a
        sse_movq_xmm_r64(X1, R_R2);   // xmm1 = b
        if (is_double) sse_ucomisd(X0, X1);  // 比较 a, b
        else           sse_ucomiss(X0, X1);
        emit8(0x41); emit8(0xB8); emit32(1);          // mov r8d, 1
        size_t jz_off = size();
        emit8(0x0F); emit8(0x84); emit32(0);          // JE .eq (rel32, ZF=1)
        size_t jb_off = size();
        emit8(0x0F); emit8(0x82); emit32(0);          // JB .lt (rel32, CF=1)
        // .gt：fall-through（r8d 已是 1）-> JMP .done
        size_t gt_jmp = size();
        emit8(0xE9); emit32(0);                        // JMP .done
        // .eq: r8d = 0
        size_t eq_off = size();
        patch_branch_cond(jz_off, eq_off);
        emit8(0x41); emit8(0xB8); emit32(0);
        size_t eq_jmp = size();
        emit8(0xE9); emit32(0);                        // JMP .done
        // .lt: r8d = -1
        size_t lt_off = size();
        patch_branch_cond(jb_off, lt_off);
        emit8(0x41); emit8(0xB8); emit32((uint32_t)-1);
        // .done：.lt 是最后一块，直接 fall-through 即到 .done，故无需再发 JMP。
        size_t done_off = size();
        patch_branch_uncond(gt_jmp, done_off);
        patch_branch_uncond(eq_jmp, done_off);
    };
    // 无序判定（__unordXX2）：任一操作数为 NaN -> r0=1，否则 r0=0。
    // UCOMISx 之后 PF=1 表示无序（NaN）。先默认 0（有序），PF=1 时覆盖成 1：
    //   mov r8d, 0          ; 默认有序
    //   JNP .done           ; PF=0(有序) 直接跳过（JNP = 0F 8B）
    //   mov r8d, 1          ; PF=1(无序)
    // .done:
    auto emit_unord = [&](bool is_double) {
        sse_movq_xmm_r64(X0, R_R1);   // xmm0 = a
        sse_movq_xmm_r64(X1, R_R2);   // xmm1 = b
        if (is_double) sse_ucomisd(X0, X1);
        else           sse_ucomiss(X0, X1);
        emit8(0x41); emit8(0xB8); emit32(0);          // mov r8d, 0（默认：有序）
        size_t jnp_off = size();
        emit8(0x0F); emit8(0x8B); emit32(0);          // JNP .done（PF=0 即有序时跳过）
        emit8(0x41); emit8(0xB8); emit32(1);          // mov r8d, 1（无序：有 NaN）
        patch_branch_cond(jnp_off, size());
    };

    switch (imm) {
    // —— 双精度算术 ——
    case BPF_FP_ADD_D: emit_d_binop(0x58); return true;
    case BPF_FP_SUB_D: emit_d_binop(0x5C); return true;
    case BPF_FP_MUL_D: emit_d_binop(0x59); return true;
    case BPF_FP_DIV_D: emit_d_binop(0x5E); return true;

    // —— 单精度算术 ——
    case BPF_FP_ADD_F: emit_f_binop(0x58); return true;
    case BPF_FP_SUB_F: emit_f_binop(0x5C); return true;
    case BPF_FP_MUL_F: emit_f_binop(0x59); return true;
    case BPF_FP_DIV_F: emit_f_binop(0x5E); return true;

    // —— 取负（异或符号位掩码）——
    case BPF_FP_NEG_D: {
        sse_movq_xmm_r64(X0, R_R1);
        // mov rcx, 0x8000000000000000 ; xmm1 = 该位模式 ; xorps
        emit8(0x48); emit8(0xB9); emit64(0x8000000000000000ULL);  // mov rcx, imm64
        sse_movq_xmm_r64(X1, X86::RCX);
        sse_xorps(X0, X1);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_NEG_F: {
        // 单精度符号位掩码在低 32 位；用 32 位搬运。
        sse_movd_xmm_r32(X0, R_R1);
        emit8(0xB9); emit32(0x80000000u);                          // mov ecx, imm32
        sse_movd_xmm_r32(X1, X86::RCX);
        sse_xorps(X0, X1);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— 平方根 ——
    case BPF_FP_SQRT_D: {
        sse_movq_xmm_r64(X0, R_R1);
        sse_sqrt_scalar(0xF2, X0, X0);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_SQRT_F: {
        sse_movd_xmm_r32(X0, R_R1);
        sse_sqrt_scalar(0xF3, X0, X0);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— 绝对值（清符号位：andps 0x7FFF...F）——
    case BPF_FP_FABS_D: {
        sse_movq_xmm_r64(X0, R_R1);
        emit8(0x48); emit8(0xB9); emit64(0x7FFFFFFFFFFFFFFFULL);  // mov rcx, 0x7FFF...F
        sse_movq_xmm_r64(X1, X86::RCX);
        sse_andps(X0, X1);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_FABS_F: {
        sse_movd_xmm_r32(X0, R_R1);
        emit8(0xB9); emit32(0x7FFFFFFFu);                          // mov ecx, 0x7FFFFFFF
        sse_movd_xmm_r32(X1, X86::RCX);
        sse_andps(X0, X1);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— copysign(x, y)：取 y 的符号位并到 x 上。
    //   (x & 0x7FFF...F) | (y & 0x8000...0)。xmm0=x, xmm1=y；
    //   先 andps 清 x 符号位，再把 y 的符号位 or 上去。 ——
    case BPF_FP_COPYSIGN_D: {
        sse_movq_xmm_r64(X0, R_R1);           // xmm0 = x
        sse_movq_xmm_r64(X1, R_R2);           // xmm1 = y
        emit8(0x48); emit8(0xB9); emit64(0x7FFFFFFFFFFFFFFFULL);  // mov rcx, mag_mask
        sse_movq_xmm_r64(X2, X86::RCX);
        sse_andps(X0, X2);                    // xmm0 = x 清符号位
        emit8(0x48); emit8(0xB9); emit64(0x8000000000000000ULL);  // mov rcx, sign_mask
        sse_movq_xmm_r64(X2, X86::RCX);
        sse_andps(X1, X2);                    // xmm1 = y 的符号位
        sse_orps(X0, X1);                     // xmm0 = 合并符号
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_COPYSIGN_F: {
        // 单精度：位模式在低 32 位。x->xmm0(低32)，y->xmm1(低32)。
        sse_movq_xmm_r64(X0, R_R1);           // 整 8 字节搬入（高位无所谓）
        sse_movq_xmm_r64(X1, R_R2);
        emit8(0xB9); emit32(0x7FFFFFFFu);                          // mov ecx, mag_mask(32)
        sse_movd_xmm_r32(X2, X86::RCX);
        sse_andps(X0, X2);                    // 清 x 符号位
        emit8(0xB9); emit32(0x80000000u);                          // mov ecx, sign_mask(32)
        sse_movd_xmm_r32(X2, X86::RCX);
        sse_andps(X1, X2);                    // y 的符号位
        sse_orps(X0, X1);                     // 合并
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— double -> 有符号整数（向 0 截断）——
    case BPF_FP_D2SI:
    case BPF_FP_D2DI: {
        sse_movq_xmm_r64(X0, R_R1);
        sse_cvtsd2si(R_R0, X0);   // 64 位结果；D2SI 取低 32 位（调用方 w0 零扩展）
        return true;
    }
    // —— float -> 有符号整数 ——
    case BPF_FP_F2SI:
    case BPF_FP_F2DI: {
        sse_movq_xmm_r64(X0, R_R1);
        sse_cvtss2si(R_R0, X0);
        return true;
    }

    // —— int -> double（src 在 R9，按宽度做有符号解释）——
    case BPF_FP_DI2D: {   // int64 -> double
        sse_cvtsi2sd(X0, R_R1, true);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_SI2D: {   // int32 -> double（符号扩展后转换）
        // cvtsi2sd 的 32 位源读 R9D（低 32 位，符号扩展到 int32）。不需要显式扩展。
        sse_cvtsi2sd(X0, R_R1, false);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    // —— int -> float ——
    case BPF_FP_DI2F: {
        sse_cvtsi2ss(X0, R_R1, true);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }
    case BPF_FP_SI2F: {
        sse_cvtsi2ss(X0, R_R1, false);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— 类型转换 ——
    case BPF_FP_EXTEND: {  // float -> double
        sse_movd_xmm_r32(X0, R_R1);
        sse_cvtss2sd(X0, X0);
        sse_movq_r64_xmm(R_R0, X0);
        return true;
    }
    case BPF_FP_TRUNC: {   // double -> float
        sse_movq_xmm_r64(X0, R_R1);
        sse_cvtsd2ss(X0, X0);
        sse_movd_r32_xmm(X86::RAX, X0);
        mov_r64(R_R0, X86::RAX);
        return true;
    }

    // —— 比较：见上方 emit_cmp lambda ——
    case BPF_FP_CMP_D: emit_cmp(true);  return true;
    case BPF_FP_CMP_F: emit_cmp(false); return true;

    // —— 无序判定：见上方 emit_unord lambda ——
    case BPF_FP_UNORD_D: emit_unord(true);  return true;
    case BPF_FP_UNORD_F: emit_unord(false); return true;

    // 整数宽乘取高半：r0 = (a*b)>>64，用 x86 mulq（RDX:RAX = RAX*R10）。
    // mulq 破坏 RDX(=BPF r5) 不需保护：softfp call 的 r1~r5 是 caller-saved
    //（同 fadd/fsub 等；emit_inline_div 那种内联 ALU 才需保护）。
    case BPF_FP_UMULH: {
        mov_r64(X86::RAX, R_R1);                    // rax = r1 (R9)
        emit8(0x49); emit8(0xF7); emit8(0xE2);      // mul r10 (R10 = r2): RDX:RAX = RAX*R10
        mov_r64(R_R0, X86::RDX);                    // hi(RDX) -> r0 (R8)
        // RAX still holds lo = r1 * r2 for an immediately following mul64 rX, rY
        umulh_valid_ = true;
        umulh_a1_ = 1;
        umulh_a2_ = (c1 >= 0 && c1 != 0 && c1 != 5) ? (uint8_t)c1 : 255;
        umulh_b1_ = 2;
        umulh_b2_ = (c2 >= 0 && c2 != 0 && c2 != 5) ? (uint8_t)c2 : 255;
        return true;
    }

    default:
        // 未实现的 FP 编号（主要是 uint 目标的转换 D2USI/D2UDI/F2USI/F2UDI
        // 及对应的 int->fp 无符号源 USI2*/UDI2*，x86 无直接指令）交给通用 syscall。
        return false;
    }
}


// ---------------------------------------------------------------------------
// CALL BPF-to-BPF (src_reg==1)
//
// fast path（flags==0、callee 已缓存）零 C 调用、零 flush/reload：
//   flags-check -> 内联 push_frame -> inline cache -> 命中 call r11 进 entry_fast
//   -> callee 经 vm_exit ret 回 .cont（只 reload r10 + flag-check + pc-check）。
//   r0=R8（vm_exit 不 pop）、r6-r9/RBP（callee-saved 由 pop 还原）；r1-r5 是
//   caller-saved，物理连续性直接携带 callee 终值（EXIT 亦写回 vm->reg[]，两边一致），故无 reload。
//
// .slow_resolve（cache miss）：spill r0-r5 护参 -> helper_resolve_and_cache（查 callee、
//   命中填槽）-> restore -> call r11。
// .not_compiled：未编译 -> flush + vm_exit 回 step() 编译 callee。
// .slow：flags!=0 -> helper_call_bpf（push_frame+设 pc）-> vm_exit。
// .overflow：栈溢出 -> VM_KILLED -> vm_exit。
// ---------------------------------------------------------------------------

size_t X86Emitter::emit_call_flags_check() {
    emit8(0x83); emit8(modrm(2, 7, X86::RBP)); emit32((uint32_t)off_flags_);
    emit8(0x00);                            // cmp dword [rbp+off_flags], 0
    size_t flags_jnz = size();
    emit8(0x0F); emit8(0x85); emit32(0);    // JNZ .slow
    return flags_jnz;
}

X86Emitter::PushFrameJumps X86Emitter::emit_push_frame_inline(const FrameSrc& src, uint64_t ret_gpa) {
    // 仅用 RAX/RCX/R11 scratch，不碰 r1-r5 参数与 r6-r9/r10。
    // 快路径直接验证 r15 落在完整的非 CoW 主栈段 [STACK_BASE, STACK_BASE+STACK_SIZE)：
    //   - stack_limit_w != 0 保证主栈段完整、可写且非 CoW（未拆分/mprotect/munmap）。
    //   - (r15 - STACK_BASE) < stack_limit_w 保证 r15 >= STACK_BASE 且 [r15, r15+8) 有效；
    //     total_len + 64 <= 0x200003E < STACK_BASE 保证 r15 - (total_len+64) 无下溢；
    //     r11 >= STACK_BASE 保证 [frame_base, frame_base+64) 同在主栈段内。
    //   - 未命中（pthread 栈、CoW 栈、拆分主栈或非法 r10）直接跳回 caller 的 .slow 走 C++ push_frame。
    int32_t neg_stack_base = -(int32_t)STACK_BASE;
    emit8(rex(true, false, false, true));                // REX.WB (R15)
    emit8(0x8D); emit8(modrm(2, X86::RCX, X86::R15 & 7)); emit32((uint32_t)neg_stack_base);
    emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RCX, X86::RBP));
    emit32((uint32_t)off_stack_limit_w_);
    size_t slow_jae = size();
    emit8(0x0F); emit8(0x83); emit32(0);                 // JAE .slow

    mov_r64(X86::RAX, X86::R15);
    emit8(0x48); emit8(0x03); emit8(modrm(2, X86::RAX, X86::RBP));
    emit32((uint32_t)off_stack_host_delta_);             // RAX = cur_frame_host

    emit8(0x48); emit8(0x8B); emit8(0x08);  // mov rcx, [rax]  (cur_frame[0])
    emit8(0x49); emit8(0x89); emit8(0xCB);  // mov r11, rcx
    emit8(0x49); emit8(0xC1); emit8(0xEB); emit8(FRAME_ALLOCA_SHIFT);  // shr r11, 24
    emit8(0x41); emit8(0x81); emit8(0xE3); emit32((uint32_t)FRAME_ALLOCA_MASK);  // and r11d, mask (alloca_len)
    emit8(0x81); emit8(0xE1); emit32((uint32_t)FRAME_SIZE_MASK);                // and ecx, mask (stack_size)
    emit8(0x44); emit8(0x01); emit8(0xD9);  // add ecx, r11d    (total_len，零扩展)
    emit8(0x48); emit8(0x83); emit8(0xC1); emit8(64);  // add rcx, 64 (total_len + 64)
    mov_r64(X86::R11, X86::R15);            // r11 = old r10
    alu_rr(0x29, X86::R11, X86::RCX, true); // r11 = frame_base = r10 - total_len - 64
    alu_ri(7, X86::R11, (int32_t)STACK_BASE, true); // cmp r11, STACK_BASE
    size_t overflow_jb = size();
    emit8(0x0F); emit8(0x82); emit32(0);    // JB .overflow (frame_base < STACK_BASE)
    // frame_base in [STACK_BASE, r10): contiguous inside the same validated non-CoW main stack mapping.
    alu_rr(0x29, X86::RAX, X86::RCX, true); // rax = frame_base_host = cur_frame_host - (total_len + 64)

    // - 写新帧 [rax, 64)
    if (src.from_slot) {
        mov_rip_literal(X86::RCX, src.lit_off);              // rcx = slot_addr（重取字面量）
        emit8(0x48); emit8(0x8B); emit8(0x49); emit8(0x10);  // mov rcx, [rcx+0x10] (callee_frame)
    } else {
        emit8(0x48); emit8(0xB9); emit64(src.imm);           // mov rcx, callee_frame
    }
    emit8(0x48); emit8(0x89); emit8(0x08);                 // mov [rax], rcx
    //   [rax+8]  = old r10 (R15，尚未更新)
    emit8(0x4C); emit8(0x89); emit8(0x78); emit8(0x08);   // mov [rax+8], r15
    //   [rax+16] = ret_gpa
    emit8(0x48); emit8(0xB9); emit64(ret_gpa);            // mov rcx, ret_gpa
    emit8(0x48); emit8(0x89); emit8(0x48); emit8(0x10);   // mov [rax+0x10], rcx
    //   [rax+24..48] = r6..r9 (RBX/R12/R13/R14)
    emit8(0x48); emit8(0x89); emit8(0x58); emit8(0x18);   // mov [rax+0x18], rbx
    emit8(0x4C); emit8(0x89); emit8(0x60); emit8(0x20);   // mov [rax+0x20], r12
    emit8(0x4C); emit8(0x89); emit8(0x68); emit8(0x28);   // mov [rax+0x28], r13
    emit8(0x4C); emit8(0x89); emit8(0x70); emit8(0x30);   // mov [rax+0x30], r14
    //   r10 = frame_base (R11). R15 即真理源，flush_to_vm() 同步全部 11 寄存器。
    mov_r64(X86::R15, X86::R11);
    return {slow_jae, overflow_jb};
}

void X86Emitter::emit_call_overflow_stub(size_t overflow_jb) {
    size_t overflow = size();
    patch_branch_cond(overflow_jb, overflow);
    emit8(0xF0); emit8(0x83); emit8(modrm(2, 1, X86::RBP));  // lock or [rbp+off_flags], VM_KILLED
    emit32((uint32_t)off_flags_); emit8(0x04);
    size_t ov_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(ov_jmp, vm_exit_offset);
}

void X86Emitter::emit_call_cont_tail(uint64_t ret_gpa, std::initializer_list<size_t> cont_jmps) {
    // .cont：callee 经 vm_exit_fast ret 返回（r11 = ret_addr, rcx = old_sp, r0 = R8, r6..r9 已 pop）。
    // 先校验 r11 == ret_gpa，再检查 flags == 0；任一不满足均转入 .cold_cont_mismatch
    // （r11==0 说明 callee 已同步退出，直奔 vm_exit；否则先写回 pc/regs 再退出）。
    size_t cont_target = size();
    for (size_t jmp : cont_jmps) patch_branch_uncond(jmp, cont_target);
    mov_rax_imm64(ret_gpa);
    emit8(0x49); emit8(0x39); emit8(0xC3);  // cmp r11, rax
    size_t cont_jne = size();
    emit8(0x0F); emit8(0x85); emit32(0);    // JNE .cold_cont_mismatch
    emit8(0x83); emit8(modrm(2, 7, X86::RBP)); emit32((uint32_t)off_flags_);
    emit8(0x00);                            // cmp dword [rbp+off_flags], 0
    size_t cont_jnz = size();
    emit8(0x0F); emit8(0x85); emit32(0);    // JNZ .cold_cont_mismatch
    cold_cont_stubs_.push_back({cont_jne, cont_jnz});
    mov_r64(X86::R15, X86::RCX);            // r10 = old_sp
    emit_invalidate_seg_caches();
}

void X86Emitter::emit_call_bpf(uint64_t ret_gpa, uint64_t callee_gpa, uint64_t callee_frame,
                               std::vector<AbortPatchInfo>& abort_patches, int bpf_index,
                               std::vector<size_t>& call_cache_offs) {
    (void)callee_gpa; (void)abort_patches; (void)bpf_index;
    reset_block_state();
    // -  调用点 safepoint：flags!=0 走 .slow。entry_fast 信任 x86 寄存器（见
    //    entry_fast 注释），故 fast path 无 flush。
    size_t flags_jnz = emit_call_flags_check();

    // -  内联 push_frame（主栈快路径未命中转 .slow）
    auto pf = emit_push_frame_inline(FrameSrc{false, callee_frame, 0}, ret_gpa);

    // -  inline cache：mov r11, [slot_addr]; test r11, r11; jz .slow_resolve; call r11
    size_t slot_imm_off = size() + 2;
    emit8(0x49); emit8(0xBB); emit64(0);                   // mov r11, <slot_addr>（占位）
    call_cache_offs.push_back(slot_imm_off);
    emit8(0x4D); emit8(0x8B); emit8(0x1B);                 // mov r11, [r11]（缓存 target）
    emit8(0x4D); emit8(0x85); emit8(0xDB);                 // test r11, r11
    size_t cache_jz = size();
    emit8(0x0F); emit8(0x84); emit32(0);                   // JZ .slow_resolve

    // -  cache 命中：call r11 进 entry_fast。
    emit8(0x41); emit8(0xFF); emit8(0xD3);                 // call r11
    size_t after_call_jmp = size();
    emit8(0xE9); emit32(0);                                // jmp .cont（占位）

    // -  .slow_resolve（cache miss）：spill r0-r5 护参 -> 查 callee 填槽 -> restore -> call r11
    size_t slow_resolve = size();
    patch_branch_cond(cache_jz, slow_resolve);
    spill_caller_saved();
    mov_r64(X86::RDI, X86::RBP);                          // mov rdi, rbp（vm*，helper 入参）
    emit8(0x48); emit8(0xBE); emit64(callee_gpa);        // mov rsi, callee_gpa
    mov_rip_literal(X86::RDX, slot_imm_off);              // rdx = &call_cache[idx]（重取快路径字面量）
    call_helper(helpers_->resolve_and_cache);
    restore_caller_saved();
    test_rax_rax();
    size_t nc_jz = size();
    emit8(0x0F); emit8(0x84); emit32(0);                  // JZ .not_compiled
    emit8(0x4C); emit8(0x8B); emit8(0xD8);               // mov r11, rax
    emit8(0x41); emit8(0xFF); emit8(0xD3);                // call r11
    size_t sr_jmp = size();
    emit8(0xE9); emit32(0);                               // jmp .cont

    // -  .not_compiled：未编译。step 经正常入口从 vm->reg[] load r0-r9，故须 flush（r10 已写）。
    size_t not_compiled = size();
    patch_branch_cond(nc_jz, not_compiled);
    flush_to_vm();
    size_t nc_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(nc_jmp, vm_exit_offset);

    // -  .slow：flags!=0 或栈快路径未命中 -> helper_call_bpf（push_frame+设 pc）-> vm_exit
    size_t slow = size();
    patch_branch_cond(flags_jnz, slow);
    patch_branch_cond(pf.slow_jae, slow);
    flush_to_vm();
    mov_r64(X86::RDI, X86::RBP);
    emit8(0x48); emit8(0xBE); emit64(ret_gpa);
    emit8(0x48); emit8(0xBA); emit64(callee_gpa);
    call_helper(helpers_->call_bpf);
    size_t slow_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(slow_jmp, vm_exit_offset);

    emit_call_overflow_stub(pf.overflow_jb);
    emit_call_cont_tail(ret_gpa, {after_call_jmp, sr_jmp});
}

// ---------------------------------------------------------------------------
// CALL indirect (BPF_CALL | BPF_X)
// ---------------------------------------------------------------------------

void X86Emitter::emit_call_indirect(const bpf_insn* insn, uint64_t ret_gpa,
                                      std::vector<AbortPatchInfo>& abort_patches,
                                      int bpf_index, std::vector<size_t>& ic_cache_offs) {
    (void)abort_patches; (void)bpf_index;
    reset_block_state();
    // 单型内联缓存 + JIT 内解析慢路径：
    //   - 命中直接内联 push_frame + call entry_fast；
    //   - 未命中走 .slow_resolve 查已编译目标并填槽，命中则跳回 .fast_push 在 JIT 内完成调用
    //     （不触发 vm_exit 拆毁上层 JIT 调用栈）；
    //   - 仅当 flags!=0 / 目标未编译或非法 / 栈快路径未命中时走 .slow 退回 vm::step()。
    size_t flags_jnz = emit_call_flags_check();
    // -  IC 检查：R11 = 目标 gpa（BPF dst 寄存器）；槽地址占位 compile() patch 成 &ic_slots[idx]。
    load_bpf(insn->dst_reg, X86::R11);
    size_t slot_a_off = size() + 2;
    emit8(0x48); emit8(0xB8); emit64(0);                      // mov rax, <slot_addr>
    ic_cache_offs.push_back(slot_a_off);
    emit8(0x48); emit8(0x8B); emit8(0x08);                    // mov rcx, [rax]   (tag)
    emit8(0x4C); emit8(0x39); emit8(0xD9);                    // cmp rcx, r11
    size_t miss_jne = size();
    emit8(0x0F); emit8(0x85); emit32(0);                      // JNE .slow_resolve
    emit8(0x48); emit8(0x83); emit8(0x78); emit8(0x08); emit8(0x00); // cmp qword [rax+8], 0
    size_t entry_jz = size();
    emit8(0x0F); emit8(0x84); emit32(0);                      // JZ .slow（冷槽哨兵相撞）

    // -  .fast_push：内联 push_frame（frame[0] 的 callee_frame 从 IC 槽取）+ 直接 call entry_fast
    size_t fast_push = size();
    auto pf = emit_push_frame_inline(FrameSrc{true, 0, slot_a_off}, ret_gpa);

    mov_rip_literal(X86::R11, slot_a_off);                    // r11 = slot_addr（重取字面量）
    emit8(0x4D); emit8(0x8B); emit8(0x5B); emit8(0x08);       // mov r11, [r11+0x8] (entry_fast)
    emit8(0x41); emit8(0xFF); emit8(0xD3);                    // call r11
    size_t after_call_jmp = size();
    emit8(0xE9); emit32(0);                                   // jmp .cont（占位）

    // -  .slow_resolve（IC miss）：spill r0-r5 -> 查已编译 callee 填槽 -> restore。
    //    已编译跳回 .fast_push，未编译/非法目标落入 .slow。
    size_t slow_resolve = size();
    patch_branch_cond(miss_jne, slow_resolve);
    spill_caller_saved();
    // spill_caller_saved 只 push r0-r5，不改动 RAX(slot)、R11(target)、RBP(vm*)。
    mov_r64(X86::RDX, X86::RAX);                              // rdx = &ic_slots[idx]
    mov_r64(X86::RSI, X86::R11);                              // rsi = target
    mov_r64(X86::RDI, X86::RBP);                              // rdi = vm*
    call_helper(helpers_->resolve_indirect_ic);
    restore_caller_saved();
    test_rax_rax();
    size_t sr_hit_jnz = size();
    emit8(0x0F); emit8(0x85); emit32(0);                      // JNZ .fast_push
    patch_branch_cond(sr_hit_jnz, fast_push);

    // -  .slow：flags!=0 / 冷槽哨兵相撞 / 未编译或非法目标 / 栈快路径未命中。flush + helper -> vm_exit
    size_t slow = size();
    patch_branch_cond(flags_jnz, slow);
    patch_branch_cond(entry_jz, slow);
    patch_branch_cond(pf.slow_jae, slow);
    flush_to_vm();
    load_r64(X86::RDX, (int32_t)(off_reg_ + insn->dst_reg * 8));
    mov_r64(X86::RDI, X86::RBP);
    emit8(0x48); emit8(0xBE); emit64(ret_gpa);                // mov rsi, ret_gpa
    call_helper(helpers_->call_indirect);
    size_t slow_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(slow_jmp, vm_exit_offset);

    emit_call_overflow_stub(pf.overflow_jb);
    emit_call_cont_tail(ret_gpa, {after_call_jmp});
}

// ---------------------------------------------------------------------------
// EXIT (BPF_EXIT)
//
// 内联 pop_frame：读帧取 ret_addr(frame[2])、old_sp(frame[1])、frame[0] flags，
//   从帧取 r6..r9 写 vm->reg[6..9]（BPF 后端对未用 r6..r9 的函数不 spill/reload，x86 值
//   不可信，必从帧取）；写 vm->reg[0]=r0(R8)、vm->reg[10]=old_sp、vm->pc_=ret_addr。
//   r0 留 R8：fast path 经 vm_exit ret 回 .cont，.cont 用 R8 取返回值，不 reload。
//   信号帧不内联：frame[0] bit48 置位即转 helper_pop_frame（见下方 .signal_pop）。
// ---------------------------------------------------------------------------

void X86Emitter::emit_exit(std::vector<AbortPatchInfo>& abort_patches, int bpf_index) {
    reset_block_state();
    // -  内联 pop_frame：经栈直通快路径读帧头。entry_fast 入口走零 vm->reg[] 写回快路径
    //    （通过 r11=ret_addr、rcx=old_sp 直返 .cont，r6..r9 由 vm_exit_fast pop 恢复）。
    auto ctx = begin_mem_access(X86::R15, 0, 56, /*is_write=*/false);  // RAX = frame host
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x10);   // mov rcx, [rax+0x10]  (ret_addr = frame[2])
    finish_mem_access(ctx, abort_patches, bpf_index);

    // -  栈底检查：ret_addr==0 -> 哨兵帧（程序退出），置 VM_EXITED。
    emit8(0x48); emit8(0x85); emit8(0xC9);                 // test rcx, rcx
    size_t stack_bottom_jz = size();
    emit8(0x0F); emit8(0x84); emit32(0);                   // JZ .stack_bottom

    // -  信号帧检查（frame[0] bit48/49 = byte +6 bit0/1）：非零走 .signal_pop
    emit8(0xF6); emit8(0x40); emit8(0x06); emit8(0x03);   // test byte [rax+6], 3
    size_t sig_jnz = size();
    emit8(0x0F); emit8(0x85); emit32(0);                   // JNZ .signal_pop

    // -  快返分支（entry_fast 调用）：免 16 次 vm->reg[] / frame[3..6] 内存访问
    emit8(0x80); emit8(0x7C); emit8(0x24); emit8((uint8_t)kFastEntryFlagOff); emit8(0x00);
    size_t slow_exit_je = size();
    emit8(0x0F); emit8(0x84); emit32(0);                   // JE .slow_exit
    emit8(0x49); emit8(0x89); emit8(0xCB);                 // mov r11, rcx (ret_addr != 0)
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x08);   // mov rcx, [rax+0x08] (old_sp)
    size_t fast_ret_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(fast_ret_jmp, vm_exit_fast_offset_);

    // -  .slow_exit：正常入口（vm::step 调用）退回时完整写回 vm->pc_ 和 vm->reg[0..10]。
    patch_branch_cond(slow_exit_je, size());
    store_r64((int32_t)off_pc_, X86::RCX);                 // vm->pc_ = ret_addr
    store_r64((int32_t)(off_reg_ + 0 * 8), X86::R8);       // vm->reg[0] = r0
    for (int i = 1; i <= 5; i++) {
        store_r64((int32_t)(off_reg_ + i * 8), BPF_REG_MAP[i]);
    }
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x08);   // mov rcx, [rax+0x08]  (old_sp)
    store_r64((int32_t)(off_reg_ + 10 * 8), X86::RCX);
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x18);   // mov rcx, [rax+0x18]  (r6)
    store_r64((int32_t)(off_reg_ + 6 * 8), X86::RCX);
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x20);   // mov rcx, [rax+0x20]  (r7)
    store_r64((int32_t)(off_reg_ + 7 * 8), X86::RCX);
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x28);   // mov rcx, [rax+0x28]  (r8)
    store_r64((int32_t)(off_reg_ + 8 * 8), X86::RCX);
    emit8(0x48); emit8(0x8B); emit8(0x48); emit8(0x30);   // mov rcx, [rax+0x30]  (r9)
    store_r64((int32_t)(off_reg_ + 9 * 8), X86::RCX);
    size_t exit_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(exit_jmp, vm_exit_offset);

    // -  .signal_pop：信号帧交由 helper_pop_frame（C++ pop_frame 单一来源）。
    patch_branch_cond(sig_jnz, size());
    store_r64((int32_t)(off_reg_ + 10 * 8), X86::R15);
    mov_r64(X86::RDI, X86::RBP);
    call_helper(helpers_->pop_frame);
    store_r64((int32_t)off_pc_, X86::RAX);
    size_t sig_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(sig_jmp, vm_exit_offset);

    // -  .stack_bottom：flush 全部寄存器 + 置 VM_EXITED + vm_exit
    patch_branch_cond(stack_bottom_jz, size());
    flush_to_vm();
    emit8(0xF0); emit8(0x83); emit8(0x8D); emit32((uint32_t)off_flags_); emit8(0x01);
    size_t sb_jmp = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(sb_jmp, vm_exit_offset);
}

// ---------------------------------------------------------------------------
// Prologue
//
// 入口：RDI = vm* 指针
// 保存 callee-saved 寄存器，从 vm->reg[] 加载全部 BPF 寄存器，
// 执行入口 safepoint 检查。
// ---------------------------------------------------------------------------

size_t X86Emitter::emit_prologue() {
    auto emit_adj_rsp = [&](bool is_sub) {
        uint8_t modrm_byte = is_sub ? 0xEC : 0xC4;
        if (frame_bytes_ <= 127) {
            emit8(0x48); emit8(0x83); emit8(modrm_byte); emit8((uint8_t)frame_bytes_);
        } else {
            emit8(0x48); emit8(0x81); emit8(modrm_byte); emit32((uint32_t)frame_bytes_);
        }
    };

    push_rbp();
    push_reg(X86::RBX);
    push_reg(X86::R12);
    push_reg(X86::R13);
    push_reg(X86::R14);
    push_reg(X86::R15);
    // 对齐栈到 16 字节并预留宿主栈槽（槽 0=r10, 1..6=host_base, 7..12=guest_base, 13=is_fast_entry,
    // 14+=循环段缓存 [gb, adj_lim, delta]）。
    emit_adj_rsp(true);
    emit8(0xC6); emit8(0x44); emit8(0x24); emit8(0x68); emit8(0x00); // mov byte [rsp+104], 0

    // RBP = vm* 指针
    mov_r64(X86::RBP, X86::RDI);

    for (int i = 0; i < 11; i++) {
        load_r64(BPF_REG_MAP[i], (int32_t)(off_reg_ + i * 8));
    }

    // jmp .entry（走入口 safepoint）
    jmp_rel32();
    size_t entry_jmp_offset = size() - 5;

    // .vm_exit: 置 r11=0（非快返哨兵），然后落入 .vm_exit_fast 恢复 callee-saved 并返回
    vm_exit_offset = size();
    emit8(0x45); emit8(0x31); emit8(0xDB);    // xor r11d, r11d
    vm_exit_fast_offset_ = size();
    emit_adj_rsp(false);
    pop_reg(X86::R15);
    pop_reg(X86::R14);
    pop_reg(X86::R13);
    pop_reg(X86::R12);
    pop_reg(X86::RBX);
    pop_rbp();
    emit8(0xC3);                              // ret

    // .flush_and_exit: 先把提升到 XMM 的私有栈槽写回 guest 栈，再落入 .raw_flush_and_exit
    size_t flush_and_exit_offset = size();
    flush_and_exit_offset_ = flush_and_exit_offset;
    emit_flush_xmm_spills();
    raw_flush_and_exit_offset_ = size();
    for (int i = 0; i < 11; i++) {
        store_r64((int32_t)(off_reg_ + i * 8), BPF_REG_MAP[i]);
    }
    size_t jmp_off = size();
    emit8(0xE9); emit32(0);
    patch_branch_uncond(jmp_off, vm_exit_offset);

    // .entry_fast: 跨函数直跳第二入口（caller 用 call r11 进入）。
    entry_fast_offset = size();
    push_rbp();
    push_reg(X86::RBX);
    push_reg(X86::R12);
    push_reg(X86::R13);
    push_reg(X86::R14);
    push_reg(X86::R15);
    emit_adj_rsp(true);
    emit8(0xC6); emit8(0x44); emit8(0x24); emit8((uint8_t)kFastEntryFlagOff); emit8(0x01);
    jmp_rel32();
    size_t fast_jmp_offset = size() - 5;

    // .entry: 入口 safepoint
    size_t entry_offset = size();
    patch_branch_uncond(entry_jmp_offset, entry_offset);

    // Safepoint at entry: 必须先 flush 所有寄存器（信号处理器可能读取）
    flush_to_vm();
    mov_r64(X86::RDI, X86::RBP);
    call_helper(helpers_->safepoint);
    test_eax_eax();
    // Safepoint 失败 -> 直接跳 vm_exit（不走 flush_and_exit，因为 flush 已做过，
    // 而且信号处理器可能已修改 vm->reg[]，不能再用 x86 寄存器覆盖）
    size_t sp_jne = size();
    emit8(0x0F); emit8(0x85); emit32(0);     // JNE .vm_exit
    patch_branch_cond(sp_jne, vm_exit_offset);

    // Safepoint 返回后 reload caller-saved（callee-saved 自动存活）
    reload_caller_saved();

    // 第一条 BPF 指令从这里开始。entry_fast 直接到此。
    patch_branch_uncond(fast_jmp_offset, size());

    return flush_and_exit_offset;
}

// ---------------------------------------------------------------------------
// Safepoint (at loop back-edge targets)
//
// 循环回边处插入安全点，让 VM 有机会处理信号和检查中止标志。
// ---------------------------------------------------------------------------

void X86Emitter::emit_safepoint(uint32_t loop_body_size, uint64_t insn_gpa) {
    reset_block_state();
    if (insn_count_enabled_) {
        // --- 指令计数递增 ---
        // mov rax, qword [rbp + off_insn_count_]
        emit8(0x48); emit8(0x8B); emit8(modrm(2, X86::RAX, X86::RBP));
        emit32((uint32_t)off_insn_count_);
        // add rax, loop_body_size
        alu_ri(0, X86::RAX, (int32_t)loop_body_size, true);
        // mov qword [rbp + off_insn_count_], rax
        emit8(0x48); emit8(0x89); emit8(modrm(2, X86::RAX, X86::RBP));
        emit32((uint32_t)off_insn_count_);

        if (budget_enabled_) {
            // --- 预算检查 ---
            // cmp rax, qword [rbp + off_insn_limit_]
            emit8(0x48); emit8(0x3B); emit8(modrm(2, X86::RAX, X86::RBP));
            emit32((uint32_t)off_insn_limit_);
            size_t budget_ok_jb = size();
            emit8(0x0F); emit8(0x82); emit32(0);  // JB .check_flags (count < limit)

            // .budget_exceeded: lock or dword [rbp + off_flags_], VM_BUDGET_EXCEEDED(0x10)
            emit8(0xF0); emit8(0x83); emit8(modrm(2, 1, X86::RBP));
            emit32((uint32_t)off_flags_);
            emit8(0x10);
            // jmp .vm_exit
            size_t budget_exit_jmp = size();
            emit8(0xE9); emit32(0);
            patch_branch_uncond(budget_exit_jmp, vm_exit_offset);

            // .check_flags:
            patch_branch_cond(budget_ok_jb, size());
        }
    }

    // 快速路径：cmp dword [rbp + off_flags_], 0; JNZ .cold_safepoint (fall-through)
    emit8(0x83); emit8(modrm(2, 7, X86::RBP)); emit32((uint32_t)off_flags_);
    emit8(0x00);
    size_t flags_jnz = size();
    emit8(0x0F); emit8(0x85); emit32(0);     // JNZ .cold_safepoint
    cold_safepoint_stubs_.push_back({flags_jnz, size(), insn_gpa});
}

// ---------------------------------------------------------------------------
// Peephole fusion: branchless select (carry idioms) & mul+UMULH pairing
// ---------------------------------------------------------------------------

int X86Emitter::try_emit_peephole(const bpf_insn* entry_pc, int idx, int num_insns,
                                  std::vector<JumpPlaceholder>& placeholders) {
    auto is_orig_target = [&](int i) -> bool { return orig_in_[i] > 0; };
    auto emit_mov_val = [&](uint8_t target_x86, const bpf_insn& mov_ins) {
        bool is_64 = (mov_ins.code & 0x07) == BPF_ALU64;
        bool is_x  = (mov_ins.code & 0x08) == BPF_X;
        if (is_x) {
            uint8_t src_x86 = BPF_REG_MAP[mov_ins.src_reg];
            if (!is_64) mov_r32(target_x86, src_x86);
            else if (target_x86 != src_x86) mov_r64(target_x86, src_x86);
        } else {
            mov_r_imm(target_x86, mov_ins.imm, is_64);
        }
    };
    auto emit_cmov_rax = [&](uint8_t dst_x86, uint8_t cc) {
        emit8(rex(true, dst_x86 >= 8, false, false));
        emit8(0x0F); emit8(0x40 | (cc & 0x0F));
        emit8(modrm(3, dst_x86 & 7, X86::RAX));
    };

    // Carry-chain adc fusion (2 insns): after setb/movzx carry into adc_carry_reg_,
    // fuse `add64 rAcc, rOther; add64 rAcc, adc_carry_reg_` -> single `adc rAcc, rOther`.
    if (adc_cf_valid_ && idx + 1 < num_insns && !is_orig_target(idx + 1)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        if (i0.code == (BPF_ALU64 | BPF_ADD | BPF_X) &&
            i1.code == (BPF_ALU64 | BPF_ADD | BPF_X) &&
            i0.dst_reg == i1.dst_reg && i0.dst_reg < 10 &&
            i0.dst_reg != adc_carry_reg_ && i0.src_reg != adc_carry_reg_ &&
            i1.src_reg == adc_carry_reg_) {
            alu_rr(0x11, BPF_REG_MAP[i0.dst_reg], BPF_REG_MAP[i0.src_reg], true);
            on_reg_written(i0.dst_reg, /*preserves_flags=*/false);
            return 2;
        }
    }

    // 3-insn select fusion: mov rd, v1; jcc a, b, +1; mov rd, v2 -> setcc / cmovcc / adc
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
                uint8_t dst_x86 = BPF_REG_MAP[rd];
                bool imm0 = (i0.code & 0x08) == BPF_K;
                bool imm2 = (i2.code & 0x08) == BPF_K;
                // Fast path: boolean 1/0 or 0/1 (carry/borrow idioms in OpenSSL BN)
                if (imm0 && imm2 &&
                    ((i0.imm == 1 && i2.imm == 0) || (i0.imm == 0 && i2.imm == 1))) {
                    uint8_t x86_cc = 0;
                    uint8_t jop = i1.code & 0xf0;
                    bool reuse_add_cf = (cf_valid_ && !cf_is_sub_ && jcc_is_64 == cf_is_64_ && jcc_is_x &&
                                         i1.dst_reg == cf_sum_ &&
                                         (i1.src_reg == cf_op1_ || i1.src_reg == cf_op2_) &&
                                         (jop == BPF_JLT || jop == BPF_JGE));
                    bool reuse_sub_cf = (cf_valid_ && cf_is_sub_ && jcc_is_64 == cf_is_64_ && jcc_is_x &&
                                         i1.dst_reg == cf_op1_ && i1.src_reg == cf_op2_ &&
                                         (jop == BPF_JLT || jop == BPF_JGE));
                    bool ok = false;
                    if (reuse_add_cf || reuse_sub_cf) {
                        x86_cc = (jop == BPF_JLT) ? 0x82 : 0x83;
                        ok = true;
                    } else {
                        ok = jmp_load_operands(&i1, jcc_is_64, x86_cc);
                    }
                    if (ok) {
                        if (i0.imm == 0) x86_cc ^= 1;
                        bool is_setb = ((x86_cc & 0x0F) == 0x02);
                        bool next_wants_adc_cf = false;
                        if (is_setb && idx + 3 < num_insns && eff_in_[idx + 3] == 0) {
                            const bpf_insn& i3 = entry_pc[idx + 3];
                            if (i3.code == (BPF_ALU64 | BPF_ADD | BPF_X) && i3.dst_reg < 10 &&
                                i3.dst_reg != rd) {
                                if (i3.src_reg == rd) {
                                    next_wants_adc_cf = true;
                                } else if (idx + 4 < num_insns && eff_in_[idx + 4] == 0 &&
                                           i3.src_reg != rd) {
                                    const bpf_insn& i4 = entry_pc[idx + 4];
                                    if (i4.code == (BPF_ALU64 | BPF_ADD | BPF_X) &&
                                        i4.dst_reg == i3.dst_reg && i4.src_reg == rd) {
                                        next_wants_adc_cf = true;
                                    }
                                }
                            }
                        }
                        if (is_setb && !next_wants_adc_cf) {
                            // mov dst32, 0 (preserves CF) + adc dst32, 0 (1-cycle carry)
                            if (dst_x86 >= 8) emit8(rex(false, false, false, true));
                            emit8(0xB8 | (dst_x86 & 7)); emit32(0);
                            alu_ri(2, dst_x86, 0, false);
                            adc_cf_valid_ = false;
                        } else {
                            // Use CL (not AL) so RAX stays cached (host_slot and UMULH lo product).
                            emit8(0x0F); emit8(0x90 | (x86_cc & 0x0F)); emit8(0xC1); // setcc cl
                            if (dst_x86 >= 8) emit8(rex(false, true, false, false));
                            emit8(0x0F); emit8(0xB6); emit8(modrm(3, dst_x86 & 7, X86::RCX)); // movzx dst32, cl
                            adc_cf_valid_ = is_setb;
                            adc_carry_reg_ = rd;
                        }
                        cf_valid_ = false;
                        on_reg_written_umulh(rd);
                        invalidate_reg_copy(rd);
                        return 3;
                    }
                }
                // General 3-insn select via CMOV: rax = v1 (true), dst = v2 (false), cmovcc dst, rax
                size_t saved = size();
                emit_mov_val(X86::RAX, i0);
                emit_mov_val(dst_x86, i2);
                uint8_t x86_cc = 0;
                if (jmp_load_operands(&i1, jcc_is_64, x86_cc)) {
                    emit_cmov_rax(dst_x86, x86_cc);
                    rax_cached_slot_ = -1;
                    umulh_valid_ = false;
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
                emit_mov_val(X86::RAX, i1);
                uint8_t x86_cc = 0;
                if (jmp_load_operands(&i0, jcc_is_64, x86_cc)) {
                    emit_cmov_rax(BPF_REG_MAP[i1.dst_reg], x86_cc ^ 1);
                    size_t jmp_off = size();
                    jmp_rel32();
                    placeholders.push_back({jmp_off, t0, PlaceholderKind::Unconditional});
                    reset_block_state();
                    return 3;
                }
                buf_.resize(saved);
            }
        }
    }

    // 2-insn conditional move fusion: jcc a, b, +1; mov rd, val -> cmov!cc rd, val
    if (idx + 1 < num_insns && !is_orig_target(idx + 1)) {
        const bpf_insn& i0 = entry_pc[idx];
        const bpf_insn& i1 = entry_pc[idx + 1];
        if (is_cond_jmp_skip1(i0) && is_simple_mov(i1)) {
            bool jcc_is_64 = (i0.code & 0x07) == BPF_JMP;
            size_t saved = size();
            emit_mov_val(X86::RAX, i1);
            uint8_t x86_cc = 0;
            if (jmp_load_operands(&i0, jcc_is_64, x86_cc)) {
                emit_cmov_rax(BPF_REG_MAP[i1.dst_reg], x86_cc ^ 1);
                rax_cached_slot_ = -1;
                umulh_valid_ = false;
                on_reg_written(i1.dst_reg, /*preserves_flags=*/false);
                return 2;
            }
            buf_.resize(saved);
        }
    }

    return 0;
}

#endif // __x86_64__
