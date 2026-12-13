//
// aarch64_emitter.h — AArch64-specific JIT code emitter.
//
// ═══════════════════════════════════════════════════════════════════
// AArch64 寄存器分配方案
// ═══════════════════════════════════════════════════════════════════
//
// 所有 11 个 BPF 寄存器都映射到 AArch64 物理寄存器，消除纯计算
// 路径上的内存访问。BPF callee-saved 对齐 AArch64 callee-saved，
// 使它们在调用 helper 函数时自动存活。
//
//   AArch64 Reg │ BPF   │ AAPCS64 类型   │ 用途
//  ─────────────┼───────┼────────────────┼─────────────────────────
//   X9          │ r0    │ caller-saved   │ 返回值 / 累加器
//   X10         │ r1    │ caller-saved   │ 参数寄存器
//   X11         │ r2    │ caller-saved   │ 参数寄存器
//   X12         │ r3    │ caller-saved   │ 参数寄存器
//   X13         │ r4    │ caller-saved   │ 参数寄存器
//   X14         │ r5    │ caller-saved   │ 参数寄存器（最低使用频率）
//   X19         │ r6    │ callee-saved   │ BPF callee-saved
//   X20         │ r7    │ callee-saved   │ BPF callee-saved
//   X21         │ r8    │ callee-saved   │ BPF callee-saved
//   X22         │ r9    │ callee-saved   │ BPF callee-saved
//   X23         │ r10   │ callee-saved   │ 只读帧指针（永远不写回）
//  ─────────────┼───────┼────────────────┼─────────────────────────
//   X28         │ —     │ 固定           │ vm* 指针
//   X0-X5       │ —     │ scratch        │ helper 调用参数 / 访存与合并临时
//   X15         │ —     │ scratch        │ TLB 索引 / helper 跳板
//   X16-X17     │ —     │ scratch        │ 合并基址缓存 / vm_exit_fast 返回通道
//   V0-V1       │ —     │ caller-saved   │ 标量浮点临时
//   V16-V27     │ —     │ caller-saved   │ 私有栈槽 [r10+off] 寄存器提升
//   SP          │ —     │ 固定           │ 硬件栈指针
//   LR (X30)    │ —     │ 固定           │ 返回地址
//
// ═══════════════════════════════════════════════════════════════════

#ifndef AARCH64_EMITTER_H
#define AARCH64_EMITTER_H

#include "jit_base_emitter.h"
#include "jit.h"

#if defined(__aarch64__)

struct bpf_insn;

// ---------------------------------------------------------------------------
// AArch64 register encoding
// ---------------------------------------------------------------------------
namespace ARM {
    constexpr uint8_t X0  = 0;
    constexpr uint8_t X1  = 1;
    constexpr uint8_t X2  = 2;
    constexpr uint8_t X3  = 3;
    constexpr uint8_t X4  = 4;
    constexpr uint8_t X5  = 5;
    constexpr uint8_t X6  = 6;
    constexpr uint8_t X7  = 7;
    constexpr uint8_t X8  = 8;
    constexpr uint8_t X9  = 9;
    constexpr uint8_t X10 = 10;
    constexpr uint8_t X11 = 11;
    constexpr uint8_t X12 = 12;
    constexpr uint8_t X13 = 13;
    constexpr uint8_t X14 = 14;
    constexpr uint8_t X15 = 15;
    constexpr uint8_t X16 = 16;
    constexpr uint8_t X17 = 17;
    constexpr uint8_t X18 = 18;
    constexpr uint8_t X19 = 19;
    constexpr uint8_t X20 = 20;
    constexpr uint8_t X21 = 21;
    constexpr uint8_t X22 = 22;
    constexpr uint8_t X23 = 23;
    constexpr uint8_t X24 = 24;
    constexpr uint8_t X25 = 25;
    constexpr uint8_t X26 = 26;
    constexpr uint8_t X27 = 27;
    constexpr uint8_t X28 = 28;
    constexpr uint8_t FP  = 29;   // X29 = Frame Pointer
    constexpr uint8_t LR  = 30;   // X30 = Link Register
    constexpr uint8_t SP  = 31;   // SP or ZR depending on context

    // FP/向量寄存器（V0-V31）。V0/V1 供标量 FP 使用；V16-V27（caller-saved）用于私有栈槽提升。
    constexpr uint8_t V0  = 0;
    constexpr uint8_t V1  = 1;
}


// BPF register -> AArch64 register mapping
constexpr uint8_t BPF_REG_MAP[11] = {
    ARM::X9,  ARM::X10, ARM::X11, ARM::X12, ARM::X13, ARM::X14,
    ARM::X19, ARM::X20, ARM::X21, ARM::X22, ARM::X23,
};

// Caller-saved BPF registers: r0-r5
constexpr int BPF_CALLER_SAVED_COUNT = 6;
constexpr uint8_t BPF_CALLER_SAVED_ARM[BPF_CALLER_SAVED_COUNT] = {
    ARM::X9, ARM::X10, ARM::X11, ARM::X12, ARM::X13, ARM::X14,
};

// ---------------------------------------------------------------------------
// AArch64Emitter: full AArch64 JIT backend
// ---------------------------------------------------------------------------
class AArch64Emitter : public EmitterBase {
public:
    void reset() {
        EmitterBase::reset();
        cold_mem_stubs_.clear();
        cold_coalesce_stubs_.clear();
        cold_guard_stubs_.clear();
        cold_cont_stubs_.clear();
        cold_safepoint_stubs_.clear();
        coalesce_plan_.clear();
        eff_in_.clear();
        orig_in_.clear();
        v_spills_.clear();
        seg_caches_.clear();
        vm_exit_fast_offset_ = 0;
        raw_flush_and_exit_offset_ = 0;
        frame_bytes_ = kBaseFrameBytes;
        cur_bpf_idx_ = -1;
        hoist_r10_ = false;
        r10_private_spills_ = false;
        entry_gpa_ = 0;
        hoist_r10_min_off_ = 0;
        hoist_r10_span_ = 0;
        hoist_r10_has_write_ = false;
        hoist_r10_entry_gpa_ = 0;
        reset_block_state();
    }

    void prepare_coalescing(const bpf_insn* entry_pc, uint64_t entry_gpa, int num_insns,
                            const std::vector<bool>& reachable,
                            const std::vector<uint32_t>& branch_in_count);
    void emit_entry_hoists();
    void on_bpf_insn(int idx);
    void emit_cold_stubs(std::vector<AbortPatchInfo>& abort_patches);
    int try_emit_peephole(const bpf_insn* entry_pc, int idx, int num_insns,
                          std::vector<JumpPlaceholder>& placeholders);

    // --- High-level BPF instruction emission ---

    size_t emit_prologue();
    void emit_safepoint(uint32_t loop_body_size, uint64_t insn_gpa);

    bool emit_alu(const bpf_insn* insn, bool is_64);
    bool emit_ld(const bpf_insn* insn);
    bool emit_ldx(const bpf_insn* insn, std::vector<AbortPatchInfo>& abort_patches, int bpf_index);
    bool emit_st(const bpf_insn* insn, std::vector<AbortPatchInfo>& abort_patches, int bpf_index);
    bool emit_stx(const bpf_insn* insn, std::vector<AbortPatchInfo>& abort_patches, int bpf_index);
    bool emit_stx_atomic(const bpf_insn* insn, std::vector<AbortPatchInfo>& abort_patches, int bpf_index);

    bool emit_jmp(const bpf_insn* insn, int current_index, bool is_64,
                  std::vector<JumpPlaceholder>& placeholders);
    void emit_set_pc_imm(uint64_t gpa);
    bool emit_jmp_deopt(const bpf_insn* insn, bool is_64, uint64_t target_gpa,
                        std::vector<JumpPlaceholder>& phs);
    void emit_ja(const bpf_insn* insn, int current_index,
                 std::vector<JumpPlaceholder>& placeholders);
    void emit_ja32(const bpf_insn* insn, int current_index,
                   std::vector<JumpPlaceholder>& placeholders);

    void emit_call_syscall(const bpf_insn* insn, int current_index,
                           uint64_t entry_gpa);
    // 虚拟浮点指令（src_reg=2）的 JIT 实现（见 .cpp 实现注释）。命中返回 true；
    // 未命中由 emit_call_softfp_slow 回退到 helper_do_softfp（do_softfp），
    bool emit_call_softfp(const bpf_insn* insn);
    void emit_call_softfp_slow(const bpf_insn* insn, int current_index,
                               uint64_t entry_gpa);
    void emit_call_bpf(uint64_t ret_gpa, uint64_t callee_gpa, uint64_t callee_frame,
                       std::vector<AbortPatchInfo>& abort_patches, int bpf_index,
                       std::vector<size_t>& call_cache_offs);
    void emit_call_indirect(const bpf_insn* insn, uint64_t ret_gpa,
                             std::vector<AbortPatchInfo>& abort_patches, int bpf_index,
                             std::vector<size_t>& ic_cache_offs);
    void emit_exit(std::vector<AbortPatchInfo>& abort_patches, int bpf_index);

    // --- Patching (AArch64-specific: B.cond imm19, B imm26) ---
    void patch_branch_cond(size_t inst_offset, size_t target_offset);
    void patch_branch_uncond(size_t inst_offset, size_t target_offset);
    // b.cond imm19 只有 +/-1MB; 大函数(ceval ~1.4MB)的远条件转移会静默回卷成反方向
    // 前跳(跳进非执行页)。远条件统一长形式: b.cond 取反跳过下一条 b(imm26 +/-128MB),
    // 返回 b 的偏移交给 patch_branch_uncond。
    size_t emit_far_cond(uint8_t cond);
    // cbz/cbnz 的远形式(测寄存器, 不动 flags; 不能用 b.cond 版本):
    // 反转 cbz/cbnz 跳过下一条 b。taken_when_zero=true 表示 reg==0 时到达 b。
    size_t emit_far_czero(uint8_t reg, bool is_64, bool taken_when_zero);
    // abort 跳转补丁: 本机 abort 跳转是长形式 b(patch uncond); x86 为 jcc rel32
    void patch_branch_abort(size_t off, size_t target) { patch_branch_uncond(off, target); }

private:
    struct ColdMemStub {
        std::vector<size_t> miss_jumps;
        size_t resume_offset;
        int access_size;
        bool is_write;
        int bpf_index;
    };
    struct ColdCoalesceStub {
        std::vector<size_t> miss_jumps;
        size_t resume_offset;
        uint8_t base_reg;
        uint8_t host_slot;
        int8_t  guest_slot;
        int8_t  seg_cache_idx;
        int8_t  restore_x17_slot;
        int32_t min_off;
        int32_t span;
        bool has_write;
        bool is_entry_r10_hoist;
        uint64_t first_gpa;
    };
    struct VSpillSlot {
        int16_t off;
        uint8_t vreg;
        bool is_dw;
        bool has_write;
    };
    struct SegCacheInfo {
        uint8_t base_reg;
        int32_t min_off;
        int32_t span;
        bool has_write;
        bool prefetch_at_entry;
    };
    struct ColdGuardStub {
        size_t fail_jump;
        uint64_t insn_gpa;
    };
    struct ColdContStub {
        size_t mismatch_jump;
        size_t flags_jump;
    };
    struct CoalescePlanEntry {
        uint8_t mode = 0;      // 0 = none, 1 = first (check & cache), 2 = cached hit, 3 = guarded hit
        uint8_t base_reg = 0;
        uint8_t host_slot = 0; // 0 = r10, 1..6 = value-id slots
        int8_t  guest_slot = -1; // 7..12 when guard needed, else -1
        int8_t  seg_cache_idx = -1; // 0..5 for call-free loop segment cache, else -1
        bool has_write = false;
        int32_t min_off = 0;
        int32_t span = 0;
        uint64_t insn_gpa = 0;
    };
    struct ColdSafepointStub {
        size_t flags_jump;
        size_t resume_offset;
        uint64_t insn_gpa;
    };

    std::vector<ColdMemStub> cold_mem_stubs_;
    std::vector<ColdCoalesceStub> cold_coalesce_stubs_;
    std::vector<ColdGuardStub> cold_guard_stubs_;
    std::vector<ColdContStub> cold_cont_stubs_;
    std::vector<ColdSafepointStub> cold_safepoint_stubs_;
    std::vector<CoalescePlanEntry> coalesce_plan_;
    std::vector<uint32_t> eff_in_;
    std::vector<uint32_t> orig_in_;
    std::vector<VSpillSlot> v_spills_; // private [r10+off] slots promoted to V16..V27
    std::vector<SegCacheInfo> seg_caches_;
    size_t vm_exit_fast_offset_ = 0;
    size_t raw_flush_and_exit_offset_ = 0;
    static constexpr int kFastEntryFlagOff = 104;
    static constexpr int kSegCacheBaseOff  = 112;
    static constexpr int kBaseFrameBytes   = 112; // 16-byte aligned (slots 0..12 + fast-entry flag)
    static constexpr int kMaxSegCaches     = 6;
    int frame_bytes_ = kBaseFrameBytes;
    int cur_bpf_idx_ = -1;

    static int seg_gb_off(int c)    { return kSegCacheBaseOff + c * 24; }
    static int seg_lim_off(int c)   { return kSegCacheBaseOff + c * 24 + 8; }
    static int seg_delta_off(int c) { return kSegCacheBaseOff + c * 24 + 16; }

    const VSpillSlot* find_v_spill(int16_t off) const {
        for (const auto& s : v_spills_) {
            if (s.off == off) return &s;
        }
        return nullptr;
    }

    bool hoist_r10_ = false;
    bool r10_private_spills_ = false;
    uint64_t entry_gpa_ = 0;
    int32_t hoist_r10_min_off_ = 0;
    int32_t hoist_r10_span_ = 0;
    bool hoist_r10_has_write_ = false;
    uint64_t hoist_r10_entry_gpa_ = 0;

    // Intra-block codegen state (reset at branch targets & calls)
    int x16_cached_slot_ = -1;
    int x17_cached_slot_ = -1;
    int8_t copy_of_[11] = {-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
    bool cf_valid_ = false;
    bool cf_is_sub_ = false;
    uint8_t cf_sum_ = 0;
    uint8_t cf_op1_ = 255;
    uint8_t cf_op2_ = 255;
    bool cf_is_64_ = true;
    bool adc_cf_valid_ = false;
    uint8_t adc_carry_reg_ = 255;

    void invalidate_flags() {
        cf_valid_ = false;
        cf_is_sub_ = false;
        adc_cf_valid_ = false;
    }
    void reset_block_state() {
        x16_cached_slot_ = -1;
        x17_cached_slot_ = -1;
        for (int i = 0; i < 11; i++) copy_of_[i] = -1;
        invalidate_flags();
    }
    void invalidate_reg_copy(uint8_t r) {
        if (r < 11) copy_of_[r] = -1;
        for (int i = 0; i < 11; i++) {
            if (copy_of_[i] == (int8_t)r) copy_of_[i] = -1;
        }
    }
    void on_reg_written(uint8_t r, bool preserves_flags = false) {
        invalidate_reg_copy(r);
        if (preserves_flags) {
            if (r == cf_sum_) cf_valid_ = false;
            if (r == cf_op1_) cf_op1_ = 255;
            if (r == cf_op2_) cf_op2_ = 255;
            if (r == adc_carry_reg_) adc_cf_valid_ = false;
        } else {
            invalidate_flags();
        }
    }

    static bool is_inline_softfp(uint32_t imm);

    void emit_flush_v_spills();
    void emit_reload_v_spills();
    void emit_invalidate_seg_caches();
    void emit_entry_seg_prefetches();
    size_t emit_r10_overlap_jb(uint8_t addr_reg, int32_t span, uint8_t tmp_a, uint8_t tmp_b);
    std::vector<size_t> emit_stack_fast_check(int32_t min_off, int32_t span, uint8_t dst_host);
    std::vector<size_t> emit_refresh_hoisted_r10();
    void emit_tlb_index_x15(uint8_t addr_reg);
    void emit_coalesce_check(const CoalescePlanEntry& entry);
    uint8_t emit_coalesced_base(const CoalescePlanEntry& ce);

    void load_slot(uint8_t dst, int slot_idx);
    void store_slot(int slot_idx, uint8_t src);
    void emit_ldx_at_base(uint8_t base_arm, uint8_t mode, uint8_t size_field, uint8_t dst_arm, int32_t disp);
    void emit_st_at_base(uint8_t base_arm, uint8_t size_field, int32_t imm, int32_t disp);
    void emit_stx_at_base(uint8_t base_arm, uint8_t size_field, uint8_t src_arm, int32_t disp);

    // --- Low-level instruction emission ---
    void emit_insn(uint32_t insn);

    // MOV immediate
    void movz(uint8_t dst, uint16_t imm, int shift, bool is_64 = true);
    void movk(uint8_t dst, uint16_t imm, int shift, bool is_64 = true);
    void mov_imm(uint8_t dst, uint64_t val, bool is_64 = true);

    // Register-to-register
    void mov_reg(uint8_t dst, uint8_t src, bool is_64 = true);

    // ALU reg,reg
    void add_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void add_reg_lsl(uint8_t dst, uint8_t src1, uint8_t src2, uint8_t shift, bool is_64 = true);
    void adds_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void adc_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void sub_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void subs_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void and_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void orr_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void eor_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void mul_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void umulh_reg(uint8_t dst, uint8_t src1, uint8_t src2);  // 64x64->128 高半（仅 64 位）
    void msub_reg(uint8_t dst, uint8_t src1, uint8_t src2, uint8_t acc, bool is_64 = true);
    void sdiv_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void udiv_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void neg_reg(uint8_t dst, uint8_t src, bool is_64 = true);
    void lsl_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void lsr_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);
    void asr_reg(uint8_t dst, uint8_t src1, uint8_t src2, bool is_64 = true);

    // ALU reg,imm
    void add_imm(uint8_t dst, uint8_t src, int64_t imm, bool is_64 = true);
    void sub_imm(uint8_t dst, uint8_t src, int64_t imm, bool is_64 = true);
    void subs_imm(uint8_t dst, uint8_t src, uint32_t imm, bool is_64 = true);
    void and_imm(uint8_t dst, uint8_t src, uint64_t imm, bool is_64 = true);
    void orr_imm(uint8_t dst, uint8_t src, uint64_t imm, bool is_64 = true);
    void eor_imm(uint8_t dst, uint8_t src, uint64_t imm, bool is_64 = true);

    // Shift imm
    void lsl_imm(uint8_t dst, uint8_t src, uint8_t count, bool is_64 = true);
    void lsr_imm(uint8_t dst, uint8_t src, uint8_t count, bool is_64 = true);
    void asr_imm(uint8_t dst, uint8_t src, uint8_t count, bool is_64 = true);
    void ubfx(uint8_t dst, uint8_t src, uint8_t lsb, uint8_t width, bool is_64 = true);

    // Compare / Test
    void cmp_reg(uint8_t src1, uint8_t src2, bool is_64 = true);
    void cmp_imm(uint8_t src, int64_t imm, bool is_64 = true);
    void tst_reg(uint8_t src1, uint8_t src2, bool is_64 = true);

    // Branch
    void b_cond(uint8_t cond);   // B.cond (placeholder, 4 bytes)
    void b_uncond();             // B (placeholder, 4 bytes)
    void blr(uint8_t reg);
    void ret();

    // Load/Store
    void ldr_imm(uint8_t dst, uint8_t base, int32_t offset, bool is_64 = true);
    void str_imm(uint8_t src, uint8_t base, int32_t offset, bool is_64 = true);
    void ldrsw(uint8_t dst, uint8_t base, int32_t offset);  // LDR W signed word->X
    void ldrsh(uint8_t dst, uint8_t base, int32_t offset, bool is_64 = true);
    void ldrsb(uint8_t dst, uint8_t base, int32_t offset, bool is_64 = true);
    void ldrh(uint8_t dst, uint8_t base, int32_t offset);
    void ldrb(uint8_t dst, uint8_t base, int32_t offset);
    void strh(uint8_t src, uint8_t base, int32_t offset);
    void strb(uint8_t src, uint8_t base, int32_t offset);
    void stp(uint8_t r1, uint8_t r2, uint8_t base, int32_t offset, bool is_64 = true);
    void ldp(uint8_t r1, uint8_t r2, uint8_t base, int32_t offset, bool is_64 = true);

    // Sign extension
    void sxtb(uint8_t dst, uint8_t src, bool is_64 = true);
    void sxth(uint8_t dst, uint8_t src, bool is_64 = true);
    void sxtw(uint8_t dst, uint8_t src);

    // Byte swap
    void rev16(uint8_t dst, uint8_t src, bool is_64 = true);
    void rev32(uint8_t dst, uint8_t src);
    void rev64(uint8_t dst, uint8_t src);

    // Compare-and-branch
    void cbz(uint8_t reg, bool is_64 = true);  // placeholder
    void cbnz(uint8_t reg, bool is_64 = true); // placeholder

    // Memory barrier / SIMD stack spill
    void dmb();
    void ldr_d_imm(uint8_t vt, uint8_t base, int32_t offset);
    void str_d_imm(uint8_t vt, uint8_t base, int32_t offset);

    // --- 标量浮点原语（虚拟 FP 指令的 JIT 实现所需）---
    //   V 寄存器编码与 X 寄存器共用 0..31（取低 5 位）。
    //   类型由指令自身的 ftype 字段决定（00=single,01=double）。
    //   GPR<->FPR 位搬运：FMOV Dx,Xn / FMOV Xd,Dx / FMOV Sn,Wn / FMOV Wd,Sn
    void fmov_v_from_x(uint8_t vd, uint8_t rn, bool is_double);  // Vd <- Xn 位模式
    void fmov_x_from_v(uint8_t rd, uint8_t vn, bool is_double);  // Xd <- Vn 位模式
    // 标量算术：FADD/FSUB/FMUL/FDIV  (ftype 0F 00..0C Rm Ra Rd)
    void fp_alu(uint8_t op2, uint8_t rd, uint8_t rn, uint8_t rm, bool is_double);
    // 取负 / 绝对值 / 平方根：FNEG/FABS/FSQRT  (ftype 1x 10000 .. Rn Rd)
    void fp_neg(uint8_t rd, uint8_t rn, bool is_double);
    void fp_abs(uint8_t rd, uint8_t rn, bool is_double);
    void fp_sqrt(uint8_t rd, uint8_t rn, bool is_double);
    // 类型转换：FCVT S/D 互转  (0001 1110 0110 0x11 10000 Rn Rd)
    void fp_cvt_sd(uint8_t rd, uint8_t rn, bool to_double);  // to_double: f->d, 否则 d->f
    // 整型<->FP：SCVTF/UCVTF（有/无符号整型->FP），FCVTZS/FCVTZU（FP->有/无符号整型，向0截断）
    void scvtf(uint8_t rd, uint8_t rn, bool is_double, bool src64);
    void ucvtf(uint8_t rd, uint8_t rn, bool is_double, bool src64);
    void fcvtzs(uint8_t rd, uint8_t rn, bool is_double, bool dst64);
    void fcvtzu(uint8_t rd, uint8_t rn, bool is_double, bool dst64);
    // 比较：FCMP Vn, Vm（设 NZCV）。无序时 CV=01。
    void fcmp(uint8_t vn, uint8_t vm, bool is_double);
    // CSET Wd, cond（按 cond 置 0/1，用 CSINC 别名）
    void cset(uint8_t rd, uint8_t cond);
    // CSEL Wd, Wn, Wm, cond（按 cond 选 Wn/Wm）
    void csel(uint8_t rd, uint8_t rn, uint8_t rm, uint8_t cond, bool is_64);

    // --- BPF register access ---
    void load_bpf(uint8_t bpf_reg, uint8_t dst);
    void store_bpf(uint8_t bpf_reg, uint8_t src, bool is_64);

    // --- Register flush/reload ---
    void flush_to_vm();
    void reload_from_vm();
    void reload_caller_saved();
    void spill_caller_saved();
    void restore_caller_saved();

    // --- Helper call ---
    void call_helper(void* addr);
    // LDR literal：装载此前 emit 的 8 字节字面量数据（IC 槽地址重引用）
    void ldr_literal_at(uint8_t dst, size_t data_off);

    // --- 直连/间接 call 快路径共用骨架（emit_call_bpf / emit_call_indirect 组合调用） ---
    // frame[0]（callee 编译期帧大小）来源：直连为立即数，间接从 IC 槽 frame 字段取
    struct FrameSrc {
        bool from_slot;
        uint64_t imm;      // from_slot=false：callee_frame 立即数
        size_t lit_off;    // from_slot=true：快路径槽地址字面量偏移（ldr-literal 重取）
    };
    // W0 = flags；返回 CBNZ 占位（非 0 走 .slow）
    size_t emit_call_flags_check();
    struct PushFrameJumps {
        size_t slow_cs;      // stack cache miss (CoW / split / pthread / invalid r10) -> .slow
        size_t overflow_cc;  // frame_base < STACK_BASE -> .overflow
    };
    // 内联 push_frame：主栈非 CoW 快路径单次校验 cur_frame + frame_base，未命中回退 caller 的 .slow
    PushFrameJumps emit_push_frame_inline(const FrameSrc& src, uint64_t ret_gpa);
    // .overflow：原子置 VM_KILLED -> vm_exit
    void emit_call_overflow_stub(size_t overflow_b);
    // .cont：r10 reload + flags/pc 检查；cont_jmps 为跳入 .cont 的 b 占位集合
    void emit_call_cont_tail(uint64_t ret_gpa, std::initializer_list<size_t> cont_jmps);

    // 条件跳转公共段：校验 op、映射 ARM 条件码、装操作数并置 flags。非法 op 返回
    // false。emit_jmp / emit_jmp_deopt 共用
    bool jmp_load_operands(const bpf_insn* insn, bool is_64, uint8_t& cc);

    // --- TLB inline ---
    MemAccessContext begin_mem_access(uint8_t base_reg, int16_t offset,
                                      int access_size, bool is_write);
    void finish_mem_access(MemAccessContext& ctx,
                           std::vector<AbortPatchInfo>& abort_patches, int bpf_index);
};

// AArch64 condition codes
namespace ARMCond {
    constexpr uint8_t EQ = 0;  // Equal / Zero
    constexpr uint8_t NE = 1;  // Not Equal / Not Zero
    constexpr uint8_t CS = 2;  // Carry Set (unsigned >=)
    constexpr uint8_t CC = 3;  // Carry Clear (unsigned <)
    constexpr uint8_t MI = 4;  // Negative
    constexpr uint8_t PL = 5;  // Positive or Zero
    constexpr uint8_t VS = 6;  // Overflow
    constexpr uint8_t VC = 7;  // No Overflow
    constexpr uint8_t HI = 8;  // Unsigned Higher
    constexpr uint8_t LS = 9;  // Unsigned Lower or Same
    constexpr uint8_t GE = 10; // Signed >=
    constexpr uint8_t LT = 11; // Signed <
    constexpr uint8_t GT = 12; // Signed >
    constexpr uint8_t LE = 13; // Signed <=
    constexpr uint8_t AL = 14; // Always
}

#endif // __aarch64__

#endif // AARCH64_EMITTER_H
