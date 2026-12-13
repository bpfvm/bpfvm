//
// x86_emitter.h — x86_64-specific JIT code emitter.
//
// ═══════════════════════════════════════════════════════════════════
// x86_64 寄存器分配方案
// ═══════════════════════════════════════════════════════════════════
//
// 所有 11 个 BPF 寄存器都映射到 x86 物理寄存器，消除纯计算路径上的
// 内存访问。BPF callee-saved 寄存器对齐 x86 callee-saved 寄存器，
// 使它们在调用 helper 函数时自动存活。
//
//   x86 寄存器 │ BPF   │ ABI 类型       │ 用途
//  ────────────┼───────┼────────────────┼─────────────────────────
//   R8         │ r0    │ caller-saved   │ 返回值 / 累加器
//   R9         │ r1    │ caller-saved   │ 常用基址寄存器
//   R10        │ r2    │ caller-saved   │ 参数寄存器
//   RDI        │ r3    │ caller-saved   │ 参数寄存器
//   RSI        │ r4    │ caller-saved   │ 参数寄存器
//   RDX        │ r5    │ caller-saved   │ 参数寄存器（最低使用频率）
//   RBX        │ r6    │ callee-saved   │ BPF callee-saved
//   R12        │ r7    │ callee-saved   │ BPF callee-saved
//   R13        │ r8    │ callee-saved   │ BPF callee-saved
//   R14        │ r9    │ callee-saved   │ BPF callee-saved
//   R15        │ r10   │ callee-saved   │ 只读帧指针（永远不写回）
//  ────────────┼───────┼────────────────┼─────────────────────────
//   RAX        │ —     │ scratch        │ TLB 地址 / 返回值 / 立即数
//   RCX        │ —     │ scratch        │ 移位计数 (CL)
//   R11        │ —     │ scratch        │ TLB SIB 索引
//   RBP        │ —     │ 固定           │ vm* 指针 ([rbp+disp] 寻址)
//   RSP        │ —     │ 固定           │ 硬件栈指针
//
// Helper 调用策略：
//   - TLB miss 慢速路径：push/pop 6 个 caller-saved（callee-saved 自动存活）
//   - Safepoint：flush_to_vm + call + reload_caller_saved
//   - Syscall：flush_to_vm + call + reload_from_vm（syscall 可能改任意寄存器）
//   - BPF CALL：快速路径直接进入已编译 callee；未编译/慢路径 flush_to_vm + jmp
//     vm_exit（重新进入 JIT 循环）
//   - EXIT：帧弹出后选择性写回（返回路径恢复调用者 r6-r9/r10）+ jmp vm_exit；
//     顶层退出（哨兵帧）flush_to_vm 写回全部寄存器，r0 即退出码
//
// ═══════════════════════════════════════════════════════════════════

#ifndef X86_EMITTER_H
#define X86_EMITTER_H

#include "jit_base_emitter.h"
#include "jit.h"

#if defined(__x86_64__)

struct bpf_insn;

// ---------------------------------------------------------------------------
// x86_64 register encoding (ModRM rm/reg field values)
// ---------------------------------------------------------------------------
namespace X86 {
    constexpr uint8_t RAX = 0;
    constexpr uint8_t RCX = 1;
    constexpr uint8_t RDX = 2;
    constexpr uint8_t RBX = 3;
    constexpr uint8_t RSP = 4;
    constexpr uint8_t RBP = 5;
    constexpr uint8_t RSI = 6;
    constexpr uint8_t RDI = 7;
    constexpr uint8_t R8  = 8;
    constexpr uint8_t R9  = 9;
    constexpr uint8_t R10 = 10;
    constexpr uint8_t R11 = 11;
    constexpr uint8_t R12 = 12;
    constexpr uint8_t R13 = 13;
    constexpr uint8_t R14 = 14;
    constexpr uint8_t R15 = 15;
}

// BPF register -> x86 register mapping (all 11 BPF registers)
constexpr uint8_t BPF_REG_MAP[11] = {
    X86::R8,  X86::R9,  X86::R10, X86::RDI, X86::RSI, X86::RDX,
    X86::RBX, X86::R12, X86::R13, X86::R14, X86::R15,
};

// Caller-saved BPF registers: r0-r5
// These must be saved/restored around helper calls.
constexpr int BPF_CALLER_SAVED_COUNT = 6;
constexpr uint8_t BPF_CALLER_SAVED_X86[BPF_CALLER_SAVED_COUNT] = {
    X86::R8, X86::R9, X86::R10, X86::RDI, X86::RSI, X86::RDX,
};

// ---------------------------------------------------------------------------
// X86Emitter: full x86_64 JIT backend
// ---------------------------------------------------------------------------
class X86Emitter : public EmitterBase {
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
        mul_plan_.clear();
        xmm_spills_.clear();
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
                        std::vector<JumpPlaceholder>& placeholders);
    void emit_ja(const bpf_insn* insn, int current_index,
                 std::vector<JumpPlaceholder>& placeholders);
    void emit_ja32(const bpf_insn* insn, int current_index,
                   std::vector<JumpPlaceholder>& placeholders);

    void emit_call_syscall(const bpf_insn* insn, int current_index,
                           uint64_t entry_gpa);
    // 虚拟浮点指令（src_reg=2）的 JIT 实现（见 .cpp 实现注释）。命中返回 true；
    // 未命中（如 x86 的 uint fp<->int 转换）由 emit_call_softfp_slow 回退到
    // helper_do_softfp（do_softfp）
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

    MemAccessContext begin_mem_access(uint8_t base_x86_reg, int16_t offset,
                                      int access_size, bool is_write);
    void finish_mem_access(MemAccessContext& ctx,
                           std::vector<AbortPatchInfo>& abort_patches, int bpf_index);

    // --- Patching (x86-specific: Jcc rel32, JMP rel32) ---
    void patch_branch_cond(size_t inst_offset, size_t target_offset);
    void patch_branch_uncond(size_t inst_offset, size_t target_offset);
    // abort 跳转补丁: x86 的 abort 是 jcc rel32(+/-2GB), 与普通条件补丁同机制
    void patch_branch_abort(size_t off, size_t target) { patch_branch_cond(off, target); }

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
        int8_t  guest_slot;    // >= 0: also store base_x86 into [rsp + guest_slot*8]
        int8_t  seg_cache_idx; // >= 0: inline TLB reload into [rsp + seg_cache] before helper
        int8_t  restore_r11_slot; // >= 0: reload R11 from [rsp + slot*8] before resuming
        int32_t min_off;
        int32_t span;
        bool has_write;
        bool is_entry_r10_hoist;
        uint64_t first_gpa;
    };
    struct XmmSpillSlot {
        int16_t off;
        uint8_t xmm;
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
        size_t fail_jne;
        uint64_t insn_gpa;
    };
    struct ColdContStub {
        size_t mismatch_jne;
        size_t flags_jnz;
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
        size_t flags_jnz;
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
    std::vector<uint8_t> mul_plan_; // 0 = none, 1 = mul producing hi in R11, 2 = UMULH reading R11
    std::vector<XmmSpillSlot> xmm_spills_; // private [r10+off] slots promoted to xmm4..xmm15
    std::vector<SegCacheInfo> seg_caches_;
    size_t vm_exit_fast_offset_ = 0;
    size_t raw_flush_and_exit_offset_ = 0;
    static constexpr int kFastEntryFlagOff = 104;
    static constexpr int kSegCacheBaseOff  = 112;
    static constexpr int kBaseFrameBytes   = 120;
    static constexpr int kMaxSegCaches     = 6;
    int frame_bytes_ = kBaseFrameBytes;
    int cur_bpf_idx_ = -1;

    static int seg_gb_off(int c)    { return kSegCacheBaseOff + c * 24; }
    static int seg_lim_off(int c)   { return kSegCacheBaseOff + c * 24 + 8; }
    static int seg_delta_off(int c) { return kSegCacheBaseOff + c * 24 + 16; }

    const XmmSpillSlot* find_xmm_spill(int16_t off) const {
        for (const auto& s : xmm_spills_) {
            if (s.off == off) return &s;
        }
        return nullptr;
    }
    void emit_flush_xmm_spills();
    void emit_reload_xmm_spills();
    void emit_invalidate_seg_caches();
    void emit_entry_seg_prefetches();
    // Emit runtime overlap test: returns JB offset taken iff [addr_x86, addr_x86 + span)
    // overlaps the hoisted r10 frame window [R15 + hoist_r10_min_off_, +hoist_r10_span_).
    // Clobbers tmp_a and tmp_b (tmp_a must differ from addr_x86 and R15).
    size_t emit_r10_overlap_jb(uint8_t addr_x86, int32_t span, uint8_t tmp_a, uint8_t tmp_b);
    // Validate R15 against intact non-CoW main stack [STACK_BASE, +STACK_SIZE) for [min_off, +span).
    // Returns JAE jump offsets on miss; on fall-through sets RAX = R15 + stack_host_delta.
    std::vector<size_t> emit_stack_fast_check(int32_t min_off, int32_t span);
    std::vector<size_t> emit_refresh_hoisted_r10();
    void emit_tlb_index_r11(uint8_t addr_x86);
    uint8_t emit_coalesced_base(const CoalescePlanEntry& ce);

    // Leaf-function r10 stack host_base hoisting state
    bool hoist_r10_ = false;
    bool r10_private_spills_ = false;
    uint64_t entry_gpa_ = 0;
    int32_t hoist_r10_min_off_ = 0;
    int32_t hoist_r10_span_ = 0;
    bool hoist_r10_has_write_ = false;
    uint64_t hoist_r10_entry_gpa_ = 0;

    // Intra-block codegen state (reset at branch targets & calls)
    int rax_cached_slot_ = -1;
    int r11_cached_slot_ = -1;
    bool r11_holds_mul_hi_ = false;
    int8_t copy_of_[11] = {-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
    bool cf_valid_ = false;
    bool cf_is_sub_ = false;
    uint8_t cf_sum_ = 0;
    uint8_t cf_op1_ = 255;
    uint8_t cf_op2_ = 255;
    bool cf_is_64_ = true;
    bool adc_cf_valid_ = false;
    uint8_t adc_carry_reg_ = 255;
    bool umulh_valid_ = false;
    uint8_t umulh_a1_ = 255;
    uint8_t umulh_a2_ = 255;
    uint8_t umulh_b1_ = 255;
    uint8_t umulh_b2_ = 255;

    void invalidate_flags() {
        cf_valid_ = false;
        cf_is_sub_ = false;
        adc_cf_valid_ = false;
    }
    void reset_block_state() {
        rax_cached_slot_ = -1;
        r11_cached_slot_ = -1;
        r11_holds_mul_hi_ = false;
        for (int i = 0; i < 11; i++) copy_of_[i] = -1;
        invalidate_flags();
        umulh_valid_ = false;
    }
    void invalidate_reg_copy(uint8_t r) {
        if (r < 11) copy_of_[r] = -1;
        for (int i = 0; i < 11; i++) {
            if (copy_of_[i] == (int8_t)r) copy_of_[i] = -1;
        }
    }
    void on_reg_written_umulh(uint8_t r) {
        if (!umulh_valid_) return;
        if (umulh_a1_ == r) umulh_a1_ = 255;
        if (umulh_a2_ == r) umulh_a2_ = 255;
        if (umulh_b1_ == r) umulh_b1_ = 255;
        if (umulh_b2_ == r) umulh_b2_ = 255;
        if ((umulh_a1_ == 255 && umulh_a2_ == 255) || (umulh_b1_ == 255 && umulh_b2_ == 255)) {
            umulh_valid_ = false;
        }
    }
    void on_reg_written(uint8_t r, bool preserves_flags = false) {
        on_reg_written_umulh(r);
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

    // --- Direct physical-register x86_64 primitives ---
    void lea_reg_base_disp(uint8_t dst, uint8_t base, int32_t disp);
    void lea_rax_base_disp(uint8_t base, int32_t disp);
    void emit_modrm_base_disp(uint8_t base_x86, uint8_t reg_field, int32_t disp);
    void emit_rsp_mem_op(uint8_t opcode, uint8_t reg, int32_t disp);
    void load_slot(uint8_t dst, int slot_idx);
    void store_slot(int slot_idx, uint8_t src);
    void cmp_reg_slot(uint8_t reg, int slot_idx);
    void emit_coalesce_check(const CoalescePlanEntry& entry);
    void emit_ldx_at_base(uint8_t base_x86, uint8_t mode, uint8_t size_field, uint8_t dst_x86, int32_t disp);
    void emit_st_at_base(uint8_t base_x86, uint8_t size_field, int32_t imm, int32_t disp);
    void emit_stx_at_base(uint8_t base_x86, uint8_t size_field, uint8_t src_x86, int32_t disp);
    void emit_ldx_at_rax(uint8_t mode, uint8_t size_field, uint8_t dst_x86, int32_t disp) {
        emit_ldx_at_base(X86::RAX, mode, size_field, dst_x86, disp);
    }
    void emit_st_at_rax(uint8_t size_field, int32_t imm, int32_t disp) {
        emit_st_at_base(X86::RAX, size_field, imm, disp);
    }
    void emit_stx_at_rax(uint8_t size_field, uint8_t src_x86, int32_t disp) {
        emit_stx_at_base(X86::RAX, size_field, src_x86, disp);
    }
    static bool is_inline_softfp(uint32_t imm);
    void alu_rr(uint8_t opcode, uint8_t dst, uint8_t src, bool is_64);
    void alu_ri(uint8_t slash, uint8_t dst, int32_t imm, bool is_64);
    void imul_rr(uint8_t dst, uint8_t src, bool is_64);
    void imul_ri(uint8_t dst, int32_t imm, bool is_64);
    void shift_r_imm(uint8_t slash, uint8_t dst, uint8_t count, bool is_64);
    void shift_r_cl(uint8_t slash, uint8_t dst, bool is_64);
    void neg_r(uint8_t dst, bool is_64);
    void mov_r_imm(uint8_t dst, int32_t imm, bool is_64);
    void mov_r_imm64(uint8_t dst, uint64_t imm);
    void test_rr(uint8_t dst, uint8_t src, bool is_64);
    void test_ri(uint8_t dst, int32_t imm, bool is_64);

    // --- ModRM ---
    static uint8_t modrm(uint8_t mod, uint8_t reg, uint8_t rm) {
        return (mod << 6) | ((reg & 7) << 3) | (rm & 7);
    }

    // --- REX byte construction ---
    // W=64-bit operand, R=reg extension, X=index extension, B=rm/base extension
    static uint8_t rex(bool w, bool r, bool x, bool b) {
        return 0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (x ? 2 : 0) | (b ? 1 : 0);
    }

    // --- Memory access (frame-relative: [RBP + disp32]) ---
    void load_r64(uint8_t dst, int32_t disp);
    void store_r64(int32_t disp, uint8_t src);
    // mov r64, [rip+disp32]：装载此前 emit 的 8 字节字面量数据（disp32 有符号，
    // 同片段内反向引用，如 IC 槽地址的复用）
    void mov_rip_literal(uint8_t dst, size_t data_off);

    // --- 直连/间接 call 快路径共用骨架（emit_call_bpf / emit_call_indirect 组合调用） ---
    // frame[0]（callee 编译期帧大小）来源：直连为立即数，间接从 IC 槽 frame 字段取
    struct FrameSrc {
        bool from_slot;
        uint64_t imm;      // from_slot=false：callee_frame 立即数
        size_t lit_off;    // from_slot=true：快路径槽地址字面量偏移（rip 重取）
    };
    // cmp vm->flags, 0；返回 JNZ 占位（非 0 走 .slow）
    size_t emit_call_flags_check();
    struct PushFrameJumps {
        size_t slow_jae;     // stack cache miss (CoW / split / pthread / invalid r10) -> .slow
        size_t overflow_jb;  // frame_base < STACK_BASE -> .overflow
    };
    // 内联 push_frame：主栈非 CoW 快路径单次校验 cur_frame + frame_base，未命中回退 caller 的 .slow
    PushFrameJumps emit_push_frame_inline(const FrameSrc& src, uint64_t ret_gpa);
    // .overflow：原子置 VM_KILLED -> vm_exit
    void emit_call_overflow_stub(size_t overflow_jb);
    // .cont：r10 reload + flags/pc 检查；cont_jmps 为跳入 .cont 的 jmp 占位集合
    void emit_call_cont_tail(uint64_t ret_gpa, std::initializer_list<size_t> cont_jmps);

    // 条件跳转公共段：校验 op、映射 x86 条件码（两字节形式低字节）、装操作数并置
    // EFLAGS。非法 op 返回 false。emit_jmp / emit_jmp_deopt 共用
    bool jmp_load_operands(const bpf_insn* insn, bool is_64, uint8_t& x86_cc);

    // --- SIB-addressed operations: [RBP + R11 + disp32] ---
    //     R11 用作 TLB 索引寄存器（scratch 寄存器）
    void sib_op_reg(uint8_t opcode, uint8_t reg, int32_t disp);
    void sib_op_rax(uint8_t opcode, int32_t disp) { sib_op_reg(opcode, X86::RAX, disp); }

    // --- BPF register access ---
    //     所有 BPF 寄存器都在 x86 物理寄存器中，load/store 只做 reg-to-reg mov
    void load_bpf(uint8_t bpf_reg, uint8_t x86_dst);
    void store_bpf(uint8_t bpf_reg, uint8_t x86_src);

    // --- Register flush/reload for helper calls ---
    //     flush: 写回 vm->reg[]  reload: 从 vm->reg[] 加载
    void flush_to_vm();           // 写回全部 10 个可写 BPF 寄存器
    void reload_from_vm();        // 加载全部 10 个可写 BPF 寄存器
    void reload_caller_saved();   // 只加载 r0-r5
    void spill_caller_saved();    // push r0-r5 到 x86 栈（TLB miss 快速保存）
    void restore_caller_saved();  // pop 恢复 r0-r5（反向顺序）

    // --- Inline DIV/MOD ---
    void emit_inline_div(bool is_64, bool is_unsigned, bool is_mod);

    // --- Register-to-register ---
    void mov_r64(uint8_t dst, uint8_t src);
    void mov_r32(uint8_t dst, uint8_t src);  // 32-bit mov (zero-extends to 64)

    // --- Control flow ---
    void jcc_rel32(uint8_t cc);
    void jmp_rel32();

    // --- Immediate / common patterns ---
    void mov_rax_imm64(uint64_t val);
    void call_helper(void* addr);
    void test_rax_rax();   void test_eax_eax();  void test_al_al();

    // --- Prologue/epilogue helpers ---
    void push_rbp();       void pop_rbp();
    void push_reg(uint8_t r);
    void pop_reg(uint8_t r);

    // --- SSE2/SSE floating-point (虚拟 FP 指令的 JIT 实现所需原语) ---
    //   寄存器编码同 x86 整数（xmm0=0 ... xmm15=15），用 REX 的 R/X/B 扩展。
    //
    //   位搬运（整数寄存器 <-> xmm，纯位模式搬运，无转换）：
    //     movq xmmN, r64  : REX.W 66 0F 6E /r     (xmm <- r64 位模式)
    //     movq r64, xmmN  : REX.W 66 0F 7E /r     (r64 <- xmm 位模式)
    //     movd xmmN, r32  : 66 0F 6E /r           (xmm 低 32 位 <- r32，高位清零)
    //     movd r32, xmmN  : 66 0F 7E /r           (r32 <- xmm 低 32 位)
    //
    //   标量双精度算术（F2 前缀，dst = dst (op) src，reg=dst rm=src）：
    //     addsd F2 0F 58   subsd F2 0F 5C   mulsd F2 0F 59   divsd F2 0F 5E
    //   标量单精度算术（F3 前缀）：
    //     addss F3 0F 58   subss F3 0F 5C   mulss F3 0F 59   divss F3 0F 5E
    //   sqrtsd F2 0F 51 /r   sqrtss F3 0F 51 /r  (reg=dst rm=src)
    //   xorps 0F 57 /r  (位异或，用于 neg：翻转符号位)
    //
    //   类型转换：
    //     cvtsi2sd/si2ss xmm, r64 : (REX.W) F2/F3 0F 2A /r   有符号整数->fp
    //     cvttsd2si r64, xmm      : REX.W F2 0F 2C /r        double->有符号 int64 (向0截断)
    //     cvttss2si r64, xmm      : REX.W F3 0F 2C /r        float ->有符号 int64 (向0截断)
    //     cvtss2sd xmm, xmm       : F3 0F 5A /r              float ->double (extend)
    //     cvtsd2ss xmm, xmm       : F2 0F 5A /r              double->float  (trunc)
    void sse_movq_xmm_r64(uint8_t xmm, uint8_t r64);   // xmm <- r64 位模式 (8B)
    void sse_movq_r64_xmm(uint8_t r64, uint8_t xmm);   // r64 <- xmm 位模式 (8B)
    void sse_movd_xmm_r32(uint8_t xmm, uint8_t r32);   // xmm[0:31] <- r32, 高位清零
    void sse_movd_r32_xmm(uint8_t r32, uint8_t xmm);   // r32 <- xmm[0:31]
    // prefix=0xF2(double)/0xF3(float)。dst (op)= src。
    void sse_alu_scalar(uint8_t prefix, uint8_t op, uint8_t dst_xmm, uint8_t src_xmm);
    void sse_sqrt_scalar(uint8_t prefix, uint8_t dst_xmm, uint8_t src_xmm);
    void sse_xorps(uint8_t dst_xmm, uint8_t src_xmm);  // dst ^= src（位异或）
    void sse_andps(uint8_t dst_xmm, uint8_t src_xmm);  // dst &= src（位与，fabs 清符号位）
    void sse_orps(uint8_t dst_xmm, uint8_t src_xmm);   // dst |= src（位或，copysign 置符号位）
    // is_signed64: true->64位有符号(REX.W), false->32位有符号
    void sse_cvtsi2sd(uint8_t dst_xmm, uint8_t src_x86, bool is_signed64);
    void sse_cvtsi2ss(uint8_t dst_xmm, uint8_t src_x86, bool is_signed64);
    void sse_cvtsd2si(uint8_t dst_x86, uint8_t src_xmm); // double->有符号 int64
    void sse_cvtss2si(uint8_t dst_x86, uint8_t src_xmm); // float ->有符号 int64
    void sse_cvtss2sd(uint8_t dst_xmm, uint8_t src_xmm); // float ->double
    void sse_cvtsd2ss(uint8_t dst_xmm, uint8_t src_xmm); // double->float
    // UCOMISS/UCOMISD 设置 EFLAGS（无序比较不触发 #IA）。返回比较后的跳转偏移处需要
    // caller 用 Jcc 读取；这里只发比较指令本身。
    void sse_ucomisd(uint8_t xmm_a, uint8_t xmm_b);
    void sse_ucomiss(uint8_t xmm_a, uint8_t xmm_b);
};

#endif // __x86_64__

#endif // X86_EMITTER_H
