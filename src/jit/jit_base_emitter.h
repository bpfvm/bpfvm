//
// jit_base_emitter.h — Architecture-independent code emission base.
//

#ifndef JIT_BASE_EMITTER_H
#define JIT_BASE_EMITTER_H

#include <cstdint>
#include <cstring>
#include <vector>
#include "jit.h"

class EmitterBase {
protected:
    std::vector<uint8_t> buf_;

    // VM field offsets (set via set_vm_offsets)
    size_t off_reg_ = 0;
    size_t off_pc_ = 0;
    size_t off_flags_ = 0;
    size_t off_tlb_ = 0;
    size_t off_insn_count_ = 0;
    size_t off_insn_limit_ = 0;
    size_t off_stack_limit_ = 0;   // offsetof(vm, options) + offsetof(vmOptions, stack_limit)
    size_t off_scratch_ = 0;       // offsetof(vm, jit_scratch)
    size_t off_stack_limit_w_ = 0; // offsetof(vm, stack_limit_w)
    size_t off_stack_host_delta_ = 0; // offsetof(vm, stack_host_delta)
    bool insn_count_enabled_ = false;
    bool budget_enabled_ = false;

    // Helper function pointers (set via set_helpers)：指向 JitCompiler 构造期生成的
    // 同一份 HelperTable，各 emitter 共享。
    const HelperTable* helpers_ = nullptr;

    // vm_exit offset (set by emit_prologue, used by all emit_* methods)
    size_t vm_exit_offset = 0;
    size_t flush_and_exit_offset_ = 0;
    // entry_fast offset (set by emit_prologue): 跳过 entry-safepoint 的第二入口，供跨函数直接跳转用。
    size_t entry_fast_offset = 0;

public:
    // 跨编译复用：清空代码缓冲（保留容量）并复位 prologue 记录的偏移。
    void reset() {
        buf_.clear();
        vm_exit_offset = 0;
        flush_and_exit_offset_ = 0;
        entry_fast_offset = 0;
    }

    // Emit deferred cold paths (TLB miss, safepoint slow, etc.) at the end of
    // the compiled fragment so hot paths stay linear and I-cache compact.
    void emit_cold_stubs(std::vector<AbortPatchInfo>& abort_patches) {
        (void)abort_patches;
    }

    // Try to fuse a multi-instruction BPF idiom starting at idx.
    // Returns number of BPF instructions consumed (>= 2), or 0 if not matched.
    int try_emit_peephole(const bpf_insn* entry_pc, int idx, int num_insns,
                          std::vector<JumpPlaceholder>& placeholders) {
        (void)entry_pc; (void)idx; (void)num_insns; (void)placeholders;
        return 0;
    }

    // Optional pre-pass for intra-block base-register TLB coalescing.
    void prepare_coalescing(const bpf_insn* entry_pc, uint64_t entry_gpa, int num_insns,
                            const std::vector<bool>& reachable,
                            const std::vector<uint32_t>& branch_in_count) {
        (void)entry_pc; (void)entry_gpa; (void)num_insns;
        (void)reachable; (void)branch_in_count;
    }

    // Hook invoked right before emitting each reachable BPF instruction.
    void on_bpf_insn(int idx) { (void)idx; }

    // Optional prologue hook emitted right before the first BPF instruction.
    void emit_entry_hoists() {}

    // --- Byte emission ---
    void emit8(uint8_t v) { buf_.push_back(v); }
    void emit16(uint16_t v) {
        buf_.push_back(v & 0xFF);
        buf_.push_back((v >> 8) & 0xFF);
    }
    void emit32(uint32_t v) {
        buf_.push_back(v & 0xFF);
        buf_.push_back((v >> 8) & 0xFF);
        buf_.push_back((v >> 16) & 0xFF);
        buf_.push_back((v >> 24) & 0xFF);
    }
    void emit64(uint64_t v) {
        emit32((uint32_t)v);
        emit32((uint32_t)(v >> 32));
    }

    size_t size() const { return buf_.size(); }
    uint8_t* data() { return buf_.data(); }
    // entry_fast offset 的只读访问，供 compile() 存入 JitEntry。
    size_t get_entry_fast_offset() const { return entry_fast_offset; }

    // --- VM state setup (call before each compilation session) ---
    void set_vm_offsets(size_t off_reg, size_t off_pc, size_t off_flags,
                        size_t off_tlb, size_t off_stack_limit, size_t off_scratch,
                        size_t off_stack_limit_w, size_t off_stack_host_delta) {
        off_reg_ = off_reg; off_pc_ = off_pc; off_flags_ = off_flags;
        off_tlb_ = off_tlb; off_stack_limit_ = off_stack_limit; off_scratch_ = off_scratch;
        off_stack_limit_w_ = off_stack_limit_w; off_stack_host_delta_ = off_stack_host_delta;
    }
    void set_budget(size_t off_insn_count, size_t off_insn_limit, bool budget_enabled) {
        insn_count_enabled_ = true;
        off_insn_count_ = off_insn_count;
        off_insn_limit_ = off_insn_limit;
        budget_enabled_ = budget_enabled;
    }
    void set_helpers(const HelperTable& h) { helpers_ = &h; }
};

#endif // JIT_BASE_EMITTER_H
