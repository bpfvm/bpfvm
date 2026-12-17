// 函数入口帧槽：bpfvm-ld 在每个可执行 section 头部插入 8 字节，位于段首函数
// （-ffunction-sections 下即唯一函数）入口地址 -8 处。VM 的 push_frame / JIT
// 的直接调用序列在此读该函数的编译期栈帧大小（-fstack-size-section 的
// .stack_sizes 值），取代全局 -S/--stack-limit 每帧等量预留。
//
// 小端 8 字节布局（对应 struct bpf_insn）：
//   bits 0..3:        固定 0（code 低 4 位恒为 0 -> cls=BPF_LD 且非 lddw 0x18，
//                     永远是非法 eBPF opcode，作为函数边界硬哨兵）
//   bits 4..31:       向上 16 字节对齐后的帧大小 >> 4（0xFFFFFFF0 为 FALLBACK；
//                     当前上限 FRAME_SLOT_MAX_SIZE 与 frame_base[0] 24 位对齐，
//                     未来扩宽 frame_base[0] 时仅需调大此常量）
//   bits 32..63(imm): FRAME_SLOT_MAGIC ("bpvm")
#pragma once
#include <cstdint>

constexpr uint64_t FRAME_SLOT_MAGIC    = 0x6270766DULL; // "bpvm"
constexpr uint64_t FRAME_SLOT_MAX_SIZE = 0xFFFFF0ULL;   // 与 frame_base[0] 24 位上限对齐
constexpr uint64_t FRAME_SLOT_FALLBACK = 0xFFFFFFF0ULL;

constexpr uint64_t make_frame_slot(uint64_t frame_size) {
    uint64_t aligned = (frame_size > FRAME_SLOT_MAX_SIZE)
        ? FRAME_SLOT_FALLBACK
        : ((frame_size + 15ULL) & ~15ULL);
    return (FRAME_SLOT_MAGIC << 32) | aligned;
}

constexpr bool decode_frame_slot(uint64_t v, uint64_t& frame_size) {
    if ((v >> 32) != FRAME_SLOT_MAGIC || (v & 0xFULL) != 0) return false;
    uint64_t sz = v & 0xFFFFFFFFULL;
    if (sz > FRAME_SLOT_MAX_SIZE) return false;
    frame_size = sz;
    return true;
}
