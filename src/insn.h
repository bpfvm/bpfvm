#ifndef INSN_H
#define INSN_H
#include "elf_loader.h"
#include "frame_slot.h"

#include <list>
#include <map>
#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <assert.h>
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <string>
#include <unordered_set>
#include <vector>
#include <unistd.h>
#include <sys/mman.h>

extern std::mutex log_mutex;

#define STACK_SIZE (16 * 1024 * 1024)
#define STACK_BASE 0x10000000ULL
// 栈区必须整体位于 0x40000000 之下：guest 模块加载区（PIE/ldso/依赖库）从
// 0x40000000 起分配（elf_loader.cpp 的 next_alloc），上界越过即静默重叠。
static_assert(STACK_BASE + STACK_SIZE <= 0x40000000ULL, "guest stack overlaps module load area");

// 栈帧 frame_base[0] 的编码（规范化：total = stack_size + alloca_len 按需求和，
// 不冗余存储）：
//   bit  0..23 : stack_size —— 本函数编译期帧大小（帧槽精确值或 -S 回退）
//   bit 24..47 : alloca_len —— 本函数已 alloca 的字节数
//   bit     48 : is_signal（1=信号帧 / 0=普通帧 64B）
//   bit     49 : SA_SIGINFO（信号帧 520B：槽区上方挂 siginfo_t + ucontext_t，
//                供 handler 的 r2/r3 与返回时的 sigreturn 恢复）
//   bit 50..63 : 保留
// 两字段均按字节精确编码，同受栈界约束（total <= STACK_SIZE），见下方 static_assert。
// 帧布局详见 insn.cpp 的 Stack Frame Layout。
constexpr uint32_t NORMAL_FRAME_SIZE = 64;
constexpr uint32_t SIGNAL_FRAME_SIZE = 128;
// SA_SIGINFO 信号帧：[frame_base+0,+128) 槽区；[+128,+256) siginfo_t(128B)；
// [+256,+520) ucontext_t(264B)。128/264 是 musl ABI 布局大小，与
// posix_internal.h 的 guest_siginfo/guest_ucontext 镜像互锁（static_assert）。
// 数据位于信号帧槽区上方，handler 的帧自 frame_base 向下增长，不会触碰。
constexpr uint32_t SIGINFO_FRAME_SI_OFF = SIGNAL_FRAME_SIZE;
constexpr uint32_t SIGINFO_FRAME_UC_OFF = SIGINFO_FRAME_SI_OFF + 128;
constexpr uint32_t SIGNAL_FRAME_SIGINFO_SIZE = SIGINFO_FRAME_UC_OFF + 264;
// frame[0] 24 位字段的上限须覆盖栈上界（帧的 total 及各分量都 < STACK_SIZE）。
static_assert(STACK_SIZE <= (1ull << 24), "frame[0] 24-bit fields cannot hold stack bound");
#define FRAME_FLAG_SIGNAL  (1ull << 48)
#define FRAME_SIZE_MASK    0xFFFFFFull           // bit  0..23 = 帧大小
#define FRAME_ALLOCA_MASK  0xFFFFFFull           // bit 24..47 = alloca_len
#define FRAME_ALLOCA_SHIFT 24
#define frame_flags_make(is_sig, stack_size, alloca_len) \
    (((uint64_t)(stack_size) & FRAME_SIZE_MASK) \
     | (((uint64_t)(alloca_len) << FRAME_ALLOCA_SHIFT) \
        & ((uint64_t)FRAME_ALLOCA_MASK << FRAME_ALLOCA_SHIFT)) \
     | ((is_sig) ? FRAME_FLAG_SIGNAL : 0))
#define frame_is_signal(flags0)  (((flags0) & FRAME_FLAG_SIGNAL) != 0)
#define FRAME_FLAG_SIGINFO (1ull << 49)
#define frame_has_siginfo(flags0) (((flags0) & FRAME_FLAG_SIGINFO) != 0)
#define frame_stack_size(flags0) ((uint64_t)((flags0) & FRAME_SIZE_MASK))
#define frame_alloca_len(flags0)  ((uint64_t)(((flags0) >> FRAME_ALLOCA_SHIFT) & FRAME_ALLOCA_MASK))
#define frame_total_len(flags0)   (frame_stack_size(flags0) + frame_alloca_len(flags0))


#ifndef PF_X
#define PF_X		0x1
#endif
#ifndef PF_W
#define PF_W		0x2
#endif
#ifndef PF_R
#define PF_R		0x4
#endif

struct bpf_insn {
    uint8_t	code;		/* opcode */
    uint8_t	dst_reg:4;	/* dest register */
    uint8_t	src_reg:4;	/* source register */
    int16_t	off;		/* signed offset */
    int32_t	imm;		/* signed immediate constant */
};

/*
For arithmetic and jump instructions the 8-bit 'code'
field is divided into three parts:
  +----------------+--------+--------------------+
  |   4 bits       |  1 bit |   3 bits           |
  | operation code | source | instruction class  |
  +----------------+--------+--------------------+
  (MSB)                                      (LSB)
 */

// classes
#define BPF_LD    0x00
#define BPF_LDX   0x01
#define BPF_ST    0x02
#define BPF_STX   0x03
#define BPF_ALU   0x04
#define BPF_JMP   0x05
#define BPF_JMP32 0x06
#define BPF_ALU64 0x07

// source operands
#define BPF_K     0x00 //use 32-bit immediate as source operand
#define BPF_X     0x08 //use 'src_reg' register as source operand

// op for BPF_ALU and BPF_ALU64
#define BPF_ADD   0x00
#define BPF_SUB   0x10
#define BPF_MUL   0x20
#define BPF_DIV   0x30
#define BPF_OR    0x40
#define BPF_AND   0x50
#define BPF_LSH   0x60
#define BPF_RSH   0x70
#define BPF_NEG   0x80
#define BPF_MOD   0x90
#define BPF_XOR   0xa0
#define BPF_MOV   0xb0  /* eBPF only: mov reg to reg */
#define BPF_ARSH  0xc0  /* eBPF only: sign extending shift right */
#define BPF_END   0xd0  /* eBPF only: endianness conversion */

//op for BPF_JMP and BPF_JMP32
#define BPF_JA    0x00  /* BPF_JMP only */
#define BPF_JEQ   0x10
#define BPF_JGT   0x20
#define BPF_JGE   0x30
#define BPF_JSET  0x40
#define BPF_JNE   0x50  /* eBPF only: jump != */
#define BPF_JSGT  0x60  /* eBPF only: signed '>' */
#define BPF_JSGE  0x70  /* eBPF only: signed '>=' */
#define BPF_CALL  0x80  /* eBPF BPF_JMP only: function call */
#define BPF_EXIT  0x90  /* eBPF BPF_JMP only: function return */
#define BPF_JLT   0xa0  /* eBPF only: unsigned '<' */
#define BPF_JLE   0xb0  /* eBPF only: unsigned '<=' */
#define BPF_JSLT  0xc0  /* eBPF only: signed '<' */
#define BPF_JSLE  0xd0  /* eBPF only: signed '<=' */

/*
For load and store instructions the 8-bit 'code' field is divided as:
  +--------+--------+-------------------+
  | 3 bits | 2 bits |   3 bits          |
  |  mode  |  size  | instruction class |
  +--------+--------+-------------------+
  (MSB)                             (LSB)
*/
// Size modifier for load and store
#define BPF_W   0x00    /* word */
#define BPF_H   0x08    /* half word */
#define BPF_B   0x10    /* byte */
#define BPF_DW  0x18    /* eBPF only, double word */

// Mode modifier for load and store
#define BPF_IMM  0x00  /* used for 32-bit mov in classic BPF and 64-bit in eBPF */
#define BPF_ABS  0x20  /* legacy BPF packet access (absolute)*/
#define BPF_IND  0x40  /* legacy BPF packet access (indirect)*/
#define BPF_MEM  0x60  /* regular load and store operations */
#define BPF_MEMSX  0x80  /* sign-extension load operations */
#define BPF_ATOMIC 0xc0  /*atomic operations*/

// Atomic operation codes (encoded in imm field of BPF_ATOMIC instructions)
#define BPF_FETCH   0x01
#define BPF_XCHG    (0xe0 | BPF_FETCH)
#define BPF_CMPXCHG (0xf0 | BPF_FETCH)

class vm;
class JitCompilerBase;
class Pty;
template<typename T> class JitCompiler;

// handle_signals 通过本结构带回待投递信号：sig==0 表示无信号投递。
struct sig_info {
    int sig = 0;
    uint64_t handler = 0;   // guest handler 地址
    uint64_t sa_flags = 0;  // 投递信号的 sa_flags（含 SA_RESTART/SA_SIGINFO），供重启判定
    // SA_SIGINFO 投递载荷（handle_signals 填），build_siginfo 据此构造 guest siginfo_t。
    uint64_t si_pid = 0;    // 发送方 pid
    uint64_t si_value = 0;  // sigqueue 携带的 union sigval
    int32_t si_code = 0;    // SI_USER/SI_QUEUE/SI_KERNEL/CLD_*
    int32_t si_status = 0;  // SIGCHLD：CLD_* 对应状态（退出码/信号号），其余 0
};

inline constexpr int64_t SYSCALL_RESTART = -512;
// ERESTARTNOHAND 语义：仅当没有执行信号处理函数时才重启（Linux 对 rt_sigsuspend 用之）。
// 投递了 handler 则向用户态返 -EINTR，即使 handler 带 SA_RESTART 也不重启——否则
// sigsuspend 会在 handler 返回后再次睡回等待，调用者永远拿不到返回值。
inline constexpr int64_t SYSCALL_RESTART_NOHAND = -511;

class SyscallHandler{
protected:
    static auto& maps(vm* v);
    static auto& maps_ptr(vm* v);
    static auto& maps_mutex(vm* v);
    static auto& options(vm* v);
    static auto& signal_depth(vm* v);
    static auto& tp(vm* v);
public:
    virtual ~SyscallHandler() = default;
    virtual void init(const std::shared_ptr<vm>& v) = 0;
    virtual void fini(const std::shared_ptr<vm>& v) = 0;
    virtual int64_t (syscall)(vm* v, uint32_t call) = 0;
    // 宿主侧信号（物理终端 ^C / 终端挂断 / 外部 kill 给 bpfvm）转交 handler 路由。
    // handler 凭自己掌握的进程语义（session/ctty/前台组）决定投给谁：有控制终端走
    // 前台进程组，无 ctty 退化为投给该 vm 自身。默认实现 = 直接 queue 给该 vm。
    // 调用方（如 main.cpp 的信号 handler）不再关心"PTY 模式"等 host 侧接入细节。
    virtual void host_signal(vm* v, int sig) { (void)v; (void)sig; }
    virtual bool handle_signals(vm* v, sig_info* info) = 0;
    // SA_SIGINFO 投递：push_frame 压好 siginfo 信号帧后，在帧上方构造 guest
    // siginfo_t/ucontext_t（deliver_signal 随后以 r2/r3 指向二者传给 handler）。
    // resumed_pc = 投递时定下的恢复点，写入 gregs[REG_PC]；interrupted_sp = 投递前
    // 的 r10（push_frame 已把 r10 改成帧基址，gregs[REG_SP] 不能从当前寄存器取）。
    // 帧区域刚被 push_frame 以 mmu_w 覆盖过，构造不会失败。
    virtual void build_siginfo(vm* v, uint64_t frame_base, const sig_info& info,
                               uint64_t resumed_pc, uint64_t interrupted_sp) {
        (void)v; (void)frame_base; (void)info; (void)resumed_pc; (void)interrupted_sp;
    }
    // SA_SIGINFO 信号帧返回（rt_sigreturn 语义）：按 handler 可能改写过的帧上
    // ucontext 恢复 r0..r10 与信号掩码，返回恢复后的 pc。fallback_pc = ucontext
    // 不可读时的兜底（沿用帧内恢复的现场）。
    virtual uint64_t sigreturn(vm* v, uint64_t frame_base, uint64_t fallback_pc) {
        (void)v; (void)frame_base;
        return fallback_pc;
    }
    virtual int id() = 0;
};

// 当前加载的 ELF 程序镜像信息
//   entry：程序入口
//   load_base：主程序 PIE 加载基址。静态/ET_EXEC 为 0；
//   exe：host 视角绝对路径（= load_elf 的入参）。
//   fd：exe 的宿主 fd，由 ~vmImage 关闭（唯一关闭点）。对象经 shared_ptr 引用计数
//       管理：vm 持有一份，fork 的子 vm 共享同一对象（对齐 Linux exe_file 引用计数），
//       exec 整体替换新对象（旧 fd 随引用归零关闭）。发布后字段不可变，跨线程读经
//       vm::image() 原子快照——持快照期间 fd 被钉住，不会被告方关闭（procfs 魔法链接
//       直连依赖此保证）。路径已删/不可达时仍可从 fd 读内容。
struct vmImage {
    uint64_t entry = 0;
    uint64_t load_base = 0;
    std::string exe;
    int fd = -1;
    vmImage(uint64_t entry_, uint64_t base_, std::string exe_, int fd_)
        : entry(entry_), load_base(base_), exe(std::move(exe_)), fd(fd_) {}
    ~vmImage() { if(fd >= 0) close(fd); }
};

struct vmOptions {
    bool verbose = false;
    bool raw_stack = false;
    uint64_t insn_limit = 0;  // 0 = 无限制
    // 每帧局部变量区大小的默认值（帧槽缺失/FALLBACK 时使用，见 frame_slot.h）。
    // 如果没启用动态栈能力的话，需与其编译期 -bpf-stack-size 对齐。
    uint64_t stack_limit = 16 * 1024;
    std::vector<std::string> argv;
    std::map<std::string, std::string> envp;
    std::shared_ptr<SyscallHandler> sys;
    // host 接入器 + 信号路由器，始终非空。PTY 模式开真 pty（fd 0/1/2 接 slave）；
    // 非 PTY 模式退化为仅信号路由。pump 线程读 signalfd 后调 sys->host_signal。
    std::shared_ptr<Pty> pty = nullptr;
    // chroot 根目录（宿主绝对路径）。非空时 guest 文件系统被限制在此目录下
    // （--root）。空 = 不 chroot，维持现有行为。
    std::string root;
};

struct TlbEntry {
    uint64_t guest_base;
    uint64_t limit_r;     // <=8B read upper bound on (addr - guest_base), 0 = invalid
    uint64_t limit_w;     // <=8B write upper bound on (addr - guest_base), 0 = ro/cow/invalid
    int64_t  host_delta;  // (int64_t)(uintptr_t)host_base - (int64_t)guest_base
};
static_assert(sizeof(TlbEntry) == 32, "TlbEntry must be 32 bytes");
constexpr size_t TLB_SIZE = 2048;
static_assert((TLB_SIZE & (TLB_SIZE - 1)) == 0, "TLB_SIZE must be power of 2");

// TLB 索引：直接取 4KB 页号低位（2048 槽覆盖 8MB 连续 4KB 页无冲突），
// JIT 中只需 (addr >> 7) & 0xFFE0 三条指令即可算出字节偏移。
constexpr size_t tlb_index(uint64_t addr) {
    return (addr >> 12) & (TLB_SIZE - 1);
}

// 本仓库的 BPF-on-BPF 自举 target（cmake/bpfvm-bpf-toolchain.cmake）用 libc++ LLVM 19，
// 其 std::atomic<shared_ptr<T>> 至今未实现（__cpp_lib_atomic_shared_ptr 未定义、实例化即报
// "no member named 'atomic'"，llvm-project#99980）。insn.h 被两个 target 共享，故按
// __cpp_lib_atomic_shared_ptr 条件编译：有则用成员 atomic，否则回退到 std::atomic_load/store/
// compare_exchange_*_explicit 自由函数（libc++ 支持）。
//
// compare_exchange 失败会把 expected 更新为当前值（与 std::atomic 语义一致），便于 COW 重试循环。
template <class T>
class AtomicSharedPtr {
public:
    using value_type = std::shared_ptr<T>;

    // 默认构造持空 shared_ptr；可显式传入初值（如 make_shared<T>()）。
    AtomicSharedPtr() : AtomicSharedPtr(value_type{}) {}
    explicit AtomicSharedPtr(value_type init) {
#if defined(__cpp_lib_atomic_shared_ptr)
        atomic_.emplace(std::move(init));
#else
        ptr_ = std::move(init);
#endif
    }
    // std::atomic 不可拷贝，故本类也不可拷贝；需要拷贝处（如 SharedState copy ctor）
    // 用 AtomicSharedPtr(src.load()) 显式构造一个独立的新原子对象。
    AtomicSharedPtr(const AtomicSharedPtr&) = delete;
    AtomicSharedPtr& operator=(const AtomicSharedPtr&) = delete;

    value_type load() const {
#if defined(__cpp_lib_atomic_shared_ptr)
        return atomic_->load(std::memory_order_acquire);
#else
        return std::atomic_load_explicit(&ptr_, std::memory_order_acquire);
#endif
    }
    void store(value_type desired) {
#if defined(__cpp_lib_atomic_shared_ptr)
        atomic_->store(std::move(desired), std::memory_order_release);
#else
        std::atomic_store_explicit(&ptr_, std::move(desired), std::memory_order_release);
#endif
    }
    // COW CAS：成功返回 true 并替换为 desired；失败返回 false 并把 expected 更新为当前值。
    bool compare_exchange(value_type& expected, value_type desired) {
#if defined(__cpp_lib_atomic_shared_ptr)
        return atomic_->compare_exchange_weak(expected, std::move(desired),
                                              std::memory_order_acq_rel, std::memory_order_acquire);
#else
        return std::atomic_compare_exchange_weak_explicit(&ptr_, &expected, std::move(desired),
                                                          std::memory_order_acq_rel, std::memory_order_acquire);
#endif
    }
private:
#if defined(__cpp_lib_atomic_shared_ptr)
    // optional 绕开 std::atomic 不可拷贝构造的限制，让 copy/赋值被 delete 的同时
    // 仍能用 AtomicSharedPtr(value_type) 在 ctor body 内 emplace 构造成员。
    std::optional<std::atomic<value_type>> atomic_;
#else
    mutable value_type ptr_;
#endif
};

// 所有调试回调的不可变集合，整体原子替换（见 AtomicDebugHooks），让一次 GDB 会话配置的
// 回调原子生效，读端不会读到半新半旧的组合。
struct DebugHooks {
    // vm 派生（fork / CLONE_THREAD）通知：父 vm 在 do_clone 内同步调用。
    std::function<void(vm* parent, vm* child, bool is_thread)> create;
    // syscall entry/return 钩子：do_syscall 在执行真 syscall 的前/后同步调用。回调在 vm 线程
    // 内执行——回调阻塞即 vm 阻塞，返回即 vm 继续。命中 catch/exec 事件则回调自行
    // set_flags(VM_DEBUG_STOP)，调用方据此 debug_park（停止模型见 gdb_server.h 文件头）。
    std::function<void(vm* v, uint32_t call)> syscall_entry;
    std::function<void(vm* v, uint32_t call)> syscall_return;
    // 取指后执行前的停止点检查（软断点）。命中断点则 set_flags(VM_DEBUG_STOP)，调用方据此
    // debug_park。由 GdbServer 注册：闭包查 gdbserver 自维护的 per-vm 断点集。
    std::function<void(vm* v)> breakpoint;
};
class AtomicDebugHooks {
public:
    using value_type = std::shared_ptr<const DebugHooks>;
    AtomicDebugHooks() : ptr_(std::make_shared<const DebugHooks>()) {}
    value_type load() const { return ptr_.load(); }
    void store(value_type desired) { ptr_.store(std::move(desired)); }
private:
    AtomicSharedPtr<const DebugHooks> ptr_;
};

class vm: public std::enable_shared_from_this<vm> {
private:
    // -- JIT-critical fields (must be before TLB so offsets fit in AArch64 STR/LDR 12-bit immediate) --
    vmOptions options;
    uint64_t pc_;
    uint64_t reg[11];
    std::atomic<uint32_t> flags{0};
    // 内联 push_frame 时暂存 frame_base：write-probe 的内联 TLB 踩掉全部 scratch 寄存器，
    //   frame_base 无处安放；压栈会在 abort 跳 .flush_and_exit 时栈失衡。存这里安全。
    uint64_t jit_scratch = 0;
    uint64_t insn_count = 0;              // 已执行指令计数（JIT+解释器共用，单线程访问）
    // 栈段直通缓存：[STACK_BASE, STACK_BASE+STACK_SIZE) 可写且非 CoW 时有效；
    // flush_tlb() 清零 stack_limit_w 使其自动回退慢路径（安全覆盖 fork CoW/unmap）。
    uint64_t stack_limit_w = 0;
    int64_t  stack_host_delta = 0;
    TlbEntry tlb[TLB_SIZE]{};
    // -- other fields --
    AtomicSharedPtr<const vmImage> image_;
    std::shared_ptr<std::vector<memmap>> maps = std::make_shared<std::vector<memmap>>();
    std::shared_ptr<std::mutex> maps_mutex = std::make_shared<std::mutex>();
    pthread_mutex_t wait_mutex;
    pthread_cond_t wait_cv;
    size_t signal_depth = 0;
    uint64_t interp_insns = 0;
    uint64_t tp_ = 0;                     // thread pointer（BPF_SYS_SET_TLS 设置；单线程 TLS 模拟）

    std::unique_ptr<JitCompilerBase> jit;

    // ERESTARTSYS：可重启 syscall 被信号打断后，syscall() 返回 SYSCALL_RESTART，
    // do_syscall 在此记录该 syscall 指令地址。0 = 无待决重启。deliver_signal 投递
    // 信号时据此 + SA_RESTART 决定重启（PC 回该地址）或转 -EINTR，随后清零。
    uint64_t restart_syscall_pc_ = 0;
    // 待决重启是否为 NOHAND 语义（SYSCALL_RESTART_NOHAND）：deliver_signal 投递
    // handler 时忽略 SA_RESTART 一律转 -EINTR。
    bool restart_nohand_ = false;

    // 调试回调集合（见 DebugHooks）。原子整体替换，fork/clone 时子继承父的快照。
    AtomicDebugHooks debug_hooks_;

    bool ld(const bpf_insn* cur);
    bool ldx(const bpf_insn* cur);
    bool st(const bpf_insn* cur);
    bool stx(const bpf_insn* cur);
    bool alu(const bpf_insn* cur);
    bool alu64(const bpf_insn* cur);
    bool jmp(const bpf_insn* cur);
    bool jmp32(const bpf_insn* cur);
    bool step();

    // 处理 syscall 形式的 BPF call 指令（src_reg=0）。
    bool do_syscall(uint32_t call) {
        if((flags.load(std::memory_order_acquire) & VM_DEBUG_ATTACHED) && debug_hooks_.load()) {
            debug_hooks_.load()->syscall_entry(this, call);  // 命中则内部 set VM_DEBUG_STOP
            if(flags.load(std::memory_order_acquire) & VM_DEBUG_STOP) debug_park();
        }
        int64_t ret = (options.sys->syscall)(this, call);
        if(ret == SYSCALL_RESTART || ret == SYSCALL_RESTART_NOHAND) {
            // 重启：不写 r(0)（保留调用前的值，由重投递的 syscall 重新设置），记 pc 供重启。
            restart_syscall_pc_ = pc_;
            restart_nohand_ = (ret == SYSCALL_RESTART_NOHAND);
            return true;
        }
        // 先把返回值写回 r(0)——含 exit/exit_group 的退出码（这俩 syscall 返回 code 并置
        // VM_EXITED）。必须在 VM_EXITED 检查之前，否则 exit 时 r(0) 残留调用前的值（多为 guest
        // 指针），run() 返回错误退出码。SYSCALL_RESTART 上面已提前 return，不会把 -512 写进 r(0)。
        r(0) = (uint64_t)ret;
        if(flags.load(std::memory_order_acquire) & (VM_EXITED | VM_KILLED)) {
            return false;
        }
        // return 钩子仅在 syscall 真正执行后报（重启/退出不报，符合 ptrace 语义）。
        if((flags.load(std::memory_order_acquire) & VM_DEBUG_ATTACHED) && debug_hooks_.load()) {
            debug_hooks_.load()->syscall_return(this, call);  // 命中 catch/exec 则 set VM_DEBUG_STOP
            if(flags.load(std::memory_order_acquire) & VM_DEBUG_STOP) debug_park();
        }
        return true;
    }

    // 虚拟浮点指令（src_reg=2）的解释器实现（编号见 include/bpf_fp.h 的 BPF_FP_* 宏）。
    bool do_softfp(uint32_t call);

    friend class SyscallHandler;
    template<typename T> friend class JitCompiler;
    void log_mem_violation(const char* type, uint64_t addr);
    void fill_tlb_entry(TlbEntry& dst, const memmap& m);
    void* mmu_slow_impl(uint64_t addr, size_t size, bool require_stable);
    bool safepoint();
    void debug_park();
    struct Token { explicit Token() = default; };
    uint64_t pop_frame();
public:
    static constexpr uint32_t VM_EXITED = 0x1;
    static constexpr uint32_t VM_STOPPED = 0x2;  //外部暂停，在safepoint等待
    static constexpr uint32_t VM_KILLED = 0x4;
    static constexpr uint32_t VM_SIGNAL_PENDING = 0x8;
    static constexpr uint32_t VM_BUDGET_EXCEEDED = 0x10;
    static constexpr uint32_t VM_BLOCKED = 0x20; //内部暂停，在wait_for等待
    static constexpr uint32_t VM_DEBUG_ATTACHED = 0x40;   //GDB 已 attach：JIT 跳过、解释器每步经 breakpoint 钩子判定
    static constexpr uint32_t VM_DEBUG_STOP = 0x80;       //GDB 请求停：钩子/事件回调/request_stop 设，debug_park 消费，continue 清；wait_for mask 含之以打断阻塞
    static constexpr uint32_t VM_JIT_ABORT = 0x100; //longjmp 等改 pc 时置之，让 JIT 调用链各层 .cont vm_exit 回 step。safepoint() 清之

    vm(Token);
    ~vm();

    static std::shared_ptr<vm> create();
    void* mmu(uint64_t addr, size_t size = 1);
    void* mmu_w(uint64_t addr, size_t size = 1);
    // Slow path: binary-search maps + fill TLB (no TLB lookup).  Called by JIT on miss.
    void* mmu_slow(uint64_t addr, size_t size);
    void* mmu_w_slow(uint64_t addr, size_t size);
    // Coalesced read slow path: like mmu_slow, but returns nullptr if segment is writable+CoW
    // so cached read host pointers can never be invalidated by a later CoW write in the same block.
    void* mmu_stable_slow(uint64_t addr, size_t size);
    // 二分查找包含 [addr, addr+size) 的段。maps 须按 paddr 升序（调用方持 maps_mutex）。
    // 命中返回指向该段的迭代器；未命中（addr 落在所有段之前，或不在任何段区间内）返回 nullptr。
    std::vector<memmap>::iterator find_map_locked(uint64_t addr, size_t size);
    bool setup_stack(const std::vector<std::string>& argv,
                     const std::map<std::string, std::string>& envp,
                     const ElfLoadInfo& info);
    bool push_frame(uint64_t return_addr, uint64_t callee_entry = 0, bool is_signal = false,
                    bool sa_siginfo = false);
    // 读 callee 入口前 8 字节帧槽（frame_slot.h），返回该函数编译期帧大小；
    uint64_t frame_size_of(uint64_t callee_entry);
    // 调用 handle_signals 决策并通过 push_frame 投递信号 handler（压信号帧、r(1)=sig、pc=handler）。
    bool deliver_signal();
    int64_t alloca(int64_t inc);
    // 通用阻塞原语：调用方先置 VM_BLOCKED（与其等待注册原子），再调用本函数。自身阻塞
    // 直至 wakeup(true) 清 VM_BLOCKED、或 VM_KILLED/VM_SIGNAL_PENDING 置位、或超时。
    // 返回 0（被唤醒）/ -EINTR（被信号/kill 打断）/ -ETIMEDOUT。
    // timeout 为相对时长，nullptr 表示无限等待（1s 兜底防 spurious）。
    int wait_for(const struct timespec* timeout);
    // 唤醒阻塞在 wait_for / safepoint 的vm。
    // clear_blocked=true：清 VM_BLOCKED，wait_for 返回 0（正常唤醒，如 futex_wake / IO 完成）。
    // clear_blocked=false：保留 VM_BLOCKED，仅 broadcast 让 waiter 重判信号 flag 而返回 -EINTR
    void wakeup(bool clear_blocked);
    // fd 所有权交 vm：成功构造 vmImage 存入（fd 由 ~vmImage 关），失败立即 close。
    // elf_file_path 仅作诊断与 image()->exe 记录，不会被打开。
    ElfLoadInfo load_elf(int fd, const char* elf_file_path, const std::map<std::string, std::string>& envp);
    void addmem(memmap&& memmap);
    bool unmap(uint64_t addr);
    void flush_tlb();
    void clear_jit_cache();
    uint64_t& r(int n) {
        return reg[n];
    }
    uint64_t& pc() {
        return pc_;
    }
    std::shared_ptr<SyscallHandler> sys() {
        return options.sys;
    }
    // 镜像快照：原子取当前引用（可能为空）。持快照期间对象存活、字段不变、fd 被钉住，
    // 跨线程读安全。判空即僵尸态（run() 退出时清空，procfs ExeLinkGen 据此报 ENOENT）。
    std::shared_ptr<const vmImage> image() const {
        return image_.load();
    }
    // 整体替换镜像（exec 加载完成 / fork 共享父引用）。旧 image 引用归零时关旧 fd。
    void set_image(std::shared_ptr<const vmImage> img) {
        image_.store(std::move(img));
    }

    uint32_t get_flags() const { return flags.load(std::memory_order_acquire); }
    void clear_flags(uint32_t mask) { flags.fetch_and(~mask, std::memory_order_release); }
    void set_flags(uint32_t mask) { flags.fetch_or(mask, std::memory_order_release); }

    // vm 派生通知回调（GdbServer::start 注册、stop 清空）。整体替换 debug_hooks_。
    void set_debug_hooks(std::shared_ptr<const DebugHooks> hooks) {
        debug_hooks_.store(std::move(hooks));
    }
    // do_clone 在父 vm 线程上调用：hooks->create 非空则同步执行（父=this）。
    void notify_create(vm* child, bool is_thread) {
        auto hooks = debug_hooks_.load();
        if(!hooks->create) {
            // 仍把 hooks 继承给子（即使 create 回调为空，syscall 等其它钩子也要继承）
            child->debug_hooks_.store(hooks);
            return;
        }
        child->debug_hooks_.store(hooks);  // 子继承父的回调（多层 fork/线程树都能通知到本 server）
        hooks->create(this, child, is_thread);
    }

    uint64_t run();
    uint64_t run(const vmOptions* options, const ElfLoadInfo& info = ElfLoadInfo{});
    void dump_stats() const;
};

inline auto& SyscallHandler::maps(vm* v) { return *v->maps; }
inline auto& SyscallHandler::maps_ptr(vm* v) { return v->maps; }
inline auto& SyscallHandler::maps_mutex(vm* v) { return v->maps_mutex; }
inline auto& SyscallHandler::options(vm* v) { return v->options; }
inline auto& SyscallHandler::signal_depth(vm* v) { return v->signal_depth; }
inline auto& SyscallHandler::tp(vm* v) { return v->tp_; }

#endif //INSN_H
