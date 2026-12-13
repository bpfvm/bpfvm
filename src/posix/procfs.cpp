//
// procfs.cpp — /proc 虚拟文件系统模拟
//
// 全部 procfs 逻辑（lookup 路径分发、gen_pid_* 内容生成）都是自由函数，不挂在
// PosixSyscall 上；经 PosixSyscall 的 public 进程标识
// 字段（pid/ppid/tg/pgrp/session/comm_/ps）与 *_of 静态转发（options_of/maps_of/
// flags_of）+ find_task/sys/list_pids 读 vm/进程内部。
// 例外：与 gen_* 模拟数据同源的机器信息 syscall（uname/sysinfo）定义在本文件，
// 保证 uname(2)/sysinfo(2) 与 /proc/version、/proc/meminfo、/proc/uptime 恒一致。
//
// /proc 基于 guest 绝对路径匹配（仿 /dev/tty、/dev/ptmx 等特殊设备），不拼 chroot
// root 前缀。[pid] 用 guest 的 pid/tgid，完全按 guest 语义生成 —— 这是"模拟"而非
// "直通 host /proc"的核心。
//

#define _GNU_SOURCE 1   // struct utsname 的 domainname 字段（glibc 下需 GNU 扩展；musl 恒有）
#include "posix_internal.h"
#include "root_fs.h"

#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <map>

// =====================================================================
// make_comm — basename，截断到 15 字节（Linux TASK_COMM_LEN-1）
// =====================================================================

std::string make_comm(const std::string& path) {
    auto slash = path.find_last_of('/');
    std::string base = (slash != std::string::npos) ? path.substr(slash + 1) : path;
    if(base.size() > 15) base.resize(15);  // TASK_COMM_LEN = 16（含 NUL）
    return base;
}

struct IGen {
    virtual ~IGen() = default;
    virtual mode_t mode() const = 0;
};

struct NoneGen: IGen {
    mode_t mode() const override { return 0; }
};

// Gen —— Type Erasure 包装类，统一持有 FileGen/DirGen/LinkGen。
struct Gen {
    std::shared_ptr<IGen> ptr;
    Gen() : ptr(std::make_shared<NoneGen>()) {}

    // 允许任何继承自 IGen 的对象（如 FileGen）在初始化列表中自动隐式转换为 Gen
    template <typename T, typename = std::enable_if_t<std::is_base_of_v<IGen, T>>>
    Gen(T obj) : ptr(std::make_shared<T>(std::move(obj))) {}

    mode_t mode() const { return ptr->mode(); }

    template<typename T>
    T* as() const { return dynamic_cast<T*>(ptr.get()); }
};

struct FileGen: IGen {
    std::function<std::string()> func;
    FileGen(std::function<std::string()> f) : func(std::move(f)) {}

    mode_t mode() const override { return S_IFREG; }
    std::string operator()() { return func(); }
};

struct LinkGen: IGen {
    std::function<std::string()> func;
    bool magic = false;   // true = magic link（root/cwd/exe/fd/N），供 openat2 RESOLVE_* 区分
    LinkGen(std::function<std::string()> f, bool m = false) : func(std::move(f)), magic(m) {}

    mode_t mode() const override { return S_IFLNK; }
    std::string operator()() { return func(); }
};

struct DirGen: IGen {
    std::function<std::map<std::string, Gen>()> func;
    DirGen(std::function<std::map<std::string, Gen>()> f) : func(std::move(f)) {}

    mode_t mode() const override { return S_IFDIR; }
    std::map<std::string, Gen> operator()() { return func(); }
};

// fd 链接 target：有 host fd 的优先读 host 自身 /proc/self/fd/N 的链接 target
// 无 host fd（ProcFile/VirtualDir 等虚拟 fd）或 host 无 /proc（readlink 失败）时
// 回退记录的 guest 路径。
static std::string fd_link_target(const std::shared_ptr<Fd>& f) {
    if(!f) return {};
    if(dynamic_cast<const SignalFd*>(f.get())) return "anon_inode:[signalfd]";
    std::string p;
    if(read_fd_path(f->host_fd(), p)) {
        if(!p.empty() && p[0] == '/' && !path_in_root(p)) {
            // chroot 下隐藏 root 外继承 fd 的宿主真实路径（如重定向的 stdin/stdout）。
            return f->path.empty() ? std::string("anon_inode:[host]") : f->path;
        }
        return guest_view(p);
    }
    return f->path;
}

// FdLinkGen —— /proc/[pid]/fd/N 条目：指向目标进程某个已打开 fd 的 magic symlink。
// 额外持有目标 Fd 快照：open/statx 经它直连底层文件（reopen/fstatx），
// fd 在 guest 侧 close 后本节点仍存活（对齐 Linux 持 struct file 引用的语义）。
struct FdLinkGen: LinkGen {
    std::shared_ptr<Fd> target;   // 目标进程的 fd 快照
    FdLinkGen(std::shared_ptr<Fd> f)
        : LinkGen([f] { return fd_link_target(f); }, /*magic=*/true), target(std::move(f)) {}
};

// ExeLinkGen —— /proc/[pid]/exe 条目：指向目标进程可执行文件的 magic symlink。
// 持有目标 vm 快照；调用时原子取 image 快照：持快照期间 fd 被钉住（不会与目标退出
// 关 fd 竞争，对齐 Linux 魔法链接解析期间钉住 struct file），open/statx 直连该 fd，
// exe 已删除/路径不可达仍可开。目标 run 已退出（image 清空，如僵尸）时报空串 ->
// ENOENT，对齐 Linux 僵尸 exe_file 已释放的语义。
struct ExeLinkGen: LinkGen {
    std::shared_ptr<vm> target;   // 目标 task 快照
    ExeLinkGen(std::shared_ptr<vm> t)
        : LinkGen([t] {
              if(!t || !t->image()) return std::string();
              auto proc = PosixSyscall::sys(t.get());
              return proc ? proc->ps->exe_path : std::string();
          }, /*magic=*/true),
          target(std::move(t)) {}
};

// ProcFile —— 虚拟 /proc 文件（无 host fd，fd=-1）。
// 快照式：构造时调 gen.func() 生成全量内容存进 data，read 按 pos 切片。
// 与 Linux 一致（进程改 argv 后 /proc 仍反映旧值）。write 返回 -EROFS（/proc 只读）。
struct ProcFile: Fd {
    off_t pos = 0;            // 读游标（read/readv 推进；pread/lseek 不随之）
    std::string data;         // 构造时的全量快照
    ProcFile(std::string path_, FileGen g): data(g.func()) { path = std::move(path_); }

    ssize_t read(void* buf, size_t count) override;
    ssize_t pread(void* buf, size_t count, off_t off) override;
    off_t lseek(off_t off, int whence) override;
    ssize_t readv(const struct iovec* iov, int iovcnt) override;
    int fstatx(struct statx* stx, unsigned int mask, int flags) override;
    std::shared_ptr<Fd> clone() const override;
};

ssize_t ProcFile::read(void* buf, size_t count) {
    if(pos < 0) return -EINVAL;
    if((size_t)pos >= data.size()) return 0;  // EOF
    size_t avail = data.size() - (size_t)pos;
    size_t n = count < avail ? count : avail;
    memcpy(buf, data.data() + pos, n);
    pos += (off_t)n;
    return (ssize_t)n;
}

ssize_t ProcFile::pread(void* buf, size_t count, off_t off) {
    // 按 off 读取快照（不推进 pos，与 pread 语义一致）。
    if(off < 0) return -EINVAL;
    if((size_t)off >= data.size()) return 0;
    size_t avail = data.size() - (size_t)off;
    size_t n = count < avail ? count : avail;
    memcpy(buf, data.data() + off, n);
    return (ssize_t)n;
}

off_t ProcFile::lseek(off_t off, int whence) {
    off_t base;
    switch(whence) {
    case SEEK_SET: base = 0; break;
    case SEEK_CUR: base = pos; break;
    case SEEK_END: base = (off_t)data.size(); break;
    default: return -EINVAL;
    }
    off_t np = base + off;
    if(np < 0) return -EINVAL;
    pos = np;
    return pos;
}

ssize_t ProcFile::readv(const struct iovec* iov, int iovcnt) {
    // 按 iovec 顺序从快照切片填充（与 readv 语义一致）。
    ssize_t total = 0;
    for(int i = 0; i < iovcnt; ++i) {
        size_t len = iov[i].iov_len;
        if(len == 0) continue;
        ssize_t rc = read(iov[i].iov_base, len);
        if(rc <= 0) break;
        total += rc;
        if((size_t)rc < len) break;  // EOF 或短读
    }
    return total;
}

std::shared_ptr<Fd> ProcFile::clone() const {
    // 复制快照得独立 fd（pos 从 0 起，与 host dup 一致：两 fd 独立 seek 但内容相同）。
    auto fd = std::make_shared<ProcFile>(*this);
    fd->pos = 0;
    return fd;
}

// fstatx（fstat 语义）：虚拟 /proc 文件 inode。与 ProcPath::statx 路径形式一致，
// mode 恒 S_IFREG|0444，size 恒 0（procfs 文件无固定大小，与真实 Linux 一致）。
int ProcFile::fstatx(struct statx* stx, unsigned int /*mask*/, int /*flags*/) {
    memset(stx, 0, sizeof(*stx));
    stx->stx_mask = STATX_BASIC_STATS;
    stx->stx_blksize = 4096;
    stx->stx_nlink = 1;
    stx->stx_uid = 0;
    stx->stx_gid = 0;
    stx->stx_mode = S_IFREG | 0444;
    stx->stx_size = 0;
    return 0;
}


// Gen 节点描述 -> getdents 的 d_type（供 ProcPath::open 构造 VirtualDir 的 entries）。
static unsigned char gen_dtype(const Gen& g) {
    mode_t m = g.mode();
    if(S_ISDIR(m))  return DT_DIR;
    if(S_ISLNK(m))  return DT_LNK;
    return DT_REG;
}


// =====================================================================
// 全局静态节点：/proc 顶层非 [pid] 文件
// =====================================================================
static std::string gen_cpuinfo() {
    long n = sysconf(_SC_NPROCESSORS_CONF);
    if(n <= 0) n = 1;
    std::string out;
    for(long i = 0; i < n; i++) {
        out += "processor\t: " + std::to_string(i) + "\n";
        out += "vendor_id\t: GenuineBPF\n";
        out += "cpu family\t: 0\n";
        out += "model\t\t: 0\n";
        out += "model name\t: BPF Virtual CPU\n";
        out += "cpu MHz\t\t: 0.000\n";
        out += "cache size\t: 0 KB\n";
        out += "bogomips\t: 0.00\n\n";
    }
    return out;
}

// guest 视角的机器信息：gen_meminfo 与 do_sysinfo 共用的数据源。内存/负载固定
// 模拟（宿主的 RAM/负载对 guest 这台"机器"无意义，且跨宿主不稳定），uptime 与
// /proc/uptime 同源（CLOCK_MONOTONIC）。procs 由 do_sysinfo 补填（需读
// PosixSyscall 内部的进程表，自由函数不可见）。
static void fill_sysinfo(struct sysinfo* si) {
    memset(si, 0, sizeof(*si));
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    si->uptime = ts.tv_sec;
    si->totalram = 2ul << 30;   // 2 GiB
    si->freeram = 1ul << 30;    // 1 GiB
    si->mem_unit = 1;
    si->procs = 1;
}

static std::string gen_meminfo() {
    struct sysinfo si;
    fill_sysinfo(&si);
    // si.mem_unit 是字节单位（现代内核为 1）。转 kB：pages * mem_unit / 1024。
    unsigned long unit = si.mem_unit ? si.mem_unit : 1;
    auto kb = [unit](unsigned long pages) { return pages * unit / 1024; };
    std::string out;
    out += "MemTotal:       " + std::to_string(kb(si.totalram)) + " kB\n";
    out += "MemFree:        " + std::to_string(kb(si.freeram)) + " kB\n";
    out += "Buffers:        " + std::to_string(kb(si.bufferram)) + " kB\n";
    out += "Cached:         0 kB\n";
    out += "SwapTotal:      " + std::to_string(kb(si.totalswap)) + " kB\n";
    out += "SwapFree:       " + std::to_string(kb(si.freeswap)) + " kB\n";
    return out;
}

static std::string gen_uptime() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    char buf[64];
    snprintf(buf, sizeof(buf), "%.2f 0.00\n", (double)ts.tv_sec + ts.tv_nsec / 1e9);
    return buf;
}

static std::string gen_version() {
    return "Linux version 6.12.0 (bpfvm) (clang)\n";
}

static std::string gen_filesystems() {
    return "nodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tsysfs\n";
}

static std::string gen_loadavg() {
    return "0.00 0.00 0.00 1/1 1\n";
}

static std::string gen_mounts() {
    return "proc / proc rw,relatime 0 0\ntmpfs /tmp tmpfs rw,relatime 0 0\n";
}

// =====================================================================
// /proc/[pid]/* 内容生成器（自由函数；经 PosixSyscall 的 public 字段与 *_of 转发读内部）
// =====================================================================
static char proc_state(vm* task) {
    if(!task) return 'R';
    uint32_t f = task->get_flags();
    if(f & vm::VM_EXITED) return 'Z';
    if(f & vm::VM_STOPPED) return 'T';
    if(f & vm::VM_BLOCKED) return 'S';
    return 'R';
}

// stat/status/comm 在 [pid] 与 [tid] 下函数体相同：参数 id 既是 stat 的第一字段、
// status 的 Pid 字段，也用于 lookup 该 task 取 comm/state/进程级字段。区别仅在语义
// 注释（[pid] 视角下 id=tgid，[tid] 视角下 id=tid），故共用一份实现，由调用方传不同 id。
//
// [pid]/stat：第一字段是 tgid。[tid]/stat：第一字段是 tid。状态/comm 取该 task 自身，
// pgid/sid/ppid 等进程级字段同组线程一致（继承自 leader）。
static std::string gen_task_stat(uint64_t id) {
    auto task_vm = PosixSyscall::find_task(id);
    auto proc = PosixSyscall::sys(task_vm.get());
    uint64_t ppid = proc->tg->ppid.load();
    uint64_t pgid = proc->pgrp->pgid;
    uint64_t sid = proc->session->sid;
    const std::string& comm = proc->comm_;
    char state = task_vm ? proc_state(task_vm.get()) : 'Z';
    std::string out;
    out += std::to_string(id) + " (" + comm + ") " + state + " ";
    out += std::to_string(ppid) + " " + std::to_string(pgid) + " " + std::to_string(sid) + " ";
    out += "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1 "; // tty_nr..num_threads（近似）
    out += "0 0 0 0 ";                        // itrealvalue/starttime/vsize/rss
    out += "0 0 0 0 0 ";                      // rsslim..kstkesp
    out += "0 0 0 0 0 ";                      // kstkeip..sigcatch
    out += "0 0 0 0 0 0 0 ";                  // wcan..delayacct
    out += "0 0\n";                           // guest_time/cguest_time
    return out;
}

// [pid]/status：Pid 字段报 tgid。[tid]/status：Pid 字段报 tid（线程视角），
// Tgid 仍是组长 tgid。
static std::string gen_task_status(uint64_t id) {
    auto task_vm = PosixSyscall::find_task(id);
    auto proc = PosixSyscall::sys(task_vm.get());
    char state = task_vm ? proc_state(task_vm.get()) : 'Z';
    std::string out;
    out += "Name:\t" + proc->comm_ + "\n";
    out += "Umask:\t" + std::to_string(proc->ps->umask) + "\n";
    out += "State:\t" + std::string(1, state) + "\n";
    out += "Tgid:\t" + std::to_string(proc->tg->tgid) + "\n";
    out += "Ngid:\t0\n";
    out += "Pid:\t" + std::to_string(id) + "\n";
    out += "PPid:\t" + std::to_string(proc->tg->ppid.load()) + "\n";
    out += "TracerPid:\t0\n";
    out += "Uid:\t0\t0\t0\t0\n";
    out += "Gid:\t0\t0\t0\t0\n";
    out += "FDSize:\t32\n";
    out += "Groups:\n";
    out += "VmSize:\t    0 kB\n";
    out += "VmRSS:\t    0 kB\n";
    return out;
}

static std::string gen_pid_cmdline(uint64_t pid) {
    auto task_vm = PosixSyscall::find_task(pid);
    if(!task_vm) return {};
    const auto& argv = PosixSyscall::options_of(task_vm.get()).argv;
    std::string out;
    for(const auto& a : argv) { out += a; out += '\0'; }
    return out;
}

static std::string gen_pid_environ(uint64_t pid) {
    auto task_vm = PosixSyscall::find_task(pid);
    if(!task_vm) return {};
    const auto& envp = PosixSyscall::options_of(task_vm.get()).envp;
    std::string out;
    for(const auto& [k, val] : envp) {
        out += k; out += '='; out += val; out += '\0';
    }
    return out;
}

// comm：[pid]/comm 是进程名；[tid]/comm 是该线程自己的名字（pthread_setname_np 可
// 单独设置，与 [pid]/comm 独立）。函数体相同——按 id 取该 task 的 comm。
static std::string gen_task_comm(uint64_t id) {
    auto task_vm = PosixSyscall::find_task(id);
    auto proc = PosixSyscall::sys(task_vm.get());
    return proc ? (proc->comm_ + "\n") : std::string();
}

static std::string gen_pid_maps(uint64_t pid) {
    auto task_vm = PosixSyscall::find_task(pid);
    if(!task_vm) return {};
    std::string out;
    char line[160];
    std::lock_guard<std::mutex> lock(*PosixSyscall::maps_mutex_of(task_vm.get()));
    for(const auto& m : PosixSyscall::maps_of(task_vm.get())) {
        char perms[5] = "----";
        if(m.flags & PF_R) perms[0] = 'r';
        if(m.flags & PF_W) perms[1] = 'w';
        if(m.flags & PF_X) perms[2] = 'x';
        perms[3] = 'p';
        snprintf(line, sizeof(line), "%016lx-%016lx %s %08lx 00:00 0\n",
                 (unsigned long)m.paddr, (unsigned long)(m.paddr + m.size), perms, 0UL);
        out += line;
    }
    return out;
}


// /proc/[pid]/fd 的内容：目标进程 fd 表快照（ps->fds 是 CLONE_FILES 共享的进程级
// 状态，[pid] 与 [tid] 视角一致）。每个条目名即 fd 号，值是 FdLinkGen。map 按字典序
// 输出（"10" 在 "2" 前），与真实 procfs 的数值序不同，但 getdents 消费方（ls/glob/
// closeall 扫描）不依赖顺序。
static std::map<std::string, Gen> gen_pid_fd_entries(uint64_t id) {
    std::map<std::string, Gen> out;
    auto task_vm = PosixSyscall::find_task(id);
    if(!task_vm) return out;
    auto proc = PosixSyscall::sys(task_vm.get());
    if(!proc) return out;
    for(const auto& [fdn, h] : *proc->ps->fds_snap()) {
        out.emplace(std::to_string(fdn), FdLinkGen(h));
    }
    return out;
}

// 进程目录与线程目录**内容完全相同**的条目集（进程级共享数据：mm/fs/argv/envp/挂载）。
// comm/stat/status 三者两目录语义不同（进程名/tgid vs 线程名/tid），但实现共用（gen_task_*），不在此共享。
static std::map<std::string, Gen> proc_task_common_entries(pid_t id) {
    return std::map<std::string, Gen>{
        {"mounts",  FileGen([]{ return gen_mounts();})},
        {"root",    LinkGen([]{ return "/";}, /*magic=*/true)},
        {"statm",   FileGen([]{ return std::string("0 0 0 0 0 0 0\n"); })},
        {"cmdline", FileGen([id]{ return gen_pid_cmdline(id); })},
        {"environ", FileGen([id]{ return gen_pid_environ(id); })},
        {"maps",    FileGen([id]{ return gen_pid_maps(id); })},
        {"fd",      DirGen([id]{ return gen_pid_fd_entries(id); })},
        {"cwd",     LinkGen([id]{
            auto task_vm = PosixSyscall::find_task(id);
            auto proc = PosixSyscall::sys(task_vm.get());
            return proc ? proc->ps->cwd : std::string();
        }, /*magic=*/true)},
        {"exe",     ExeLinkGen(PosixSyscall::find_task(id))},
    };
}

// /proc/[pid]/task 的内容生成：枚举线程组内所有 tid（含 leader），每个 [tid] 是个 DirGen，
// 内容 = 共享条目集（进程级数据）+ 线程视角的 comm/stat/status，不含 task 子目录
// （真实 Linux：只有 tgid 目录才有 task，线程目录不嵌套）。
// tg->threads 是 weak_ptr<vm> 快照；lock 成功即活线程。
static std::map<std::string, Gen> proc_pid_task_entries(pid_t pid) {
    std::map<std::string, Gen> tasks;
    auto task_vm = PosixSyscall::find_task(pid);
    if(!task_vm) return tasks;
    auto proc = PosixSyscall::sys(task_vm.get());
    if(!proc) return tasks;
    for(const auto& w : proc->tg->threads) {
        auto t = w.lock();
        if(!t) continue;
        auto tp = PosixSyscall::sys(t.get());
        if(!tp) continue;
        tasks.emplace(std::to_string(tp->pid), DirGen([tid = tp->pid] {
            auto entries = proc_task_common_entries(tid);
            entries.emplace("comm",   FileGen([tid]{ return gen_task_comm(tid); }));
            entries.emplace("stat",   FileGen([tid]{ return gen_task_stat(tid); }));
            entries.emplace("status", FileGen([tid]{ return gen_task_status(tid); }));
            return entries;
        }));
    }
    return tasks;
}

// /proc/[pid] 的内容：共享条目集 + 进程视角的 comm/stat/status + task 子目录（仅 tgid 有）。
static std::map<std::string, Gen> proc_pid_entries(pid_t pid) {
    auto entries = proc_task_common_entries(pid);
    entries.emplace("comm",   FileGen([pid]{ return gen_task_comm(pid); }));
    entries.emplace("stat",   FileGen([pid]{ return gen_task_stat(pid); }));
    entries.emplace("status", FileGen([pid]{ return gen_task_status(pid); }));
    // /proc/[pid]/task —— DirGen 延迟执行，仅在 getdents/lookup 时取 tg->threads 快照。
    entries.emplace("task", DirGen([pid]{ return proc_pid_task_entries(pid); }));
    return entries;
}

const static std::map<std::string, Gen> procs = {
    {"cpuinfo",    FileGen(gen_cpuinfo)},
    {"meminfo",    FileGen(gen_meminfo)},
    {"uptime",     FileGen(gen_uptime)},
    {"version",    FileGen(gen_version)},
    {"filesystems",FileGen(gen_filesystems)},
    {"loadavg",    FileGen(gen_loadavg)},
    {"mounts",     LinkGen([]{return "self/mounts";})},
};

static DirGen proc_root(PosixSyscall* self) {
    return DirGen([self] {
        std::map<std::string, Gen> entries = procs;
        for(uint64_t pid : PosixSyscall::list_pids()) {
            entries.emplace(std::to_string(pid), DirGen([pid] {
                return proc_pid_entries(pid);
            }));
        }
        entries.emplace("self", LinkGen([self]{
            return std::to_string(self->tg->tgid);
        }));
        entries.emplace("thread-self", LinkGen([self]{
            return std::to_string(self->tg->tgid) + "/task/" + std::to_string(self->pid);
        }));
        return entries;
    });
}

// lookup — 按 guest 绝对路径遍历 /proc 虚拟目录树，返回终点节点（FileGen/DirGen/LinkGen）。
// 跟踪符号链接，若链接 target 跳出 /proc 时，通过escape返回跳出路径（绝对路径）
static Gen lookup(PosixSyscall* self, const std::string& guest_abs, std::string& escape,
                  std::string* canonical_out = nullptr) {
    auto to_segs = [](const std::string& p) {
        std::vector<std::string> v;
        // 调用方保证路径是 /proc 开头。砍掉 "/proc" 前缀（substr(5)：/proc->""，/proc/x->"/x"），
        for(const auto& part : std::filesystem::path(p.substr(5)).relative_path()) {
            if(!part.empty()) v.push_back(part.string());
        }
        return v;
    };
    std::vector<std::string> segs = to_segs(guest_abs);
    Gen current = proc_root(self);
    size_t i = 0;
    std::string cur_path = "/proc";
    while(i < segs.size()) {
        if(auto link = current.as<LinkGen>()) {
            std::string target = (*link)();
            if(target.empty()) return {};   // 目标无效（如进程已退出）
            std::filesystem::path resolved = std::filesystem::path(target);
            if(resolved.is_relative()) {
                resolved = std::filesystem::path(cur_path).parent_path() / target;
            }
            resolved = resolved.lexically_normal();
            std::string rs = resolved.string();
            if(rs.empty() || rs.rfind("/proc", 0) != 0) {
                // 跳出 /proc：target + 剩余段（segs[i+1..]）拼成完整 host 目标路径，交给调用方。
                // 注意 segs[i] 是当前符号链接段本身，已被消费，剩余段从 i+1 起。
                std::filesystem::path full(rs);
                for(size_t k = i + 1; k < segs.size(); k++) full /= segs[k];
                escape = full.string();
                return {};
            }
            auto tsegs = to_segs(rs);
            // 用 target 的段替换当前符号链接段 segs[i]（符号链接段已消费，不能残留，
            // 否则会被当普通段重复匹配）。
            segs.erase(segs.begin() + i);
            segs.insert(segs.begin() + i, tsegs.begin(), tsegs.end());
            current = proc_root(self);
            cur_path = "/proc";
            continue;
        }
        if(current.as<NoneGen>()) return {};
        auto dir = current.as<DirGen>();
        if(!dir) return {};   // 非目录且还有剩余段：无法继续遍历
        const std::string& seg = segs[i];
        auto entries = (*dir)();
        auto it = entries.find(seg);
        if(it == entries.end()) return {};
        current = it->second;
        cur_path += "/" + seg;
        // 匹配到符号链接且后面还有剩余段：暂不推进 i，让下一轮循环顶部的 LinkGen 分支
        // 先跟随它（解析 target，可能跳出 /proc 触发 escape）。否则会丢失剩余段
        // （如 /proc/thread-self/cwd/busybox：cwd 是链接，后面还有 busybox）。
        if(current.as<LinkGen>() && i + 1 < segs.size()) continue;
        i++;
    }
    if(canonical_out) *canonical_out = cur_path;
    return current;   // FileGen / DirGen / LinkGen（末段为符号链接时，未跟随）
}

// 把符号链接 target 按 POSIX 语义解析成绝对 guest 路径：相对 target 相对 link_path 的
// 父目录（link_path 由 ResolvePath 保证无尾斜杠），用 lexically_normal 规范化（消解 . 和 ..）。
// readlink 不用此函数（返回原始 target，与 readlink(2) 一致）。
static std::string resolve_symlink(const std::string& link_path, const std::string& target) {
    if(target.empty()) return {};
    std::filesystem::path resolved = std::filesystem::path(target);
    if(resolved.is_relative()) {
        resolved = std::filesystem::path(link_path).parent_path() / target;
    }
    return resolved.lexically_normal().string();
}

// open：/proc 下查不到节点 -> ENOENT（设备封闭）。
std::shared_ptr<Fd> ProcPath::open(int flags, mode_t mode) {
    std::string escape, canonical;
    auto node = lookup(self, guest, escape, &canonical);
    // 中间段符号链接跳出 /proc（如 /proc/1/root/bin）-> escape 是 target+剩余段的完整 host 路径，
    // 经 ResolvePath 重解析（套 chroot + 按前缀分发）走完剩余部分。
    if(!escape.empty()) {
        return ResolvePath(self, escape)->open(flags, mode);
    }
    if(node.as<NoneGen>()) {
        errno = ENOENT;   // /proc 下不存在的路径
        return nullptr;
    }
    // /proc/[pid]/fd/N：magic symlink 直连目标 fd，open = 重开同一文件。
    // signalfd 等 anon_inode fd Linux 不可重开（EACCES）
    // 其余（DevFd 保 tty 身份、虚拟 fd 无 host fd）退回 clone():
    // dup 语义：host fd 共享 offset，但保留类型身份——pty 的 TIOCGPGRP/TIOCSCTTY 语义不丢。
    if(auto flink = node.as<FdLinkGen>()) {
        if(flags & BPF_O_NOFOLLOW) {
            errno = ELOOP;
            return nullptr;
        }
        if(flink->target->is_plain_host_fd()) {
            const auto& src = static_cast<const HostFd&>(*flink->target);
            int hfd = src.host_fd();
            int hf = guest_open_flags((unsigned)flags & ~(BPF_O_NOFOLLOW | BPF_O_CLOEXEC));
            int orig = ::fcntl(hfd, F_GETFL);
            bool orig_path = (orig >= 0) && ((orig & O_PATH) != 0);
            bool req_path = (hf & O_PATH) != 0;
            // chroot 下对 root 外继承的宿主 fd（如重定向的 stdin/stdout/管道）禁止经
            // /proc/self/fd/N 重开提权（扩大读写权限、O_PATH 提权或破坏 O_APPEND）。
            if(is_chroot_anchored() && src.external_) {
                if(!req_path) {
                    int orig_acc = (orig >= 0 && !orig_path) ? (orig & O_ACCMODE) : -1;
                    int req_acc = hf & O_ACCMODE;
                    bool has_r  = (orig_acc == O_RDONLY || orig_acc == O_RDWR);
                    bool has_w  = (orig_acc == O_WRONLY || orig_acc == O_RDWR);
                    bool want_r = (req_acc == O_RDONLY || req_acc == O_RDWR);
                    bool want_w = (req_acc == O_WRONLY || req_acc == O_RDWR);
                    bool orig_append = (orig >= 0) && ((orig & O_APPEND) != 0);
                    bool bad_append = orig_append && ((want_w && !(hf & O_APPEND)) || (hf & O_TRUNC));
                    if(orig_path || (req_acc != O_RDONLY && req_acc != O_WRONLY && req_acc != O_RDWR) ||
                       (want_r && !has_r) || (want_w && !has_w) || ((hf & O_TRUNC) && !has_w) || bad_append) {
                        errno = EACCES;
                        return nullptr;
                    }
                }
            }
            bool is_tmpfile = !req_path && is_host_tmpfile((unsigned)hf);
            if(is_tmpfile && !src.is_mutable_host_fd()) {
                errno = EROFS;
                return nullptr;
            }
            mode_t omode = is_tmpfile ? (mode & 07777) : 0;
            int nfd = ::openat(AT_FDCWD, proc_fd_path(hfd).c_str(), hf, omode);
            if(nfd >= 0) {
                return std::make_shared<HostFd>(nfd, is_tmpfile ? std::string() : src.path, src.external_);
            }
            // 仅宿主确实无 /proc/self/fd 时退回 clone（chroot 启动已校验 /proc/self/fd 存在）；
            // 其余错误（如普通文件传 O_DIRECTORY 报 ENOTDIR、提权报 EACCES）一律如实上抛。
            int err = errno;
            if(is_chroot_anchored() || (err != ENOENT && err != ENOTDIR) ||
               ::access("/proc/self/fd", F_OK) == 0) {
                errno = err;
                return nullptr;
            }
        }
        if(dynamic_cast<const SignalFd*>(flink->target.get())) {
            errno = EACCES;
            return nullptr;
        }
        // O_PATH 打开的虚拟设备（/dev/tty、/dev/console、/dev/ptmx、/dev/pts/N）以非 O_PATH
        // 重开时回走 DevFd::open，既保持语义又不绕过 ctty / ptmx_registry 隔离。
        if(auto dfd = dynamic_cast<const DevFd*>(flink->target.get())) {
            int orig = ::fcntl(dfd->host_fd(), F_GETFL);
            if(orig >= 0 && (orig & O_PATH) && !(flags & BPF_O_PATH)) {
                if(dfd->path.empty()) {
                    errno = EACCES;
                    return nullptr;
                }
                return DevFd::open(dfd->path, flags & ~(BPF_O_NOFOLLOW | BPF_O_CLOEXEC), mode, self);
            }
        }
        auto nf = flink->target->clone();
        if(!nf) return nullptr;   // errno 已由 clone 设（dup 失败 EMFILE 等）
        // O_TRUNC 仅对可截断文件生效（Linux：pipe 等 FIFO 忽略之，O_PATH 忽略之），失败 EINVAL/ESPIPE 放行。
        if(!(flags & BPF_O_PATH) && (flags & BPF_O_TRUNC)) {
            int rc = nf->ftruncate(0);
            if(rc < 0 && rc != -EINVAL && rc != -ESPIPE) {
                errno = -rc; 
                return nullptr; 
            }
        }
        return nf;
    }
    // /proc/[pid]/exe：重开目标 vm 持有的 exe fd（host /proc/self/fd/N 形式），
    // host 无 /proc（ENOENT/ENOTDIR）时退回 ::dup(img->fd)。
    // 僵尸（image 空）判定先于 ETXTBSY：Linux 链接解析失败（proc_pid_get_link）优先于
    // writecount 检查。一次 image() 快照贯穿判活与取 fd：持快照期间 fd 被钉住，
    // 不与目标 run() 退出释放引用竞争。
    if(auto elink = node.as<ExeLinkGen>()) {
        if(flags & BPF_O_NOFOLLOW) {
            errno = ELOOP;
            return nullptr;
        }
        auto img = elink->target ? elink->target->image() : nullptr;
        if(!img) {
            errno = ENOENT;
            return nullptr;
        }
        if(!(flags & BPF_O_PATH) && (flags & (BPF_O_WRONLY | BPF_O_RDWR | BPF_O_TRUNC))) {
            errno = ETXTBSY;
            return nullptr;
        }
        int hf = guest_open_flags((unsigned)flags & ~(BPF_O_NOFOLLOW | BPF_O_CLOEXEC));
        int nfd = ::openat(AT_FDCWD, proc_fd_path(img->fd).c_str(), hf, 0);
        if(nfd < 0 && !is_chroot_anchored() && (errno == ENOENT || errno == ENOTDIR)) {
            int err = errno;
            if(::access("/proc/self/fd", F_OK) != 0) {
                // 宿主无 /proc 挂载时的兜底：直接 dup 已打开的 exe fd（同 inode）。
                nfd = ::dup(img->fd);
            } else {
                errno = err;
            }
        }
        if(nfd < 0) return nullptr;   // errno 已由 openat/dup 设
        bool ext = is_chroot_anchored() && !fd_in_root(nfd);
        return std::make_shared<HostFd>(nfd, (*elink)(), ext);   // path = ps->exe_path（guest 视角）
    }
    // 末段符号链接 follow：先于只读/tmpfile 检查，使 /proc/self/cwd、/proc/self/root 等指向
    // 宿主目录的链接能透传 O_TMPFILE/写检查到 HostPath；指向 /proc 内部的链接递归后再受只读拦截。
    if(auto link = node.as<LinkGen>()) {
        if(flags & BPF_O_NOFOLLOW) { errno = ELOOP; return nullptr; }
        std::string target = resolve_symlink(guest, (*link)());
        if(target.empty()) { errno = ENOENT; return nullptr; }
        return ResolvePath(self, target)->open(flags, mode);
    }
    if(!(flags & BPF_O_PATH)) {
        if(is_bpf_tmpfile((unsigned)flags)) {
            errno = EOPNOTSUPP;
            return nullptr;
        }
        // /proc 整棵只读：任何写/截断访问一律 EROFS（与 Linux 只读 procfs 挂载一致）。
        if(flags & (BPF_O_WRONLY | BPF_O_RDWR | BPF_O_TRUNC | BPF_O_APPEND)) {
            errno = EROFS;
            return nullptr;
        }
    }
    if(auto dir = node.as<DirGen>()) {
        if(!(flags & BPF_O_PATH) && (flags & BPF_O_CREAT)) {
            errno = (flags & BPF_O_EXCL) ? EEXIST : EISDIR;
            return nullptr;
        }
        std::vector<std::pair<std::string, unsigned char>> entries;
        for(auto& [name, gen] : (*dir)()) {
            entries.emplace_back(name, gen_dtype(gen));
        }
        return std::make_shared<VirtualDir>(std::move(canonical), std::move(entries));
    }
    if(auto file = node.as<FileGen>()) {
        if(!(flags & BPF_O_PATH) && (flags & BPF_O_CREAT) && (flags & BPF_O_EXCL)) {
            errno = EEXIST;
            return nullptr;
        }
        return std::make_shared<ProcFile>(std::move(canonical), *file);
    }
    errno = EINVAL;
    return nullptr;
}

ssize_t ProcPath::readlink(char* buf, size_t bufsiz) {
    std::string escape;
    auto node = lookup(self, guest, escape);
    // 中间段符号链接跳出 /proc（如 /proc/self/root/lib：root->/，再读 /lib 链接）-> escape 是
    // 完整 host 路径，交给 ResolvePath 的 readlink 读真实符号链接。
    if(!escape.empty()) {
        return ResolvePath(self, escape)->readlink(buf, bufsiz);
    }
    if(node.as<NoneGen>()) {
        return -ENOENT;
    }
    if(!S_ISLNK(node.mode())) {
        return -EINVAL;
    }
    // readlink(2) 返回原始 target（不做路径规范化，与内核一致）。
    std::string target = (*node.as<LinkGen>())();
    if(target.empty()) return -ENOENT;  // 目标已失效（进程退出/僵尸）或 exe_path 未设
    size_t n = target.size() < bufsiz ? target.size() : bufsiz;
    memcpy(buf, target.data(), n);
    return (ssize_t)n;
}

int ProcPath::statx(struct statx* stx, unsigned int mask, int flags) {
    std::string escape;
    auto node = lookup(self, guest, escape);
    // 中间段符号链接跳出 /proc（如 /proc/1/root/bin）：escape 是完整 host 路径，交给
    // ResolvePath 的 statx 走完剩余部分。
    if(!escape.empty()) {
        return ResolvePath(self, escape)->statx(stx, STATX_BASIC_STATS, flags);
    }
    if(node.as<NoneGen>()) {
        return -ENOENT;
    }
    if(!(flags & AT_SYMLINK_NOFOLLOW)) {
        if(auto flink = node.as<FdLinkGen>()) {
            return flink->target->fstatx(stx, mask, flags);
        }
        if(auto elink = node.as<ExeLinkGen>()) {
            // 一次快照贯穿判活与取 fd：持快照期间 fd 被钉住（见 ProcPath::open）。
            auto img = elink->target ? elink->target->image() : nullptr;
            if(!img) return -ENOENT;
            return statx_fd(img->fd, stx, mask);
        }
        if(auto link = node.as<LinkGen>()) {
            std::string target = resolve_symlink(guest, (*link)());
            if(target.empty()) return -ENOENT;
            if(target.rfind("/proc", 0) == 0) {
                std::string _;
                node = lookup(self, target, _);
                if(node.as<NoneGen>()) return -ENOENT;
            } else {
                return ResolvePath(self, target)->statx(stx, STATX_BASIC_STATS, flags);
            }
        }
    }
    memset(stx, 0, sizeof(*stx));
    stx->stx_mask = STATX_BASIC_STATS;
    stx->stx_blksize = 4096;
    stx->stx_nlink = 1;
    stx->stx_uid = 0;
    stx->stx_gid = 0;
    if(node.as<FileGen>()) {
        stx->stx_mode = S_IFREG | 0444;
    } else if(node.as<DirGen>()) {
        stx->stx_mode = S_IFDIR | 0555;
    } else if(node.as<LinkGen>()) {
        stx->stx_mode = S_IFLNK | 0777;
    }
    return 0;
}

// access：查虚拟节点存在性（存在即允许，mode 仅测 F_OK/R_OK——proc 文件皆可读）。
int ProcPath::access(int mode, int flags) {
    std::string escape;
    auto node = lookup(self, guest, escape);
    // 中间段符号链接跳出 /proc -> escape 是完整 host 路径，交给 ResolvePath 的 access
    // 测真实文件可访问性。
    if(!escape.empty()) {
        return ResolvePath(self, escape)->access(mode, flags);
    }
    return node.as<NoneGen>() ? -ENOENT : 0;
}

// /proc/[pid]/fd/N、exe 与 LinkGen（如 /proc/self/cwd）的 chmod follow 符号链接作用于目标
// 文件（真内核语义；嵌套构建的 chroot chmod 依赖此穿透，见 HostPath::chmod）；不存在
// 节点返 ENOENT，其余只读 proc 条目返 EROFS。
int ProcPath::chmod(mode_t mode) {
    std::string escape;
    auto node = lookup(self, guest, escape);
    if(!escape.empty()) {
        return ResolvePath(self, escape)->chmod(mode);
    }
    if(node.as<NoneGen>()) {
        return -ENOENT;
    }
    if(auto flink = node.as<FdLinkGen>()) {
        if(!flink->target->is_mutable_host_fd()) return -EROFS;
        return ::fchmodat(AT_FDCWD, proc_fd_path(flink->target->host_fd()).c_str(), mode, 0) == -1 ? -errno : 0;
    }
    if(auto elink = node.as<ExeLinkGen>()) {
        auto img = elink->target ? elink->target->image() : nullptr;
        if(!img || img->fd < 0) return -ENOENT;
        if(!fd_in_root(img->fd)) return -EROFS;
        return ::fchmodat(AT_FDCWD, proc_fd_path(img->fd).c_str(), mode, 0) == -1 ? -errno : 0;
    }
    if(auto link = node.as<LinkGen>()) {
        std::string target = resolve_symlink(guest, (*link)());
        if(target.empty()) return -ENOENT;
        return ResolvePath(self, target)->chmod(mode);
    }
    return -EROFS;
}

// /proc/[pid]/fd/N 与 exe 在 AT_SYMLINK_FOLLOW 下允许硬链接到目标文件（嵌套构建的 chroot
// HostPath::link 经此穿透到外层宿主的 host fd）；其余 proc 路径跨挂载点返 EXDEV。
int ProcPath::link(const Path& other, int flags) {
    if(flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) {
        return -EINVAL;
    }
    std::string escape;
    auto node = lookup(self, guest, escape);
    if(!escape.empty()) {
        return ResolvePath(self, escape)->link(other, flags);
    }
    if(node.as<NoneGen>()) {
        return -ENOENT;
    }
    if(flags & AT_SYMLINK_FOLLOW) {
        if(auto flink = node.as<FdLinkGen>()) {
            if(!flink->target->is_mutable_host_fd()) return -EXDEV;
            return host_link_from_fd(flink->target->host_fd(), other);
        }
        if(auto elink = node.as<ExeLinkGen>()) {
            auto img = elink->target ? elink->target->image() : nullptr;
            if(!img || img->fd < 0) return -ENOENT;
            if(!fd_in_root(img->fd)) return -EXDEV;
            return host_link_from_fd(img->fd, other);
        }
        if(auto link = node.as<LinkGen>()) {
            std::string target = resolve_symlink(guest, (*link)());
            if(target.empty()) return -ENOENT;
            return ResolvePath(self, target)->link(other, flags);
        }
    }
    return -EXDEV;
}

Path::NodeKind ProcPath::inspect_virtual(std::string* target_out) const {
    std::string escape;
    auto node = lookup(self, guest, escape);
    if(!escape.empty() || node.as<NoneGen>()) return NodeKind::Missing;
    if(auto link = node.as<LinkGen>()) {
        if(target_out) *target_out = (*link)();
        return link->magic ? NodeKind::MagicLink : NodeKind::Symlink;
    }
    return node.as<DirGen>() ? NodeKind::Dir : NodeKind::Other;
}


// =====================================================================
// 机器信息 syscall：模拟字段与上节 gen_* 同源（uname.release/version 对
// /proc/version，sysinfo 各项对 /proc/meminfo、/proc/uptime），不透传宿主。
// =====================================================================

int64_t PosixSyscall::do_uname(vm* v) {
    struct utsname* buf = static_cast<struct utsname*>(v->mmu_w(v->r(1), sizeof(*buf)));
    if(buf == nullptr) {
        return -EFAULT;
    }
    // guest 输出跨宿主稳定，宿主机名等信息不进 guest。nodename 即 guest 的
    // gethostname 结果（musl 无独立调用，经 uname 取）。
    memset(buf, 0, sizeof(*buf));
    strncpy(buf->sysname,    "Linux",        sizeof(buf->sysname) - 1);
    strncpy(buf->nodename,   "bpfvm",        sizeof(buf->nodename) - 1);
    strncpy(buf->release,    "6.12.0",       sizeof(buf->release) - 1);
    strncpy(buf->version,    "#1 SMP bpfvm", sizeof(buf->version) - 1);
    strncpy(buf->machine,    "bpf",          sizeof(buf->machine) - 1);
    strncpy(buf->domainname, "(none)",       sizeof(buf->domainname) - 1);
    return 0;
}

int64_t PosixSyscall::do_sysinfo(vm* v) {
    // guest(musl) 与 glibc 的 struct sysinfo 在 64 位下布局一致（glibc 照抄内核 UAPI）
    struct sysinfo* info = static_cast<struct sysinfo*>(v->mmu_w(v->r(1), sizeof(*info)));
    if(info == nullptr) {
        return -EFAULT;
    }
    fill_sysinfo(info);
    // procs：本 VM 的存活 guest 进程数（进程表是 PosixSyscall 私有状态，在此补填）
    std::lock_guard<std::mutex> lock(pid_map_mutex);
    info->procs = (unsigned short)pid_map.size();
    return 0;
}

