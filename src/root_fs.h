//
// root_fs.h — chroot（--root）内核路径锚定与 openat2/faccessat2 原语。
//
// 供 main、elf_loader 与 posix/ 层共用，独立于 ELF 加载逻辑。
//

#ifndef ROOT_FS_H
#define ROOT_FS_H

#include <cstdint>
#include <errno.h>
#include <fcntl.h>
#include <string>
#include <sys/types.h>
#include <unistd.h>
#ifdef __BPF__
#include "include/bpf_syscall.h"
#else
#include <sys/syscall.h>
#endif

// openat2(2) 的 how 参数（BPF_SYS_OPENAT2 与内核 UAPI 一致的 ABI 布局）。
struct root_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

#ifndef RESOLVE_NO_XDEV
#define RESOLVE_NO_XDEV       0x01
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS   0x04
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH       0x08
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT       0x10
#endif
#ifndef RESOLVE_CACHED
#define RESOLVE_CACHED        0x20
#endif
#ifndef SYS_openat2
#define SYS_openat2 437    /* asm-generic 64 位统一 syscall 号 */
#endif
#ifndef SYS_faccessat2
#define SYS_faccessat2 439 /* asm-generic 64 位统一 syscall 号 */
#endif

// openat2(2) 直调（size 恒为 sizeof(root_open_how)），失败返 -1 并设 errno。
// host 构建直走 SYS_openat2；__BPF__ 嵌套构建经 BPF_SYS_OPENAT2 转发外层 VM。
inline int sys_openat2(int dirfd, const char* path, const struct root_open_how* how) {
#ifdef __BPF__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
    long rc = ((long(*)(long, long, long, long))BPF_CALL_ID(BPF_SYS_OPENAT2))(
        (long)dirfd, (long)path, (long)how, (long)sizeof(*how));
#pragma GCC diagnostic pop
    if(rc < 0 && rc >= -4095) {
        errno = (int)-rc;
        return -1;
    }
    return (int)rc;
#else
    return (int)::syscall(SYS_openat2, dirfd, path, how, sizeof(*how));
#endif
}

// faccessat2(2) 直调（Linux >= 5.8 支持 AT_EMPTY_PATH）：宿主绕过旧 libc 限制；
// __BPF__ 构建的 musl faccessat 在 flag!=0 时直走 SYS_faccessat2。
inline int sys_faccessat2(int dirfd, const char* path, int mode, int flags) {
#ifdef __BPF__
    return ::faccessat(dirfd, path, mode, flags);
#else
    return (int)::syscall(SYS_faccessat2, dirfd, path, mode, flags);
#endif
}

// 轻量 RAII fd 守卫：析构关闭时保留调用方 errno，消除手工暂存 errno + close 样板。
struct ScopedFd {
    int fd = -1;
    explicit ScopedFd(int f = -1) : fd(f) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
    ScopedFd& operator=(ScopedFd&& o) noexcept {
        if(this != &o) { reset(); fd = o.fd; o.fd = -1; }
        return *this;
    }
    int get() const { return fd; }
    int release() { int f = fd; fd = -1; return f; }
    void reset(int f = -1) {
        if(fd >= 0) {
            int saved = errno;
            close(fd);
            errno = saved;
        }
        fd = f;
    }
    explicit operator bool() const { return fd >= 0; }
};

inline std::string proc_fd_path(int fd) {
    return "/proc/self/fd/" + std::to_string(fd);
}

// 读取 /proc/self/fd/<fd> 指向的真实宿主路径；失败或超出 PATH_MAX 截断时返回 false 并置 errno。
bool read_fd_path(int fd, std::string& out);

// 初始化 --root 目录锚点（openat2 打开 O_PATH|O_DIRECTORY fd 并探测 /proc/self/fd 与
// faccessat2(AT_EMPTY_PATH)；失败打印诊断并返回 false，不降级）。
bool set_root_dir(const std::string& root);

// --root 根目录 O_PATH fd（未启用 --root 返回 -1）。
int root_fd();

// 是否处于 --root 锚定模式（全仓库唯一 chroot 判定入口）。
inline bool is_chroot_anchored() { return root_fd() >= 0; }

// 判定宿主真实路径是否位于 --root 内（非 chroot 或 --root / 恒为 true；chroot 下非 '/' 开头返 false）。
bool path_in_root(const std::string& host_path);

// 判定宿主 fd 当前指向的真实路径是否位于 --root 内（非 chroot 或 --root / 恒为 true）。
bool fd_in_root(int host_fd);

// 以 open(2) 语义打开 guest 视角路径：--root 下经 openat2(root_fd, RESOLVE_IN_ROOT)
// 解析（对齐 O_PATH 标志屏蔽与 mode 校验）；非 chroot 等价 ::open。
int open_in_root(const char* guest_path, int flags, mode_t mode);

// 把宿主路径转回 guest 视角路径（剥掉 --root 前缀），非 chroot 或非前缀路径原样返回。
std::string guest_view(const std::string& host_path);

#endif // ROOT_FS_H
