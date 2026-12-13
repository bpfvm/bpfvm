#include "posix_internal.h"
#include "root_fs.h"

#include <algorithm>
#include <sys/un.h>

int64_t PosixSyscall::do_socket(vm* v) {
    int domain   = arg_s32(v->r(1));
    int type     = arg_s32(v->r(2));
    int protocol = arg_s32(v->r(3));

    int host_fd = ::socket(domain, type, protocol);
    if(host_fd < 0) {
        return -errno;
    }
    auto handle = std::make_shared<HostFd>(host_fd);
    // cloexec 仅是 VM 的 fd 表属性，同步登记以便 execve 时关闭。
    if(type & SOCK_CLOEXEC) {
        handle->cloexec = true;
    }
    return ps->fds_emplace(handle);
}

int64_t PosixSyscall::do_socketpair(vm* v) {
    int domain   = arg_s32(v->r(1));
    int type     = arg_s32(v->r(2));
    int protocol = arg_s32(v->r(3));
    int* sv = static_cast<int*>(v->mmu_w(v->r(4), 2 * sizeof(int)));
    if(sv == nullptr) {
        return -EFAULT;
    }

    int host_fds[2] = {-1, -1};
    if(::socketpair(domain, type, protocol, host_fds) < 0) {
        return -errno;
    }

    auto handle0 = std::make_shared<HostFd>(host_fds[0]);
    if(type & SOCK_CLOEXEC) {
        handle0->cloexec = true;
    }
    auto handle1 = std::make_shared<HostFd>(host_fds[1]);
    if(type & SOCK_CLOEXEC) {
        handle1->cloexec = true;
    }
    // 两端在同一 mutate 内分配，保证不抢同号。
    int guest_fd0 = -1, guest_fd1 = -1;
    ps->fds_mutate([&](SharedState::FdMap& m){
        guest_fd0 = 0;
        while(m.count(guest_fd0)) guest_fd0++;
        guest_fd1 = guest_fd0 + 1;
        while(m.count(guest_fd1)) guest_fd1++;
        m[guest_fd0] = handle0;
        m[guest_fd1] = handle1;
    });

    sv[0] = guest_fd0;
    sv[1] = guest_fd1;
    return 0;
}

// ===========================================================================
// bind / listen / connect / shutdown —— 单 fd + 可选 sockaddr
// ===========================================================================

// 出向 sockaddr 写回 guest：chroot 模式下先由本地 sockaddr_storage 承接完整宿主地址
// （避免 guest 短缓冲截断宿主 --root 前缀导致泄漏或抹掉 *len > capacity 截断信号），
// 经 guest_view 剥前缀后再按 capacity 拷回 guest，并写回转换后的完整长度。
static void copy_sockaddr_to_guest(struct sockaddr* guest_addr, socklen_t* guest_len,
                                   socklen_t capacity, struct sockaddr_storage* host_ss,
                                   socklen_t host_len) {
    if(guest_len == nullptr) return;
    socklen_t out_len = host_len;
    if(host_len > offsetof(struct sockaddr_un, sun_path) &&
       host_ss->ss_family == AF_UNIX && is_chroot_anchored()) {
        auto* un = reinterpret_cast<struct sockaddr_un*>(host_ss);
        if(un->sun_path[0] != '\0') {
            size_t plen = std::min<size_t>(host_len - offsetof(struct sockaddr_un, sun_path),
                                           sizeof(un->sun_path));
            std::string hp(un->sun_path, strnlen(un->sun_path, plen));
            if(!path_in_root(hp)) {
                // chroot 下隐藏 root 外继承 AF_UNIX socket 的宿主路径（按未命名 socket 返回）。
                memset(un->sun_path, 0, sizeof(un->sun_path));
                out_len = offsetof(struct sockaddr_un, sun_path);
            } else {
                std::string gp = guest_view(hp);
                if(gp != hp) {
                    memset(un->sun_path, 0, sizeof(un->sun_path));
                    memcpy(un->sun_path, gp.c_str(), gp.size() + 1);
                    out_len = offsetof(struct sockaddr_un, sun_path) + gp.size() + 1;
                }
            }
        }
    }
    if(guest_addr != nullptr && capacity > 0 && out_len > 0) {
        memcpy(guest_addr, host_ss, std::min<size_t>({capacity, out_len, sizeof(*host_ss)}));
    }
    *guest_len = out_len;
}

// 出向 sockaddr 辅助：与 HostSockaddr 对称，统一承接 accept4/recvfrom/getsockname/
// getpeername 的写回。chroot 模式或 guest 容量为 0 时用本地 sockaddr_storage 承接宿主
// 写回，剥前缀后再按 guest 容量截断拷回并写回真实长度。
struct GuestSockaddrOut {
    struct sockaddr* guest_addr = nullptr;
    socklen_t* guest_len = nullptr;
    socklen_t capacity = 0;
    struct sockaddr_storage storage{};
    socklen_t host_len = sizeof(storage);
    bool bounced = false;

    struct sockaddr* ptr() {
        if(!guest_len) return nullptr;
        return bounced ? reinterpret_cast<struct sockaddr*>(&storage) : guest_addr;
    }
    socklen_t* len_ptr() {
        return guest_len ? &host_len : nullptr;
    }
    int init(vm* v, uint64_t addr_arg, uint64_t len_arg, bool require_addr) {
        if(!require_addr && addr_arg == 0) return 0;
        guest_len = static_cast<socklen_t*>(v->mmu_w(len_arg, sizeof(socklen_t)));
        if(guest_len == nullptr || (require_addr && addr_arg == 0)) return -EFAULT;
        capacity = *guest_len;
        if(static_cast<int32_t>(capacity) < 0) return -EINVAL;
        if(capacity > 0) {
            guest_addr = static_cast<struct sockaddr*>(v->mmu_w(addr_arg, capacity));
            if(guest_addr == nullptr) return -EFAULT;
        }
        bounced = is_chroot_anchored() || capacity == 0;
        host_len = bounced ? sizeof(storage) : capacity;
        return 0;
    }
    void finish() {
        if(!guest_len) return;
        if(bounced) {
            copy_sockaddr_to_guest(guest_addr, guest_len, capacity, &storage, host_len);
        } else {
            *guest_len = host_len;
        }
    }
};

// 入向 sockaddr 解析产物：AF_UNIX pathname 改写进 storage；其余情况 ptr 直指原 guest
// sockaddr。connect/sendto 等目标地址的 magic link 锚定 fd 由 ScopedFd 托管，析构时自动关闭
// 并保留 errno。
struct HostSockaddr {
    const struct sockaddr* ptr = nullptr;
    socklen_t len = 0;
    struct sockaddr_storage storage{};
    ScopedFd anchor;
};

// 统一入向 sockaddr 转换：
//   - 非 AF_UNIX / 抽象命名空间（sun_path[0]=='\0'）：原样透传。
//   - 非 chroot 且非 /proc|/dev：相对路径按 guest cwd 规范化后写入 out.storage。
//   - chroot 或 /proc|/dev：经 open_in_root / ResolvePath 锚定解析：
//       * 目标地址（for_bind=false）：sun_path 改为 "/proc/self/fd/<fd>" magic link（无 TOCTOU），
//         fd 托管进 out.anchor 直至宿主 syscall 返回。
//       * bind（for_bind=true）：锚定父目录并 readlink 取真实宿主路径 + 末段名，供后续
//         getsockname 剥回 guest 视角（内核无 bindat(2)）。
// 成功返回 0；失败返回负 errno。
static int resolve_sockaddr(PosixSyscall* self, const struct sockaddr* addr, socklen_t len,
                            bool for_bind, HostSockaddr& out) {
    // 单次快照 guest sockaddr 到栈上 out.storage，防止多线程 guest 在校验后、宿主 syscall 前
    // 篡改 sa_family 为 AF_UNIX 或把抽象命名空间 '\0' 改为 '/' 绕过 --root。
    // len > sizeof(out.storage) (128 > sizeof(sockaddr_un)) 即使被改写为 AF_UNIX 也会被内核 EINVAL 拒绝。
    if(len > 0 && len <= sizeof(out.storage)) {
        memcpy(&out.storage, addr, len);
        addr = reinterpret_cast<const struct sockaddr*>(&out.storage);
    }
    if(len <= offsetof(struct sockaddr_un, sun_path) || addr->sa_family != AF_UNIX) {
        out.ptr = addr;
        out.len = len;
        return 0;
    }
    const auto* un = reinterpret_cast<const struct sockaddr_un*>(addr);
    if(un->sun_path[0] == '\0') {
        out.ptr = addr;
        out.len = len;
        return 0;
    }
    if(len > sizeof(struct sockaddr_un)) {
        return -EINVAL;
    }
    char path[sizeof(un->sun_path) + 1];
    size_t avail = len - offsetof(struct sockaddr_un, sun_path);
    memcpy(path, un->sun_path, avail);
    path[avail] = '\0';   // 内核允许 sun_path 108 字节全满不 NUL 终止

    std::string guest_abs = self->guest_abs_path(path);
    bool anchored = is_chroot_anchored();
    std::string host;
    if(!anchored && !is_proc(guest_abs) && !is_dev(guest_abs)) {
        host = guest_abs;
    } else {
        std::string probe = guest_abs;
        std::string tail;
        if(for_bind) {
            std::string trimmed = guest_abs;
            while(trimmed.size() > 1 && trimmed.back() == '/') trimmed.pop_back();
            if(trimmed == "/proc" || trimmed == "/dev") {
                return -EADDRINUSE;
            }
            int sret = split_guest_parent(guest_abs, probe, tail);
            if(sret == -EBUSY) {
                return -EADDRINUSE;
            }
            if(sret < 0) {
                return sret;
            }
        }
        ScopedFd fd;
        std::shared_ptr<Fd> vh;
        int target_fd = -1;
        if(is_proc(probe) || is_dev(probe)) {
            // /proc 与 /dev 经本 VM 虚拟层解析（BPF_O_PATH 下 /dev/ptmx 不分配 pty）。
            vh = ResolvePath(self, probe)->open(BPF_O_PATH, 0);
            if(!vh) return -errno;
            struct statx stx;
            if(for_bind) {
                if(vh->fstatx(&stx, STATX_TYPE, 0) < 0 || !S_ISDIR(stx.stx_mode)) {
                    return -ENOTDIR;
                }
            } else {
                if(vh->fstatx(&stx, STATX_TYPE, 0) < 0 || !S_ISSOCK(stx.stx_mode)) {
                    return -ECONNREFUSED;
                }
            }
            if(!vh->is_plain_host_fd()) {
                return for_bind ? -EROFS : -ECONNREFUSED;
            }
            auto host_h = std::static_pointer_cast<HostFd>(vh);
            int hfd = host_h->host_fd();
            if(anchored && !fd_in_root(hfd)) {
                return for_bind ? -EROFS : -EACCES;
            }
            if(for_bind) {
                target_fd = hfd;
            } else {
                fd.reset(host_h->release_fd());
                target_fd = fd.get();
            }
        } else {
            int oflags = for_bind ? (O_PATH | O_DIRECTORY | O_CLOEXEC) : (O_PATH | O_CLOEXEC);
            fd.reset(open_in_root(probe.c_str(), oflags, 0));
            if(!fd) return -errno;
            target_fd = fd.get();
        }
        if(for_bind) {
            std::string resolved;
            if(!read_fd_path(target_fd, resolved)) return -errno;
            if(fd_is_unlinked_path(target_fd, resolved)) return -ENOENT;
            host = (resolved == "/") ? ("/" + tail) : (resolved + "/" + tail);
        } else {
            host = proc_fd_path(target_fd);
            out.anchor = std::move(fd);
        }
    }
    auto* hun = reinterpret_cast<struct sockaddr_un*>(&out.storage);
    if(host.size() > sizeof(hun->sun_path)) {
        return -EINVAL;
    }
    memset(hun, 0, sizeof(*hun));
    hun->sun_family = AF_UNIX;
    memcpy(hun->sun_path, host.c_str(), host.size());
    bool has_nul = host.size() < sizeof(hun->sun_path);
    out.ptr = reinterpret_cast<const struct sockaddr*>(hun);
    out.len = offsetof(struct sockaddr_un, sun_path) + host.size() + (has_nul ? 1 : 0);
    return 0;
}

int64_t PosixSyscall::do_bind(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    socklen_t addrlen = (socklen_t)arg_u32(v->r(3));
    const struct sockaddr* addr = static_cast<const struct sockaddr*>(v->mmu(v->r(2), addrlen));
    if(addr == nullptr) {
        return -EFAULT;
    }
    HostSockaddr ha;
    if(int rc = resolve_sockaddr(this, addr, addrlen, /*for_bind=*/true, ha); rc < 0) {
        return rc;
    }
    return ::bind(h->host_fd(), ha.ptr, ha.len) < 0 ? -errno : 0;
}

int64_t PosixSyscall::do_listen(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    int backlog = arg_s32(v->r(2));
    if(::listen(h->host_fd(), backlog) < 0) {
        return -errno;
    }
    return 0;
}

int64_t PosixSyscall::do_connect(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    socklen_t addrlen = (socklen_t)arg_u32(v->r(3));
    const struct sockaddr* addr = static_cast<const struct sockaddr*>(v->mmu(v->r(2), addrlen));
    if(addr == nullptr) {
        return -EFAULT;
    }
    HostSockaddr ha;
    if(int rc = resolve_sockaddr(this, addr, addrlen, /*for_bind=*/false, ha); rc < 0) {
        return rc;
    }
    if(::connect(h->host_fd(), ha.ptr, ha.len) < 0) {
        // EINPROGRESS（非阻塞 socket，连接建立中）按 errno 透传
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    return 0;
}

int64_t PosixSyscall::do_shutdown(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    int how = arg_s32(v->r(2));
    if(::shutdown(h->host_fd(), how) < 0) {
        return -errno;
    }
    return 0;
}

// ===========================================================================
// accept4 —— 返回新 fd；addr/addrlen 可空（in-out）
// ===========================================================================

int64_t PosixSyscall::do_accept4(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    int flags = arg_s32(v->r(4));
    GuestSockaddrOut out;
    if(int rc = out.init(v, v->r(2), v->r(3), /*require_addr=*/false); rc < 0) {
        return rc;
    }
    int new_host = ::accept4(h->host_fd(), out.ptr(), out.len_ptr(), flags);
    if(new_host < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    out.finish();

    auto handle = std::make_shared<HostFd>(new_host);
    if(flags & SOCK_CLOEXEC) {
        handle->cloexec = true;
    }
    return ps->fds_emplace(handle);
}

// ===========================================================================
// sendto / recvfrom —— buf 必填；addr/sendto 的 addr 为入参，recvfrom 的 addr 出参
// ===========================================================================

int64_t PosixSyscall::do_sendto(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    size_t len = arg_size(v->r(3));
    const void* buf = v->mmu(v->r(2), len);
    if(buf == nullptr) {
        return -EFAULT;
    }
    int flags = arg_s32(v->r(4));

    const struct sockaddr* addr = nullptr;
    socklen_t addrlen = 0;
    if(v->r(5) != 0) {
        addrlen = (socklen_t)arg_u32(v->r(0));
        addr = static_cast<const struct sockaddr*>(v->mmu(v->r(5), addrlen));
        if(addr == nullptr) {
            return -EFAULT;
        }
    }
    HostSockaddr ha;
    if(addr != nullptr) {
        if(int rc = resolve_sockaddr(this, addr, addrlen, /*for_bind=*/false, ha); rc < 0) {
            return rc;
        }
    }
    ssize_t rc = ::sendto(h->host_fd(), buf, len, flags, ha.ptr, ha.len);
    if(rc < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    return rc;
}

int64_t PosixSyscall::do_recvfrom(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    size_t len = arg_size(v->r(3));
    void* buf = v->mmu_w(v->r(2), len);
    if(buf == nullptr) {
        return -EFAULT;
    }
    int flags = arg_s32(v->r(4));

    GuestSockaddrOut out;
    if(int rc = out.init(v, v->r(5), v->r(0), /*require_addr=*/false); rc < 0) {
        return rc;
    }
    ssize_t rc = ::recvfrom(h->host_fd(), buf, len, flags, out.ptr(), out.len_ptr());
    if(rc < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    out.finish();
    return rc;
}

// ===========================================================================
// sendmsg / recvmsg —— scatter-gather + cmsg 辅助数据
// ===========================================================================
//
// msghdr 不能整体 cast 给 host：msg_name/msg_iov/msg_control 三个字段都是 guest
// 虚拟地址，host 内核解引用会访问错误地址。必须逐字段重建 host msghdr，把 guest
// 指针经 mmu()/mmu_w() 翻译成 host 指针。msghdr/cmsghdr/iovec 的结构体布局 guest
// 与 host 二进制兼容（都是 Linux 64 位标准布局），但内部指针和 cmsg 里的 fd 要翻译。
//
// SCM_RIGHTS（fd 传递）：
// VM 只在边界翻译 fd 编号——cmsg 里 guest 塞的是 guest fd，host 内核认 host fd：
//   sendmsg: guest cmsg 的 SCM_RIGHTS fd -> 查 fd 表得 host fd -> 写进 cmsg -> host 内核
//   recvmsg: host 内核在本进程安装 host fd -> VM 分配 guest fd 登记进接收方 fd 表
//            -> 得 guest fd -> 写回 guest cmsg
//
// FIXME: 目前只翻译 SCM_RIGHTS 的 fd，其余 cmsg 类型原样透传（如 SCM_TIMESTAMP 的
// timeval/timespec 纯数据，host 直接读写 guest 的 control 缓冲区即可）。但以下需要类似
// 边界翻译、尚未实现：
//   - SCM_CREDENTIALS（ucred{pid,uid,gid}）：send 侧 guest pid 是 VM 内 guest 编号，host 内核
//     不认；recv 侧 host 内核填的是 VM 进程的 host pid（恒定），guest 期望对端 guest pid。
//     两侧都需 guest pid <-> host pid 翻译。uid/gid 在无 user namespace 时一致，可不翻译。
//   - SO_PEERCRED（getsockopt 获取对端凭据）有同样的 pid 问题。

// 把 guest 的 msghdr 翻译成 host msghdr。writable=true 时 iov/control/name 的缓冲区
// 用 mmu_w（recvmsg 需要写回）；false 用 mmu（sendmsg 只读）。返回 host msghdr；
// hmsg.msg_iov 指向 caller 提供的 vector<iovec>（已填好翻译后的 iov_base）。
// 失败（指针越界/iov 过多）返回 false 并设 *err 为负 errno。
static bool translate_msghdr(vm* v, const struct msghdr* gmsg, struct msghdr* hmsg,
                             std::vector<iovec>& hiov, bool writable, int64_t* err,
                             bool* has_name = nullptr) {
    memset(hmsg, 0, sizeof(*hmsg));
    // 整体单次快照 guest msghdr，防止多线程 TOCTOU 双重读取导致 mmu/mmu_w 长度与实际读写不一致。
    struct msghdr g = *gmsg;
    socklen_t namelen = g.msg_namelen;
    uint64_t name_ptr = reinterpret_cast<uint64_t>(g.msg_name);
    if(static_cast<int32_t>(namelen) < 0) { *err = -EINVAL; return false; }
    hmsg->msg_namelen = namelen;
    if(has_name) *has_name = (name_ptr != 0);
    if(name_ptr != 0 && namelen > 0) {
        hmsg->msg_name = writable ? v->mmu_w(name_ptr, namelen) : v->mmu(name_ptr, namelen);
        if(hmsg->msg_name == nullptr) { *err = -EFAULT; return false; }
    }
    // msg_iov + msg_iovlen（guest 的 iovec 数组，逐项快照后翻译 iov_base）
    if(static_cast<int64_t>(g.msg_iovlen) < 0) { *err = -EINVAL; return false; }
    if(static_cast<uint64_t>(g.msg_iovlen) > 1024) { *err = -EMSGSIZE; return false; }   // UIO_MAXIOV
    size_t niov = static_cast<size_t>(g.msg_iovlen);
    if(niov > 0) {
        uint64_t iov_ptr = reinterpret_cast<uint64_t>(g.msg_iov);
        if(iov_ptr == 0) { *err = -EFAULT; return false; }
        const iovec* giov = static_cast<const iovec*>(v->mmu(iov_ptr, sizeof(iovec) * niov));
        if(giov == nullptr) { *err = -EFAULT; return false; }
        hiov.resize(niov);
        for(size_t i = 0; i < niov; ++i) {
            iovec iv = giov[i];
            hiov[i].iov_len = iv.iov_len;
            uint64_t base_ptr = reinterpret_cast<uint64_t>(iv.iov_base);
            if(base_ptr != 0 && iv.iov_len > 0) {
                hiov[i].iov_base = writable ? v->mmu_w(base_ptr, iv.iov_len) : v->mmu(base_ptr, iv.iov_len);
                if(hiov[i].iov_base == nullptr) { *err = -EFAULT; return false; }
            } else {
                hiov[i].iov_base = nullptr;
            }
        }
        hmsg->msg_iov = hiov.data();
        hmsg->msg_iovlen = niov;
    }
    // msg_control + msg_controllen（基于快照翻译，send 用 mmu / recv 用 mmu_w）
    hmsg->msg_controllen = g.msg_controllen;
    uint64_t ctrl_ptr = reinterpret_cast<uint64_t>(g.msg_control);
    if(ctrl_ptr != 0 && g.msg_controllen > 0) {
        hmsg->msg_control = writable
            ? v->mmu_w(ctrl_ptr, g.msg_controllen)
            : v->mmu(ctrl_ptr, g.msg_controllen);
        if(hmsg->msg_control == nullptr) { *err = -EFAULT; return false; }
    }
    return true;
}

// 限制单条 control message 的本地 bounce 缓冲上限（Linux SCM_MAX_FD=253 仅 ~1KB，
// 默认 optmem_max 为 20KB；64KB 足以覆盖正常控制消息，同时防止 recvmmsg(vlen=1024) OOM）。
static constexpr size_t MAX_CMSG_LEN = 64 * 1024;

// 把 sendmsg/sendmmsg 的 guest cmsg 拷入本地缓冲区并改写 SCM_RIGHTS（guest fd -> host fd），
// 避免污染 guest 缓冲且校验 cmsg_len 边界；拒绝剥离 DevFd/SignalFd 包装身份，同时把
// shared_ptr<Fd> 钉入 pinned 保活至宿主 ::sendmsg/::sendmmsg 返回，防多线程并发 close 复号。
// 成功返回 0；非法返回负 errno。
static int translate_send_cmsg(PosixSyscall* self, struct msghdr& hmsg,
                               std::vector<char>& cmsg_buf,
                               std::vector<std::shared_ptr<Fd>>& pinned) {
    if(hmsg.msg_control == nullptr || hmsg.msg_controllen == 0) return 0;
    if(hmsg.msg_controllen > MAX_CMSG_LEN) return -ENOBUFS;
    cmsg_buf.resize(hmsg.msg_controllen);
    memcpy(cmsg_buf.data(), hmsg.msg_control, hmsg.msg_controllen);
    hmsg.msg_control = cmsg_buf.data();
    const char* end = cmsg_buf.data() + cmsg_buf.size();
    for(struct cmsghdr* cmsg = CMSG_FIRSTHDR(&hmsg); cmsg; cmsg = CMSG_NXTHDR(&hmsg, cmsg)) {
        if(cmsg->cmsg_len < CMSG_LEN(0)) return -EINVAL;
        size_t rem = static_cast<size_t>(end - reinterpret_cast<const char*>(cmsg));
        if(cmsg->cmsg_len > rem) return -EINVAL;
        if(cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        int* fds = reinterpret_cast<int*>(CMSG_DATA(cmsg));
        int nfds = static_cast<int>((cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for(int i = 0; i < nfds; ++i) {
            auto fd_h = self->ps->find_fd(fds[i]);
            if(!fd_h || fd_h->host_fd() < 0) return -EBADF;
            if(!fd_h->is_plain_host_fd()) return -EOPNOTSUPP;
            // chroot 下禁止经 SCM_RIGHTS 转发外部继承 fd（防止宿主管道自传后剥离 external_ 标记）。
            if(is_chroot_anchored() && fd_h->is_external_host_fd()) return -EPERM;
            fds[i] = fd_h->host_fd();   // guest fd -> host fd
            pinned.push_back(std::move(fd_h));
        }
    }
    return 0;
}

int64_t PosixSyscall::do_sendmsg(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    const struct msghdr* gmsg = static_cast<const struct msghdr*>(
        v->mmu(v->r(2), sizeof(struct msghdr)));
    if(gmsg == nullptr) {
        return -EFAULT;
    }

    struct msghdr hmsg;
    std::vector<iovec> hiov;
    int64_t err;
    if(!translate_msghdr(v, gmsg, &hmsg, hiov, /*writable=*/false, &err)) {
        return err;
    }
    HostSockaddr ha;
    if(hmsg.msg_name != nullptr && hmsg.msg_namelen > 0) {
        if(int rc = resolve_sockaddr(this, static_cast<const struct sockaddr*>(hmsg.msg_name),
                                     hmsg.msg_namelen, /*for_bind=*/false, ha); rc < 0) {
            return rc;
        }
        hmsg.msg_name = const_cast<struct sockaddr*>(ha.ptr);
        hmsg.msg_namelen = ha.len;
    }
    std::vector<char> cmsg_buf;
    std::vector<std::shared_ptr<Fd>> pinned_fds;
    if(int rc = translate_send_cmsg(this, hmsg, cmsg_buf, pinned_fds); rc < 0) {
        return rc;
    }

    ssize_t rc = ::sendmsg(h->host_fd(), &hmsg, arg_s32(v->r(3)));
    if(rc < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    return rc;
}

// recvmsg/recvmmsg 共用的本地 bounce 缓冲：
//   - msg_name：chroot 或零长缓冲下经 host_name 承接，防短缓冲前缀泄漏与 namelen TOCTOU；
//   - msg_control：经本地 host_control 承接，完成 SCM_RIGHTS 宿主 fd -> guest fd 翻译后再拷回
//     guest，彻底杜绝多线程 guest 观察或篡改宿主机 fd（如劫持 g_root_fd）。
struct RecvmsgBounce {
    struct sockaddr* guest_name = nullptr;
    socklen_t guest_name_cap = 0;
    struct sockaddr_storage host_name{};
    void* guest_control = nullptr;
    size_t guest_control_cap = 0;
    std::vector<char> host_control;

    void prepare(struct msghdr& hmsg, bool has_name) {
        guest_name = static_cast<struct sockaddr*>(hmsg.msg_name);
        guest_name_cap = hmsg.msg_namelen;
        if((guest_name != nullptr && is_chroot_anchored()) || (has_name && guest_name_cap == 0)) {
            hmsg.msg_name = &host_name;
            hmsg.msg_namelen = sizeof(host_name);
        }
        if(hmsg.msg_control != nullptr && hmsg.msg_controllen > 0) {
            guest_control = hmsg.msg_control;
            guest_control_cap = std::min<size_t>(hmsg.msg_controllen, MAX_CMSG_LEN);
            host_control.resize(guest_control_cap);
            hmsg.msg_control = host_control.data();
            hmsg.msg_controllen = guest_control_cap;
        }
    }
};

// recvmsg 收完后的 msghdr 写回（do_recvmsg / do_recvmmsg 共用）。
static void recvmsg_writeback(PosixSyscall* self, struct msghdr* gmsg, struct msghdr* hmsg,
                              const RecvmsgBounce& bounce, int flags) {
    if(hmsg->msg_name != bounce.guest_name) {
        copy_sockaddr_to_guest(bounce.guest_name, &gmsg->msg_namelen, bounce.guest_name_cap,
                               static_cast<struct sockaddr_storage*>(hmsg->msg_name),
                               hmsg->msg_namelen);
    } else {
        gmsg->msg_namelen = hmsg->msg_namelen;
    }
    // SCM_RIGHTS: 在本地 host_control 上完成 host fd -> guest fd 翻译后再拷回 guest。
    if(bounce.guest_control != nullptr && hmsg->msg_controllen > 0) {
        size_t clen = std::min<size_t>(hmsg->msg_controllen, bounce.guest_control_cap);
        hmsg->msg_controllen = clen;
        const char* end = bounce.host_control.data() + clen;
        for(struct cmsghdr* cmsg = CMSG_FIRSTHDR(hmsg); cmsg; cmsg = CMSG_NXTHDR(hmsg, cmsg)) {
            if(cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
               cmsg->cmsg_len < CMSG_LEN(0)) {
                continue;
            }
            size_t avail = std::min<size_t>(
                cmsg->cmsg_len, static_cast<size_t>(end - reinterpret_cast<const char*>(cmsg)));
            if(avail < CMSG_LEN(0)) continue;
            int* fds = reinterpret_cast<int*>(CMSG_DATA(cmsg));
            int nfds = static_cast<int>((avail - CMSG_LEN(0)) / sizeof(int));
            for(int i = 0; i < nfds; ++i) {
                int host_fd = fds[i];
                std::string p;
                bool has_path = read_fd_path(host_fd, p);
                bool is_fs_path = has_path && !p.empty() && p[0] == '/';
                // 匿名内核对象（pipe:[...]、socket:[...]、anon_inode:[...]）不对应宿主文件系统路径，
                // 不标 external_（避免 chroot 内自传管道/socket 被误拒）；反查失败按 fail-closed 标 external_。
                bool ext = is_chroot_anchored() && (!has_path || (is_fs_path && !path_in_root(p)));
                std::string gpath;
                if(!ext && is_fs_path && !fd_is_unlinked_path(host_fd, p)) {
                    gpath = guest_view(p);
                }
                auto handle = std::make_shared<HostFd>(host_fd, std::move(gpath), ext);
                // execve 按 VM fd 表的 cloexec 位关 fd，宿主侧 O_CLOEXEC 永不触发，
                // MSG_CMSG_CLOEXEC 必须落到位上
                if(flags & MSG_CMSG_CLOEXEC) {
                    handle->cloexec = true;
                }
                int new_guest = self->ps->fds_emplace(handle);
                fds[i] = new_guest;
            }
        }
        memcpy(bounce.guest_control, bounce.host_control.data(), clen);
    }
    gmsg->msg_flags = hmsg->msg_flags;
    gmsg->msg_controllen = hmsg->msg_controllen;
}

int64_t PosixSyscall::do_recvmsg(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    struct msghdr* gmsg = static_cast<struct msghdr*>(
        v->mmu_w(v->r(2), sizeof(struct msghdr)));
    if(gmsg == nullptr) {
        return -EFAULT;
    }
    struct msghdr hmsg;
    std::vector<iovec> hiov;
    int64_t err;
    bool has_name = false;
    if(!translate_msghdr(v, gmsg, &hmsg, hiov, /*writable=*/true, &err, &has_name)) {
        return err;
    }
    RecvmsgBounce bounce;
    bounce.prepare(hmsg, has_name);
    int flags = arg_s32(v->r(3));
    ssize_t rc = ::recvmsg(h->host_fd(), &hmsg, flags);
    if(rc < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }
    recvmsg_writeback(this, gmsg, &hmsg, bounce, flags);
    return rc;
}

// mmsg 分块粒度：每块翻译 N 条 guest mmsghdr 成 host 侧数组后调一次宿主
// ::recvmmsg/::sendmmsg。不一次翻满 vlen：稀疏批次（只到一两个包）时全量
// 翻译是纯浪费；16 与 curl 的 MMSG_NUM 对齐。
static constexpr unsigned MMSG_CHUNK = 16;

int64_t PosixSyscall::do_recvmmsg(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    unsigned vlen = arg_u32(v->r(3));
    int flags = arg_s32(v->r(4));
    if(vlen > 1024) {   // UIO_MAXIOV：同内核静默钳位，不报错
        vlen = 1024;
    }
    if(vlen == 0) {
        return 0;
    }
    struct mmsghdr* gvec = static_cast<struct mmsghdr*>(
        v->mmu_w(v->r(2), sizeof(struct mmsghdr) * vlen));
    if(gvec == nullptr) {
        return -EFAULT;
    }
    // mmu_w：内核会把剩余时间写回该指针（musl 直传调用者的 timespec）
    struct timespec* gts = static_cast<struct timespec*>(
        v->mmu_w(v->r(5), sizeof(struct timespec)));
    if(v->r(5) != 0 && gts == nullptr) {
        return -EFAULT;
    }
    // timeout 直传内核（整批 deadline，跨条生效；等待/MSG_WAITFORONE 语义随内核）。
    // 带 timeout 时不分块：分块会让每块各享全额 deadline，总等待被放大。
    const unsigned chunk = (gts != nullptr) ? vlen : MMSG_CHUNK;
    unsigned got = 0;
    for(unsigned base = 0; base < vlen; base += chunk) {
        const unsigned want = std::min(chunk, vlen - base);
        std::vector<struct mmsghdr> hvec(want);
        std::vector<std::vector<iovec>> hiov(want);
        std::vector<RecvmsgBounce> bounces(want);
        unsigned cnt = 0;
        int64_t terr = 0;
        for(unsigned j = 0; j < want; ++j) {
            bool has_name = false;
            if(!translate_msghdr(v, &gvec[base + j].msg_hdr, &hvec[cnt].msg_hdr,
                                 hiov[cnt], /*writable=*/true, &terr, &has_name)) {
                break;
            }
            bounces[cnt].prepare(hvec[cnt].msg_hdr, has_name);
            ++cnt;
        }
        // 块首条目就翻译失败：一条未收返回错误；已收若干条则按内核语义返回条数
        if(cnt == 0) {
            if(got > 0) {
                break;
            }
            return terr;
        }
        // WAITFORONE 的内核语义是整次调用收到首条后全部非阻塞；块内由内核自己
        // 处理，跨块由 VM 补 MSG_DONTWAIT 保持
        int cflags = flags;
        if(got > 0 && (cflags & MSG_WAITFORONE)) {
            cflags |= MSG_DONTWAIT;
        }
        int n = ::recvmmsg(h->host_fd(), hvec.data(), cnt, cflags, gts);
        if(n < 0) {
            if(got > 0) {
                break;
            }
            return (errno == EINTR) ? SYSCALL_RESTART : -errno;
        }
        for(int j = 0; j < n; ++j) {
            gvec[base + j].msg_len = hvec[j].msg_len;
            recvmsg_writeback(this, &gvec[base + j].msg_hdr, &hvec[j].msg_hdr,
                              bounces[j], cflags);
        }
        got += n;
        if(cnt < want || static_cast<unsigned>(n) < cnt) {
            break;   // 块内有条目翻译失败，或队列已排空/超时
        }
    }
    return static_cast<int64_t>(got);
}

int64_t PosixSyscall::do_sendmmsg(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    unsigned vlen = arg_u32(v->r(3));
    int flags = arg_s32(v->r(4));
    if(vlen > 1024) {   // UIO_MAXIOV：同内核静默钳位，不报错
        vlen = 1024;
    }
    if(vlen == 0) {
        return 0;
    }
    struct mmsghdr* gvec = static_cast<struct mmsghdr*>(
        v->mmu_w(v->r(2), sizeof(struct mmsghdr) * vlen));
    if(gvec == nullptr) {
        return -EFAULT;
    }
    unsigned sent = 0;
    for(unsigned base = 0; base < vlen; base += MMSG_CHUNK) {
        const unsigned want = std::min(MMSG_CHUNK, vlen - base);
        std::vector<struct mmsghdr> hvec(want);
        std::vector<std::vector<iovec>> hiov(want);
        // sockaddr/cmsg 的改写产物（含锚定 fd）随本块作用域存活至 ::sendmmsg 返回
        std::vector<HostSockaddr> haddr(want);
        std::vector<std::vector<char>> cmsg_buf(want);
        std::vector<std::shared_ptr<Fd>> pinned_fds;
        unsigned cnt = 0;
        int64_t terr = 0;
        for(unsigned j = 0; j < want; ++j) {
            struct msghdr* hm = &hvec[cnt].msg_hdr;
            if(!translate_msghdr(v, &gvec[base + j].msg_hdr, hm, hiov[cnt],
                                 /*writable=*/false, &terr)) {
                break;
            }
            if(hm->msg_name != nullptr && hm->msg_namelen > 0) {
                int rc = resolve_sockaddr(this, static_cast<const struct sockaddr*>(hm->msg_name),
                                          hm->msg_namelen, /*for_bind=*/false, haddr[cnt]);
                if(rc < 0) {
                    terr = rc;
                    break;
                }
                hm->msg_name = const_cast<struct sockaddr*>(haddr[cnt].ptr);
                hm->msg_namelen = haddr[cnt].len;
            }
            if(int rc = translate_send_cmsg(this, *hm, cmsg_buf[cnt], pinned_fds); rc < 0) {
                terr = rc;
                break;
            }
            ++cnt;
        }
        // 块首条目就失败：一条未发返回错误；已发若干条则按内核语义返回条数
        if(cnt == 0) {
            if(sent > 0) {
                break;
            }
            return terr;
        }
        int n = ::sendmmsg(h->host_fd(), hvec.data(), cnt, flags);
        if(n < 0) {
            if(sent > 0) {
                break;
            }
            return (errno == EINTR) ? SYSCALL_RESTART : -errno;
        }
        for(int j = 0; j < n; ++j) {
            gvec[base + j].msg_len = hvec[j].msg_len;
        }
        sent += n;
        if(cnt < want || static_cast<unsigned>(n) < cnt) {
            break;   // 块内有条目失败，或内核没送满整块（队满/EAGAIN）
        }
    }
    return static_cast<int64_t>(sent);
}

// ===========================================================================
// setsockopt / getsockopt —— optval；getsockopt 的 optlen 是 in-out
// ===========================================================================

int64_t PosixSyscall::do_setsockopt(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    int level   = arg_s32(v->r(2));
    int optname = arg_s32(v->r(3));
    socklen_t optlen = (socklen_t)arg_u32(v->r(5));
    const void* optval = v->mmu(v->r(4), optlen);
    if(optval == nullptr && optlen > 0) {
        return -EFAULT;
    }
    if(::setsockopt(h->host_fd(), level, optname, optval, optlen) < 0) {
        return -errno;
    }
    return 0;
}

int64_t PosixSyscall::do_getsockopt(vm* v) {
    int guest_fd = arg_s32(v->r(1));
    auto h = ps->find_fd(guest_fd);
    if(!h) {
        return -EBADF;
    }
    int level   = arg_s32(v->r(2));
    int optname = arg_s32(v->r(3));

    socklen_t* optlen = static_cast<socklen_t*>(v->mmu_w(v->r(5), sizeof(socklen_t)));
    if(optlen == nullptr) {
        return -EFAULT;
    }
    socklen_t curlen = *optlen;
    void* optval = nullptr;
    if(curlen > 0) {
        optval = v->mmu_w(v->r(4), curlen);
        if(optval == nullptr) {
            return -EFAULT;
        }
    }
    if(::getsockopt(h->host_fd(), level, optname, optval, optlen) < 0) {
        return -errno;
    }
    // optlen 已被 host 写回（实际选项值长度）。
    return 0;
}

// ===========================================================================
// getsockname / getpeername —— addr + in-out addrlen（同 accept4 模式）
// ===========================================================================

// getsockname / getpeername：addr 缓冲区按入参 *addrlen 容量映射（而非固定
// sizeof(struct sockaddr)=16B）。否则 AF_UNIX（sockaddr_un=110B）等大地址族会让
// host 内核按 *addrlen 写越界。模式同 do_accept4。
static inline int64_t do_sockname_common(vm* v, int host_fd,
        int (*host_call)(int, struct sockaddr*, socklen_t*)) {
    GuestSockaddrOut out;
    if(int rc = out.init(v, v->r(2), v->r(3), /*require_addr=*/true); rc < 0) {
        return rc;
    }
    if(host_call(host_fd, out.ptr(), out.len_ptr()) < 0) {
        return -errno;
    }
    out.finish();
    return 0;
}

int64_t PosixSyscall::do_getsockname(vm* v) {
    auto h = ps->find_fd(arg_s32(v->r(1)));
    if(!h) {
        return -EBADF;
    }
    return do_sockname_common(v, h->host_fd(), ::getsockname);
}

int64_t PosixSyscall::do_getpeername(vm* v) {
    auto h = ps->find_fd(arg_s32(v->r(1)));
    if(!h) {
        return -EBADF;
    }
    return do_sockname_common(v, h->host_fd(), ::getpeername);
}

// ===========================================================================
// epoll
// ===========================================================================

int64_t PosixSyscall::do_epoll_create1(vm* v) {
    int flags = arg_s32(v->r(1));
    int host_fd = ::epoll_create1(flags);
    if(host_fd < 0) {
        return -errno;
    }
    auto handle = std::make_shared<HostFd>(host_fd);
    // EPOLL_CLOEXEC == O_CLOEXEC；host 已处理，VM 登记 cloexec 属性。
    if(flags & EPOLL_CLOEXEC) {
        handle->cloexec = true;
    }
    return ps->fds_emplace(handle);
}

int64_t PosixSyscall::do_epoll_ctl(vm* v) {
    int epfd = arg_s32(v->r(1));
    auto ep_h = ps->find_fd(epfd);
    if(!ep_h) {
        return -EBADF;
    }
    int op = arg_s32(v->r(2));
    int target_guest = arg_s32(v->r(3));
    auto tg_h = ps->find_fd(target_guest);
    if(op != EPOLL_CTL_DEL && !tg_h) {
        return -EBADF;
    }

    // 读 guest 的 16B 非紧凑 epoll_event，转成 host 12B 紧凑。
    bpf::epoll_event* gev = static_cast<bpf::epoll_event*>(
        v->mmu(v->r(4), sizeof(bpf::epoll_event)));
    if(gev == nullptr) {
        return -EFAULT;
    }
    epoll_event hev;
    hev.events = gev->events;
    // bpf::epoll_data_t 与 host epoll_data_t 是不同类型（分属 bpf:: 与全局命名空间），
    // 但都是 8B opaque union、布局一致。按 u64 整体搬运，不解析 data 语义。
    hev.data.u64 = gev->data.u64;

    int target_host = tg_h ? tg_h->host_fd() : -1;
    if(::epoll_ctl(ep_h->host_fd(), op, target_host,
                   reinterpret_cast<struct epoll_event*>(&hev)) < 0) {
        return -errno;
    }
    return 0;
}

int64_t PosixSyscall::do_epoll_pwait(vm* v) {
    int epfd = arg_s32(v->r(1));
    auto h = ps->find_fd(epfd);
    if(!h) {
        return -EBADF;
    }
    int maxev = arg_s32(v->r(3));
    int timeout = arg_s32(v->r(4));
    if(maxev <= 0) {
        return -EINVAL;
    }

    // sigset 可空（epoll_wait 经 epoll_pwait(...,NULL) 调来）。sigsetsize（第 6 参，走
    // r0）host epoll_pwait 不需要 VM 显式传，host 内核按自身 _NSIG 处理，忽略。
    const sigset_t* sigs = nullptr;
    if(v->r(5) != 0) {
        sigs = static_cast<const sigset_t*>(v->mmu(v->r(5), sizeof(sigset_t)));
        if(sigs == nullptr) {
            return -EFAULT;
        }
    }

    std::vector<epoll_event> hev(maxev);
    // h 是 find_fd 拷贝出的 shared_ptr<Fd>，::epoll_pwait 阻塞期间持有者不释放，
    // 与并发 dup/open/close 不冲突（fds COW 快照语义）。
    int n = ::epoll_pwait(h->host_fd(), reinterpret_cast<struct epoll_event*>(hev.data()),
                          maxev, timeout, sigs);
    if(n < 0) {
        return (errno == EINTR) ? SYSCALL_RESTART : -errno;
    }

    bpf::epoll_event* gev = static_cast<bpf::epoll_event*>(
        v->mmu_w(v->r(2), sizeof(bpf::epoll_event) * (size_t)maxev));
    if(gev == nullptr) {
        return -EFAULT;
    }
    for(int i = 0; i < n; ++i) {
        gev[i].events = hev[i].events;
        // 同 do_epoll_ctl：data 按 u64 整体搬运。
        gev[i].data.u64 = hev[i].data.u64;
        // _pad 字段保持为 0（mmu_w 的内存不保证已清零；显式写更安全）
        gev[i]._pad   = 0;
    }
    return n;
}
