//
// openat2.cpp — BPF_SYS_OPENAT2 实现（含 /proc、/dev 虚拟层 RESOLVE_* 语义模拟）。
//
// 常规宿主路径经 open_host_raw 直通宿主 openat2（chroot 下由 root_fd() 锚定），保留全部
// resolve 标志语义；触及虚拟 /proc 或 /dev 的路径交 Openat2Ctx::open_virtual 逐段解析，
// 并在离开虚拟层回到 "/" 时移交宿主 openat2。
//

#include "posix_internal.h"
#include "root_fs.h"

// 解析并校验 openat2(2) 的 open_how 参数，对齐内核 ABI 契约；同时输出 needs_mode。
static int read_open_how(vm* v, uint64_t addr, uint64_t size, root_open_how& how, bool& needs_mode) {
    if(size < sizeof(root_open_how)) return -EINVAL;
    if(size > 4096) return -E2BIG;
    void* p = v->mmu(addr, size);
    if(p == nullptr) return -EFAULT;
    memcpy(&how, p, sizeof(how));
    auto* bytes = static_cast<const unsigned char*>(p);
    for(size_t i = sizeof(how); i < size; i++) {
        if(bytes[i] != 0) return -E2BIG;
    }
    constexpr uint64_t VALID_OPEN_FLAGS =
        03ULL | BPF_O_CREAT | BPF_O_EXCL | BPF_O_NOCTTY | BPF_O_TRUNC | BPF_O_APPEND |
        BPF_O_NONBLOCK | BPF_O_DSYNC | BPF_O_ASYNC | BPF_O_DIRECT | BPF_O_LARGEFILE |
        BPF_O_DIRECTORY | BPF_O_NOFOLLOW | BPF_O_NOATIME | BPF_O_CLOEXEC | BPF_O_SYNC |
        BPF_O_PATH | BPF_O_TMPFILE;
    if((how.flags & ~VALID_OPEN_FLAGS) != 0) return -EINVAL;
    if((how.flags & BPF_O_PATH) &&
       (how.flags & ~(uint64_t)(BPF_O_PATH | BPF_O_DIRECTORY | BPF_O_NOFOLLOW | BPF_O_CLOEXEC))) {
        return -EINVAL;
    }
    constexpr uint64_t TMPFILE_BIT = BPF_O_TMPFILE & ~BPF_O_DIRECTORY;
    bool is_tmpfile = (how.flags & TMPFILE_BIT) != 0;
    if(is_tmpfile) {
        uint64_t acc = how.flags & 03ULL;
        if(!(how.flags & BPF_O_DIRECTORY) || (how.flags & BPF_O_CREAT) ||
           (acc != BPF_O_WRONLY && acc != BPF_O_RDWR)) {
            return -EINVAL;
        }
    }
    needs_mode = (how.flags & BPF_O_CREAT) || is_tmpfile;
    if(!needs_mode && how.mode != 0) return -EINVAL;
    if(needs_mode && (how.mode & ~07777ULL) != 0) return -EINVAL;
    constexpr uint64_t RESOLVE_VALID = RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS |
                                       RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH |
                                       RESOLVE_IN_ROOT | RESOLVE_CACHED;
    if((how.resolve & ~RESOLVE_VALID) != 0 ||
       ((how.resolve & RESOLVE_BENEATH) && (how.resolve & RESOLVE_IN_ROOT))) {
        return -EINVAL;
    }
    return 0;
}

// 反查宿主 fd 的规范 guest 路径（符号链接已展开；已删除目标留空避免 fchdir 误用）。
static std::string fd_guest_path(int fd, std::string fallback) {
    std::string p;
    if(!read_fd_path(fd, p)) return fallback;
    if(fd_is_unlinked_path(fd, p)) return {};
    return guest_view(p);
}

// 剥除前导 '/' 转为相对路径（全 '/' 返回 "."；空串原样返回 ""），供 RESOLVE_BENEATH 锚定根 fd 用。
static const char* strip_leading_slashes(const char* p) {
    if(*p == '/') {
        while(*p == '/') ++p;
        if(!*p) return ".";
    }
    return p;
}

// 统一宿主 openat2 出口：dirfd >= 0 直接用该 fd；否则 chroot 下锚定 root_fd()，
// 非 chroot 下在受限模式开 "/" 作根 fd，其余直走 AT_FDCWD。
static int open_host_raw(int dirfd, const std::string& path,
                         uint64_t host_flags, uint64_t host_mode, uint64_t resolve) {
    if(dirfd >= 0) {
        root_open_how h = {host_flags, host_mode, resolve};
        return sys_openat2(dirfd, path.c_str(), &h);
    }
    const char* p = (resolve & RESOLVE_BENEATH) ? strip_leading_slashes(path.c_str()) : path.c_str();
    if(is_chroot_anchored()) {
        uint64_t r = (resolve & RESOLVE_BENEATH) ? resolve : (resolve | RESOLVE_IN_ROOT);
        root_open_how h = {host_flags, host_mode, r};
        return sys_openat2(root_fd(), p, &h);
    }
    if(!(resolve & (RESOLVE_IN_ROOT | RESOLVE_BENEATH))) {
        root_open_how h = {host_flags, host_mode, resolve};
        return sys_openat2(AT_FDCWD, path.c_str(), &h);
    }
    ScopedFd tmp_root(::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
    if(!tmp_root) return -1;
    root_open_how h = {host_flags, host_mode, resolve};
    return sys_openat2(tmp_root.get(), p, &h);
}

static int virtual_mount_id(const std::string& p) {
    if(is_proc(p)) return 1;
    if(is_dev(p)) return 2;
    return 0;
}

static std::string pop_path_component(const std::string& p) {
    size_t sl = p.rfind('/');
    return (sl == 0 || sl == std::string::npos) ? "/" : p.substr(0, sl);
}

static bool is_dot_only(std::string_view p) {
    if(p.empty() || p[0] == '/') return false;
    size_t pos = 0;
    while(pos < p.size()) {
        size_t next = p.find('/', pos);
        std::string_view seg = (next == std::string_view::npos) ? p.substr(pos) : p.substr(pos, next - pos);
        if(!seg.empty() && seg != ".") return false;
        if(next == std::string_view::npos) break;
        pos = next + 1;
    }
    return true;
}

// 判定以 base 为起点按原始段解析 p 时是否会经过 /proc 或 /dev。
static bool touches_virtual(const std::string& base, std::string_view p, bool confined) {
    if(p.empty()) return false;
    std::string cur = (!confined && p[0] == '/') ? std::string("/") : base;
    if(cur.size() > 1 && cur.back() == '/') cur.pop_back();
    if(is_proc(cur) || is_dev(cur)) return true;
    size_t pos = 0;
    while(pos < p.size()) {
        size_t next = p.find('/', pos);
        std::string_view seg = (next == std::string_view::npos) ? p.substr(pos) : p.substr(pos, next - pos);
        if(seg == "..") {
            if(cur != "/") cur = pop_path_component(cur);
        } else if(!seg.empty() && seg != ".") {
            if(cur != "/") cur.push_back('/');
            cur.append(seg);
            if(is_proc(cur) || is_dev(cur)) return true;
        }
        if(next == std::string_view::npos) break;
        pos = next + 1;
    }
    return false;
}

// 封装单次 openat2 调用的不变上下文，避免虚拟路径递归与辅助函数间透传大量参数。
struct Openat2Ctx {
    PosixSyscall* self;
    root_open_how how;
    uint64_t host_flags;
    uint64_t host_mode;

    bool confined() const { return (how.resolve & (RESOLVE_IN_ROOT | RESOLVE_BENEATH)) != 0; }

    // 统一宿主打开与包装出口（仅当 read_fd_path 失败且非受限解析时按需回退 guest_abs_path）。
    int64_t open_host(int dirfd, const std::string& p, int guest_dirfd,
                      uint64_t resolve_override) const {
        int fd = open_host_raw(dirfd, p, host_flags, host_mode, resolve_override);
        if(fd < 0) return -errno;
        std::string raw, gpath;
        if(read_fd_path(fd, raw)) {
            gpath = fd_is_unlinked_path(fd, raw) ? std::string() : guest_view(raw);
        } else if(!confined()) {
            gpath = self->guest_abs_path(p, guest_dirfd);
        }
        auto h = std::make_shared<HostFd>(fd, std::move(gpath));
        if(how.flags & BPF_O_CLOEXEC) h->cloexec = true;
        return self->ps->fds_emplace(std::move(h));
    }

    int64_t open_host(int dirfd, const std::string& p, int guest_dirfd = AT_FDCWD) const {
        return open_host(dirfd, p, guest_dirfd, how.resolve);
    }

    int verify_dir_step(std::string& cur, int start_mnt) const {
        if(cur == "/") return 0;
        if(is_proc(cur) || is_dev(cur)) {
            struct statx stx;
            int sret = ResolvePath(self, cur)->statx(&stx, STATX_TYPE, 0);
            if(sret < 0) return sret;
            return S_ISDIR(stx.stx_mode) ? 0 : -ENOTDIR;
        }
        ScopedFd dfd(open_host_raw(-1, cur, O_PATH | O_DIRECTORY | O_CLOEXEC, 0, how.resolve));
        if(!dfd) return -errno;
        std::string next_cur = fd_guest_path(dfd.get(), cur);
        if(next_cur.empty()) return -ENOENT;
        cur = std::move(next_cur);
        if((how.resolve & RESOLVE_NO_XDEV) && virtual_mount_id(cur) != start_mnt) {
            return -EXDEV;
        }
        return 0;
    }

    int64_t open_target(const std::string& cur, bool force_dir) const {
        if(!is_proc(cur) && !is_dev(cur)) {
            std::string target = (force_dir && cur != "/") ? (cur + "/") : cur;
            return open_host(-1, target);
        }
        auto path_obj = ResolvePath(self, cur);
        if(force_dir || (how.flags & BPF_O_DIRECTORY)) {
            auto nk = path_obj->inspect_virtual();
            bool is_link = (nk == Path::NodeKind::Symlink || nk == Path::NodeKind::MagicLink);
            if(is_link && !force_dir && (how.flags & BPF_O_NOFOLLOW)) {
                // 末段带 O_NOFOLLOW 且无尾斜杠/.：O_PATH|O_NOFOLLOW|O_DIRECTORY 对符号链接报 ENOTDIR，
                // 其余交给 open() 报 ELOOP（虚拟符号链接不提供独立 O_PATH 符号链接 fd）。
                if(how.flags & BPF_O_PATH) return -ENOTDIR;
            } else if(nk == Path::NodeKind::Missing) {
                return -ENOENT;
            } else if(!is_link && nk != Path::NodeKind::Dir) {
                return -ENOTDIR;
            } else if(is_link) {
                struct statx stx;
                int sret = path_obj->statx(&stx, STATX_TYPE, 0);
                if(sret < 0) return sret;
                if(!S_ISDIR(stx.stx_mode)) return -ENOTDIR;
            }
        }
        unsigned vflags = (unsigned)how.flags;
        if(force_dir) vflags &= ~BPF_O_NOFOLLOW;
        auto handle = path_obj->open((int)vflags, (mode_t)host_mode);
        if(!handle) return -errno;
        if(how.flags & BPF_O_CLOEXEC) handle->cloexec = true;
        return self->ps->fds_emplace(std::move(handle));
    }

    int64_t follow_link(const std::string& norm_base, const std::string& cur,
                        const std::string& rem, bool is_last, bool force_dir,
                        Path::NodeKind nk, const std::string& target,
                        int start_mnt, int link_depth) const {
        if(how.resolve & RESOLVE_NO_SYMLINKS) return -ELOOP;
        if(nk == Path::NodeKind::MagicLink) {
            if(how.resolve & RESOLVE_NO_MAGICLINKS) return -ELOOP;
            if(confined()) return -EXDEV;
            if((how.resolve & RESOLVE_NO_XDEV) &&
               (target.empty() || virtual_mount_id(target) != start_mnt)) {
                return -EXDEV;
            }
            if(is_last) return open_target(cur, force_dir);
            if(rem.find_first_not_of('/') == std::string::npos) return open_target(cur, true);
            struct statx stx;
            if(int sret = ResolvePath(self, cur)->statx(&stx, STATX_TYPE | STATX_NLINK, 0); sret < 0) {
                return sret;
            }
            if(!S_ISDIR(stx.stx_mode)) return -ENOTDIR;
            if(stx.stx_nlink == 0) return -ENOENT;
            if(target.empty()) return -ENOENT;
            if(target[0] != '/') return -ENOTDIR;
            std::string exp = (target == "/") ? ("/" + rem) : (target + "/" + rem);
            if(touches_virtual("/", exp, false)) {
                return open_virtual("/", exp, start_mnt, link_depth + 1);
            }
            return open_host(-1, exp);
        }
        // 普通虚拟符号链接（/proc/self、/proc/thread-self、/dev/fd、/dev/std* 等）
        if(target.empty()) return -ENOENT;
        std::string tail = is_last ? (force_dir ? "/" : "") : ("/" + rem);
        std::string next_raw;
        if(target[0] == '/') {
            if(how.resolve & RESOLVE_BENEATH) return -EXDEV;
            next_raw = target + tail;
        } else {
            std::string parent = pop_path_component(cur);
            if(confined()) {
                // confined 下 cur 始终从 norm_base 向下步进，parent 必为 norm_base 或其后代。
                std::string rel_p = (parent == norm_base)
                    ? std::string()
                    : parent.substr(norm_base == "/" ? 1 : norm_base.size() + 1);
                next_raw = (rel_p.empty() ? target : (rel_p + "/" + target)) + tail;
            } else {
                next_raw = ((parent == "/") ? ("/" + target) : (parent + "/" + target)) + tail;
            }
        }
        return open_virtual(confined() ? norm_base : std::string("/"), next_raw, start_mnt, link_depth + 1);
    }

    int64_t open_virtual(const std::string& base, const std::string& raw,
                         int start_mnt, int link_depth) const {
        if(link_depth > 40) return -ELOOP;
        if((how.resolve & RESOLVE_BENEATH) && !raw.empty() && raw[0] == '/') return -EXDEV;

        std::string norm_base = base;
        while(norm_base.size() > 1 && norm_base.back() == '/') norm_base.pop_back();
        std::string cur = (!confined() && !raw.empty() && raw[0] == '/') ? std::string("/") : norm_base;
        bool force_dir = (!raw.empty() && raw.back() == '/');
        size_t pos = 0;
        while(pos < raw.size()) {
            size_t next = raw.find('/', pos);
            std::string seg = (next == std::string::npos) ? raw.substr(pos) : raw.substr(pos, next - pos);
            bool is_last = (next == std::string::npos);
            if(seg == ".") {
                if(int rc = verify_dir_step(cur, start_mnt); rc < 0) return rc;
                if(is_last) force_dir = true;
            } else if(seg == "..") {
                if(int rc = verify_dir_step(cur, start_mnt); rc < 0) return rc;
                if(how.resolve & RESOLVE_BENEATH) {
                    if(cur == norm_base) return -EXDEV;
                    cur = pop_path_component(cur);
                } else if(how.resolve & RESOLVE_IN_ROOT) {
                    if(cur != norm_base) cur = pop_path_component(cur);
                } else if(cur != "/") {
                    cur = pop_path_component(cur);
                }
                if((how.resolve & RESOLVE_NO_XDEV) && virtual_mount_id(cur) != start_mnt) {
                    return -EXDEV;
                }
                // 退回 "/" 且剩余后缀不再进虚拟层：立即移交未折叠原始后缀给宿主 openat2。
                if(cur == "/" && !is_last) {
                    std::string rem = raw.substr(next + 1);
                    if(!rem.empty() && !touches_virtual("/", rem, confined())) {
                        std::string target = (rem[0] == '/') ? rem : ("/" + rem);
                        return open_host(-1, target);
                    }
                }
            } else if(!seg.empty()) {
                cur = (cur == "/") ? ("/" + seg) : (cur + "/" + seg);
                if((how.resolve & RESOLVE_NO_XDEV) && virtual_mount_id(cur) != start_mnt) {
                    return -EXDEV;
                }
                if(is_proc(cur) || is_dev(cur)) {
                    std::string target;
                    auto nk = ResolvePath(self, cur)->inspect_virtual(&target);
                    if(nk == Path::NodeKind::Symlink || nk == Path::NodeKind::MagicLink) {
                        if(!(is_last && !force_dir && (how.flags & BPF_O_NOFOLLOW))) {
                            std::string rem = is_last ? std::string() : raw.substr(next + 1);
                            return follow_link(norm_base, cur, rem, is_last, force_dir,
                                               nk, target, start_mnt, link_depth);
                        }
                    } else if(!is_last) {
                        if(nk == Path::NodeKind::Missing) return -ENOENT;
                        if(nk != Path::NodeKind::Dir) return -ENOTDIR;
                    }
                }
            }
            if(is_last) break;
            pos = next + 1;
        }
        return open_target(cur, force_dir);
    }
};

int64_t PosixSyscall::do_openat2(vm* v) {
    int dirfd = arg_s32(v->r(1));
    root_open_how how;
    bool needs_mode = false;
    if(int rc = read_open_how(v, v->r(3), v->r(4), how, needs_mode); rc < 0) return rc;

    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) return -EFAULT;
    if(path.empty()) return -ENOENT;

    Openat2Ctx ctx{
        this,
        how,
        (uint64_t)(unsigned)guest_open_flags((unsigned)how.flags),
        needs_mode ? (how.mode & ~static_cast<uint64_t>(ps->umask)) : 0,
    };
    bool anchored = is_chroot_anchored();
    bool dir_confined = ctx.confined();
    bool uses_dir = dir_confined || path[0] != '/';
    auto dirh = (uses_dir && dirfd != AT_FDCWD) ? ps->find_fd(dirfd) : nullptr;
    if(uses_dir && dirfd != AT_FDCWD && !dirh) return -EBADF;

    // 统一解析起点目录 (start_fd, base)：仅打开 cwd 一次并同时校验 dirfd 类型与 --root 边界。
    ScopedFd owned_dir;
    int start_fd = -1;
    std::string base = current_cwd();
    if(uses_dir) {
        if(dirh) {
            struct statx stx;
            if(int sret = dirh->fstatx(&stx, STATX_TYPE | STATX_NLINK, 0); sret < 0) {
                return sret;
            }
            if(!S_ISDIR(stx.stx_mode)) return -ENOTDIR;
            start_fd = dirh->host_fd();
            std::string raw_p;
            bool has_raw = (start_fd >= 0) && read_fd_path(start_fd, raw_p);
            if(start_fd >= 0) {
                if(anchored && (!has_raw || !path_in_root(raw_p))) return -EACCES;
                if(!dir_confined && stx.stx_nlink == 0) {
                    if(is_dot_only(path)) {
                        uint64_t r = anchored ? (how.resolve | RESOLVE_BENEATH) : how.resolve;
                        return ctx.open_host(start_fd, path, dirfd, r);
                    }
                    return -ENOENT;
                }
            }
            if(has_raw) {
                base = (stx.stx_nlink == 0 && raw_p.ends_with(" (deleted)"))
                    ? std::string() : guest_view(raw_p);
            } else {
                base = dirh->path;
            }
        } else if(!is_proc(base) && !is_dev(base)) {
            owned_dir.reset(anchored ? open_in_root(base.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC, 0)
                                     : ::open(base.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
            if(!owned_dir) return -errno;
            start_fd = owned_dir.get();
            base = fd_guest_path(start_fd, base);
        }
    }

    if(dir_confined) {
        if(start_fd >= 0 && !(base == "/" && touches_virtual(base, path, true))) {
            return ctx.open_host(start_fd, path, dirfd);
        }
        return ctx.open_virtual(base, path, virtual_mount_id(base), 0);
    }

    if(path[0] != '/' && base.empty()) return -ENOENT;
    if(touches_virtual(base, path, false)) {
        int start_mnt = virtual_mount_id((path[0] == '/') ? std::string("/") : base);
        return ctx.open_virtual(base, path, start_mnt, 0);
    }

    // 常规宿主路径：传未词法折叠的原始路径给内核，避免 <symlink>/.. 绕过 RESOLVE_*。
    // 注：chroot 下内核不支持同时以 dirfd 为起点并以祖先 root_fd 钳制，故拼接规范路径重走
    // root_fd（若祖先目录无搜索权限或含子挂载点且带 RESOLVE_NO_XDEV，属用户态 chroot 固有限制）。
    if(anchored) {
        std::string raw_in_root = (path[0] == '/')
            ? path
            : ((base == "/" ? std::string() : base) + "/" + path);
        return ctx.open_host(-1, raw_in_root);
    }
    int hdir = (path[0] == '/') ? -1 : start_fd;
    return ctx.open_host(hdir, path, dirfd);
}
