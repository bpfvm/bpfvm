#include "posix_internal.h"
#include "root_fs.h"

// 从 guest 地址空间读出一个 NUL 结尾字符串（最多 max_len 字节）。
bool PosixSyscall::read_c_string(vm* v, uint64_t addr, std::string& out, size_t max_len) {
    out.clear();
    if(addr == 0) {
        return false;
    }
    for(size_t i = 0; i < max_len; i++) {
        void* p = v->mmu(addr + i);
        if(p == nullptr) {
            return false;
        }
        char c = *(char*)p;
        if(c == '\0') {
            return true;
        }
        out.push_back(c);
    }
    return false;
}

// 读出一个 guest 字符串数组（argv/envp 风格：连续 uint64 指针，以 NULL 结尾）。
bool PosixSyscall::read_c_string_array(vm* v, uint64_t addr, std::vector<std::string>& out, size_t max_count, size_t max_str_len) {
    out.clear();
    if(addr == 0) {
        return true;
    }
    for(size_t i = 0; i < max_count; i++) {
        void* p = v->mmu(addr + i * sizeof(uint64_t), sizeof(uint64_t));
        if(p == nullptr) {
            return false;
        }
        uint64_t str_addr = *(uint64_t*)p;
        if(str_addr == 0) {
            return true;
        }
        std::string value;
        if(!read_c_string(v, str_addr, value, max_str_len)) {
            return false;
        }
        out.push_back(std::move(value));
    }
    return false;
}

std::string PosixSyscall::guest_abs_path(const std::string& path, int dirfd) {
    if(path.empty()) {
        return path;
    }
    // 求 guest 视角的绝对路径，lexically_normal 消除
    // '..'，使 '/../../etc/passwd' 规范化为 '/etc/passwd'
    std::filesystem::path input(path);
    std::string guest_abs;
    if(input.is_absolute()) {
        // 绝对路径忽略 dirfd（Linux openat 语义：绝对路径不看 dirfd）。
        guest_abs = input.lexically_normal().string();
    } else {
        // 相对路径：dirfd != AT_FDCWD 时取 fd 对应的 guest 视角目录作 base；
        // fd 无有效路径（已删除目录 / 外部 stdio / 管道等）返回空串令调用方报 ENOENT，不回退 cwd。
        std::string base = current_cwd();
        if(dirfd != AT_FDCWD) {
            auto h = ps->find_fd(dirfd);
            if(!h || h->path.empty()) {
                return {};
            }
            base = h->path;
        }
        guest_abs = (std::filesystem::path(base) / input).lexically_normal().string();
    }
    // lexically_normal 对根目录 "/" 会返回空，补回。
    if(guest_abs.empty()) {
        guest_abs = "/";
    }
    return guest_abs;
}

int64_t PosixSyscall::do_unlinkat(vm* v) {
    int dirfd = arg_s32(v->r(1));
    if(dirfd != AT_FDCWD && !ps->find_fd(dirfd)) {
        return -EBADF;
    }
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    int flags = arg_s32(v->r(3));
    return ResolvePath(this, guest_abs_path(path, dirfd))->unlink(flags);
}

int64_t PosixSyscall::do_mkdirat(vm* v) {
    int dirfd = arg_s32(v->r(1));
    if(dirfd != AT_FDCWD && !ps->find_fd(dirfd)) {
        return -EBADF;
    }
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    mode_t mode = (mode_t)(arg_u32(v->r(3)) & ~ps->umask);
    return ResolvePath(this, guest_abs_path(path, dirfd))->mkdir(mode);
}

int64_t PosixSyscall::do_symlinkat(vm* v) {
    int dirfd = arg_s32(v->r(2));
    if(dirfd != AT_FDCWD && !ps->find_fd(dirfd)) {
        return -EBADF;
    }
    std::string target;
    std::string linkpath;
    if(!read_c_string(v, v->r(1), target, 4096) || !read_c_string(v, v->r(3), linkpath, 4096)) {
        return -EFAULT;
    }
    return ResolvePath(this, guest_abs_path(linkpath, dirfd))->symlink(target);
}

int64_t PosixSyscall::do_linkat(vm* v) {
    int olddirfd = arg_s32(v->r(1));
    int newdirfd = arg_s32(v->r(3));
    int flags = arg_s32(v->r(5));
    auto oldh = (olddirfd != AT_FDCWD) ? ps->find_fd(olddirfd) : nullptr;
    if(olddirfd != AT_FDCWD && !oldh) {
        return -EBADF;
    }
    if(newdirfd != AT_FDCWD && !ps->find_fd(newdirfd)) {
        return -EBADF;
    }
    std::string oldpath;
    std::string newpath;
    if(!read_c_string(v, v->r(2), oldpath, 4096) || !read_c_string(v, v->r(4), newpath, 4096)) {
        return -EFAULT;
    }
    auto newp = ResolvePath(this, guest_abs_path(newpath, newdirfd));
    if(oldpath.empty() && (flags & AT_EMPTY_PATH)) {
        if(flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) {
            return -EINVAL;
        }
        if(olddirfd == AT_FDCWD) {
            return ResolvePath(this, current_cwd())->link(*newp, flags & ~AT_EMPTY_PATH);
        }
        if(!oldh->is_mutable_host_fd()) {
            return -EXDEV;
        }
        return host_link_from_fd(oldh->host_fd(), *newp);
    }
    auto oldp = ResolvePath(this, guest_abs_path(oldpath, olddirfd));
    return oldp->link(*newp, flags);
}

int64_t PosixSyscall::do_renameat2(vm* v) {
    int old_dirfd = arg_s32(v->r(1));
    int new_dirfd = arg_s32(v->r(3));
    unsigned int flags = arg_u32(v->r(5));
    if(old_dirfd != AT_FDCWD && !ps->find_fd(old_dirfd)) {
        return -EBADF;
    }
    if(new_dirfd != AT_FDCWD && !ps->find_fd(new_dirfd)) {
        return -EBADF;
    }
    std::string old_path;
    std::string new_path;
    if(!read_c_string(v, v->r(2), old_path, 4096) || !read_c_string(v, v->r(4), new_path, 4096)) {
        return -EFAULT;
    }
    auto oldp = ResolvePath(this, guest_abs_path(old_path, old_dirfd));
    auto newp = ResolvePath(this, guest_abs_path(new_path, new_dirfd));
    return oldp->rename(*newp, flags);
}

int64_t PosixSyscall::do_readlinkat(vm* v) {
    int dirfd = arg_s32(v->r(1));
    auto h = (dirfd != AT_FDCWD) ? ps->find_fd(dirfd) : nullptr;
    if(dirfd != AT_FDCWD && !h) {
        return -EBADF;
    }
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    size_t bufsiz = arg_size(v->r(4));
    char* buf = (char*)v->mmu_w(v->r(3), bufsiz);
    if(buf == nullptr) {
        return -EFAULT;
    }
    // 空路径名 + dirfd（内核 readlinkat 对 O_PATH|O_NOFOLLOW 符号链接 fd 的特例，
    // 无需 flag）：直接对 host fd 读 target。chroot 锚定层的 readlink 即以此形式
    // 穿透 VM 边界（嵌套时经外层到达此处）。
    if(path.empty() && dirfd != AT_FDCWD) {
        int hfd = h->host_fd();
        if(hfd < 0) return -EINVAL;
        ssize_t rc = ::readlinkat(hfd, "", buf, bufsiz);
        return rc < 0 ? -errno : rc;
    }
    // readlink 由 Path 统一分发：/proc 符号链接（magic + LinkGen）bpfvm 自决目标，
    // 其余走 host readlink（直写 buf）。dirfd 与 path 在 guest_abs_path 内合成 guest 绝对路径。
    return ResolvePath(this, guest_abs_path(path, dirfd))->readlink(buf, bufsiz);
}

int64_t PosixSyscall::do_fchdir(vm* v) {
    int fd = arg_s32(v->r(1));
    auto h = ps->find_fd(fd);
    if(!h) {
        return -EBADF;
    }
    struct statx stx = {};
    int rc = h->fstatx(&stx, STATX_TYPE, 0);
    if(rc < 0) {
        return rc;
    }
    if(!S_ISDIR(stx.stx_mode)) {
        return -ENOTDIR;
    }
    if(h->path.empty()) {
        return -ENOENT;
    }
    ps->cwd = h->path;
    return 0;
}

int64_t PosixSyscall::do_getcwd(vm* v) {
    uint64_t buf_addr = v->r(1);
    size_t size = arg_size(v->r(2));
    if(size == 0) {
        return -ERANGE;
    }
    char* buf = static_cast<char*>(v->mmu_w(buf_addr, size));
    if(buf == nullptr) {
        return -EFAULT;
    }
    std::string path = current_cwd();
    if(size <= path.size()) {
        return -ERANGE;
    }
    memcpy(buf, path.c_str(), path.size() + 1);
    return (int64_t)(path.size() + 1);
}

int64_t PosixSyscall::do_statx(vm* v) {
    int dirfd = arg_s32(v->r(1));
    auto h = (dirfd != AT_FDCWD) ? ps->find_fd(dirfd) : nullptr;
    if(dirfd != AT_FDCWD && !h) {
        return -EBADF;
    }
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    int flags = arg_s32(v->r(3));
    unsigned int mask = arg_u32(v->r(4));
    // 路径以 '/' 结尾时即使 AT_SYMLINK_NOFOLLOW 也必须follow符号链接
    if(!path.empty() && path.back() == '/') {
        flags &= ~AT_SYMLINK_NOFOLLOW;
    }
    /* host 与 guest 的 struct statx 均源自 Linux UAPI stat.h，布局二进制兼容，
     * 直接用 host 类型写 guest 缓冲即可，无需逐字段转换。 */
    auto out = static_cast<struct statx*>(v->mmu_w(v->r(5), sizeof(struct statx)));
    if(out == nullptr) {
        return -EFAULT;
    }
    // 空路径名 + AT_EMPTY_PATH：AT_FDCWD 作用于 cwd，否则对 dirfd 的 inode 取属性（fstat 语义）。
    if(path.empty() && (flags & AT_EMPTY_PATH)) {
        if(!h) {
            return ResolvePath(this, current_cwd())->statx(out, mask, flags & ~AT_EMPTY_PATH);
        }
        return h->fstatx(out, mask, flags);
    }
    return ResolvePath(this, guest_abs_path(path, dirfd))->statx(out, mask, flags);
}

int64_t PosixSyscall::do_fchmod(vm* v) {
    int fd = arg_s32(v->r(1));
    auto h = ps->find_fd(fd);
    if(!h) {
        return -EBADF;
    }
    mode_t mode = (mode_t)arg_u32(v->r(2));
    if(!h->is_mutable_host_fd()) {
        return -EROFS;
    }
    return ::fchmod(h->host_fd(), mode) == -1 ? -errno : 0;
}

int64_t PosixSyscall::do_fchmodat(vm* v) {
    int dirfd = arg_s32(v->r(1));
    if(dirfd != AT_FDCWD && !ps->find_fd(dirfd)) {
        return -EBADF;
    }
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    mode_t mode = (mode_t)arg_u32(v->r(3));
    // Linux SYS_fchmodat 严格 3 参（无 flags，不读 r(4)）。
    return ResolvePath(this, guest_abs_path(path, dirfd))->chmod(mode);
}

int64_t PosixSyscall::do_utimensat(vm* v) {
    int dirfd = arg_s32(v->r(1));
    auto h = (dirfd != AT_FDCWD) ? ps->find_fd(dirfd) : nullptr;
    if(dirfd != AT_FDCWD && !h) {
        return -EBADF;
    }

    std::string path;
    bool has_path = (v->r(2) != 0);
    if (has_path && !read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }

    uint64_t times_addr = v->r(3);
    int flags = arg_s32(v->r(4));
    if(flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) {
        return -EINVAL;
    }

    struct timespec pts[2];
    struct timespec* times_ptr = nullptr;

    if (times_addr != 0) {
        int64_t* raw = (int64_t*)v->mmu(times_addr, 4 * sizeof(int64_t));
        if (raw == nullptr) {
            return -EFAULT;
        }
        pts[0].tv_sec = raw[0];
        pts[0].tv_nsec = raw[1];
        pts[1].tv_sec = raw[2];
        pts[1].tv_nsec = raw[3];
        times_ptr = pts;
    }

    // path=NULL 或空串+AT_EMPTY_PATH -> 纯 fd 形式（内核：utimensat(fd,NULL,...) ==
    // futimens(fd)，flags 必须为 0；空串形式需 AT_EMPTY_PATH，dirfd==AT_FDCWD 作用于 cwd）。
    if(!has_path || (path.empty() && (flags & AT_EMPTY_PATH))) {
        if(!has_path && flags != 0) {
            return -EINVAL;
        }
        if(dirfd == AT_FDCWD) {
            if(!has_path) return -EFAULT;
            return ResolvePath(this, current_cwd())->utimens(times_ptr, flags & ~AT_EMPTY_PATH);
        }
        return h->futimens(times_ptr, has_path ? AT_EMPTY_PATH : 0);
    }
    return ResolvePath(this, guest_abs_path(path, dirfd))->utimens(times_ptr, flags);
}

int64_t PosixSyscall::faccessat_impl(vm* v, int flags) {
    int dirfd = arg_s32(v->r(1));
    std::string path;
    if(!read_c_string(v, v->r(2), path, 4096)) {
        return -EFAULT;
    }
    int mode = arg_s32(v->r(3));
    if((flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) ||
       (mode & ~(R_OK | W_OK | X_OK))) {
        return -EINVAL;
    }
    auto h = (dirfd != AT_FDCWD) ? ps->find_fd(dirfd) : nullptr;
    if(dirfd != AT_FDCWD && !h) {
        return -EBADF;
    }
    // 空路径名 + AT_EMPTY_PATH（faccessat2 语义）：AT_FDCWD 作用于 cwd，否则对 dirfd 判权。
    if(path.empty() && (flags & AT_EMPTY_PATH)) {
        if(dirfd == AT_FDCWD) {
            return ResolvePath(this, current_cwd())->access(mode, flags & ~AT_EMPTY_PATH);
        }
        int hfd = h->host_fd();
        if(hfd < 0) {
            return h->path.empty() ? 0 : ResolvePath(this, h->path)->access(mode, flags & ~AT_EMPTY_PATH);
        }
        return sys_faccessat2(hfd, "", mode, flags) == -1 ? -errno : 0;
    }
    return ResolvePath(this, guest_abs_path(path, dirfd))->access(mode, flags);
}

int64_t PosixSyscall::do_faccessat(vm* v) {
    // Linux SYS_faccessat 严格 3 参（无 flags，不读 r(4)）。
    return faccessat_impl(v, 0);
}

int64_t PosixSyscall::do_faccessat2(vm* v) {
    return faccessat_impl(v, arg_s32(v->r(4)));
}
