//
// root_fs.cpp — chroot（--root）内核路径锚定实现。
//

#include "root_fs.h"

#include <cstring>
#include <iostream>
#include <limits.h>

static std::string g_root_dir;
static ScopedFd g_root_fd;

bool read_fd_path(int fd, std::string& out) {
    if(fd < 0) {
        errno = EBADF;
        return false;
    }
    char buf[PATH_MAX];
    ssize_t n = ::readlink(proc_fd_path(fd).c_str(), buf, sizeof(buf));
    if(n < 0) return false;
    if(n == 0) {
        errno = ENOENT;
        return false;
    }
    if((size_t)n >= sizeof(buf)) {
        errno = ENAMETOOLONG;
        return false;
    }
    out.assign(buf, (size_t)n);
    return true;
}

// 拒绝未规范化路径中的 ".." 段，防止如 "<root>/../outside" 绕过前缀匹配。
static bool has_dotdot_component(const std::string& p) {
    size_t pos = 0;
    while(pos < p.size()) {
        size_t next = p.find('/', pos);
        size_t len = (next == std::string::npos) ? (p.size() - pos) : (next - pos);
        if(len == 2 && p[pos] == '.' && p[pos + 1] == '.') return true;
        if(next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

bool path_in_root(const std::string& p) {
    if(!g_root_fd || g_root_dir == "/") return true;
    if(p.empty() || p[0] != '/' || has_dotdot_component(p)) return false;
    return p == g_root_dir ||
           (p.size() > g_root_dir.size() &&
            p.compare(0, g_root_dir.size(), g_root_dir) == 0 &&
            p[g_root_dir.size()] == '/');
}

bool set_root_dir(const std::string& root) {
    // root 是安全边界：启动即用 openat2 打开根目录 fd 并探测 /proc/self/fd 与
    // faccessat2(AT_EMPTY_PATH)，任一不可用返回 false 由调用方退出，不降级。
    root_open_how how = {(uint64_t)(O_PATH | O_DIRECTORY | O_CLOEXEC), 0, 0};
    ScopedFd rfd(sys_openat2(AT_FDCWD, root.c_str(), &how));
    if(!rfd) {
        if(errno == ENOSYS || errno == EPERM) {
            std::cerr << "bpfvm: --root requires openat2 (Linux >= 5.6, or an outer VM "
                         "with BPF_SYS_OPENAT2 when nested), refused: "
                      << strerror(errno) << std::endl;
        } else {
            std::cerr << "bpfvm: --root: cannot open root directory '" << root
                      << "': " << strerror(errno) << std::endl;
        }
        return false;
    }
    std::string rdir;
    if(!read_fd_path(rfd.get(), rdir)) {
        std::cerr << "bpfvm: --root requires /proc/self/fd: " << strerror(errno) << std::endl;
        return false;
    }
    if(rdir.size() > 1 && rdir.back() == '/') { // 保留 "/"（--root / 合法）
        rdir.pop_back();
    }
    if(sys_faccessat2(rfd.get(), "", F_OK, AT_EMPTY_PATH) != 0) {
        std::cerr << "bpfvm: --root requires faccessat2(AT_EMPTY_PATH) (Linux >= 5.8), "
                     "refused: " << strerror(errno) << std::endl;
        return false;
    }
    g_root_fd = std::move(rfd);
    g_root_dir = std::move(rdir);
    return true;
}

int root_fd() {
    return g_root_fd.get();
}

bool fd_in_root(int host_fd) {
    if(!g_root_fd || g_root_dir == "/") return true;
    std::string p;
    return read_fd_path(host_fd, p) && path_in_root(p);
}

int open_in_root(const char* guest_path, int flags, mode_t mode) {
    if(g_root_fd) {
        // 对齐 open(2)/openat(2) 语义（openat2 对 flags/mode 校验更严，违规即 EINVAL）：
        //   - 屏蔽 open(2) 忽略的未知高位；
        //   - O_PATH 仅保留 O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC（如 musl fchmodat 传 O_NOCTTY）；
        //   - 无 O_CREAT/O_TMPFILE 时 mode 为 0（O_TMPFILE 含 O_DIRECTORY，须全位判等），
        //     需要 mode 时屏蔽 07777 以上位（open(2) 忽略 S_IFREG 等高位）。
        unsigned valid = O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND |
                         O_NONBLOCK | O_DSYNC | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_SYNC | O_PATH;
#ifdef O_ASYNC
        valid |= O_ASYNC;
#endif
#ifdef O_DIRECT
        valid |= O_DIRECT;
#endif
#ifdef O_LARGEFILE
        valid |= O_LARGEFILE;
#endif
#ifdef O_NOATIME
        valid |= O_NOATIME;
#endif
#ifdef O_TMPFILE
        valid |= O_TMPFILE;
#endif
        unsigned uflags = (unsigned)flags & valid;
        if(uflags & O_PATH) {
            uflags &= (unsigned)(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        bool needs_mode = (uflags & O_CREAT) != 0;
#ifdef O_TMPFILE
        if((uflags & O_TMPFILE) == O_TMPFILE) needs_mode = true;
#endif
        root_open_how how = {(uint64_t)uflags,
                             (uint64_t)(needs_mode ? (mode & 07777) : 0),
                             RESOLVE_IN_ROOT};
        return sys_openat2(g_root_fd.get(), guest_path, &how);
    }
    return ::open(guest_path, flags, mode);
}

std::string guest_view(const std::string& host_path) {
    if(!g_root_fd || g_root_dir == "/" || !path_in_root(host_path)) {
        return host_path;
    }
    return (host_path == g_root_dir) ? std::string("/") : host_path.substr(g_root_dir.size());
}
