// test_openat2.c — BPF_SYS_OPENAT2 直接调用测试
//
// 覆盖：基本打开（O_CREAT/O_RDWR + 读回）、mode 契约（无 O_CREAT 时 mode!=0 ->
// EINVAL）、size 契约（< sizeof(open_how) -> EINVAL）、RESOLVE_IN_ROOT 的 ".." 钳制
// （".." 在 dirfd（视为根）处不动，嵌套 VM 的逐层 chroot 锚定依赖此语义）。
// 各变体殊途同归：host 基线走原生内核，interp/jit 走 VM 直通转发，chroot/嵌套
// 走逐层 RESOLVE_IN_ROOT 钳制——断言结果一致。
//
// guest 构建经 BPF call-imm 直调（musl syscall_arch.h 的 id 当函数指针转型技巧，
// 转发到 VM 的 do_openat2）；host 对照基线用原生 syscall(2)。

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS   0x04
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH     0x08
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT     0x10
#endif

struct open_how_t {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

#ifdef __BPF__
#include "../include/bpf_syscall.h"
static long openat2_call(int dirfd, const char *path, struct open_how_t *how,
                         unsigned long size) {
    long rc = ((long (*)(long, long, long, long))BPF_CALL_ID(BPF_SYS_OPENAT2))(
        dirfd, (long)path, (long)how, size);
    if (rc < 0 && rc >= -4095) {
        errno = (int)-rc;   // raw BPF call 返回 -errno，不设 errno（__syscall_ret 同款转换）
        return -1;
    }
    return rc;
}
#else
#include <sys/syscall.h>
static long openat2_call(int dirfd, const char *path, struct open_how_t *how,
                         unsigned long size) {
    return syscall(SYS_openat2, dirfd, path, how, size);
}
#endif

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s (errno=%d)\n", what, errno);
        failures++;
    }
}

int main(void) {
    mkdir("/tmp", 0755);
    char workdir[64];
    snprintf(workdir, sizeof(workdir), "/tmp/oa2_%d", (int)getpid());
    mkdir(workdir, 0755);
    check(chdir(workdir) == 0, "chdir temp workdir");
    unlink("tok_oa2_a");
    unlink("tok_oa2_lnk");
    unlink("tok_oa2_d/sub/f");
    rmdir("tok_oa2_d/sub");
    unlink("tok_oa2_d/inner");
    rmdir("tok_oa2_d");

    struct open_how_t how = { O_CREAT | O_RDWR, 0600, 0 };
    long fd = openat2_call(AT_FDCWD, "tok_oa2_a", &how, sizeof(how));
    check(fd >= 0, "openat2 O_CREAT");
    if (fd >= 0) {
        check(write(fd, "hi", 2) == 2, "write");
        close(fd);
    }
    struct open_how_t ro = { O_RDONLY, 0, 0 };
    fd = openat2_call(AT_FDCWD, "tok_oa2_a", &ro, sizeof(ro));
    check(fd >= 0, "reopen O_RDONLY");
    if (fd >= 0) {
        char buf[8] = {0};
        check(read(fd, buf, 2) == 2 && memcmp(buf, "hi", 2) == 0, "content roundtrip");
        close(fd);
    }

    // openat2 契约：无 O_CREAT/O_TMPFILE 时 mode 必须为 0（O_DIRECTORY 不等于 O_TMPFILE）
    errno = 0;
    struct open_how_t bad_mode = { O_RDONLY, 0644, 0 };
    check(openat2_call(AT_FDCWD, "tok_oa2_a", &bad_mode, sizeof(bad_mode)) < 0
          && errno == EINVAL, "mode!=0 without O_CREAT -> EINVAL");

    errno = 0;
    struct open_how_t bad_dir_mode = { O_RDONLY | O_DIRECTORY, 0644, 0 };
    check(openat2_call(AT_FDCWD, ".", &bad_dir_mode, sizeof(bad_dir_mode)) < 0
          && errno == EINVAL, "O_DIRECTORY with mode!=0 -> EINVAL");

    errno = 0;
    struct open_how_t bad_resolve = { O_RDONLY, 0, 0x1000 };
    check(openat2_call(AT_FDCWD, "tok_oa2_a", &bad_resolve, sizeof(bad_resolve)) < 0
          && errno == EINVAL, "unknown resolve bit -> EINVAL");

    errno = 0;
    struct open_how_t clash_resolve = { O_RDONLY, 0, RESOLVE_IN_ROOT | RESOLVE_BENEATH };
    check(openat2_call(AT_FDCWD, "tok_oa2_a", &clash_resolve, sizeof(clash_resolve)) < 0
          && errno == EINVAL, "IN_ROOT|BENEATH -> EINVAL");

    errno = 0;
    struct open_how_t short_size = { O_RDONLY, 0, 0 };
    check(openat2_call(AT_FDCWD, "tok_oa2_a", &short_size, 16) < 0
          && errno == EINVAL, "size < sizeof(open_how) -> EINVAL");

    // RESOLVE_NO_SYMLINKS：即使经 AT_FDCWD 或带 <symlink>/.. 也不得被词法折叠绕过
    if (symlink("tok_oa2_a", "tok_oa2_lnk") == 0) {
        struct open_how_t nosym = { O_RDONLY, 0, RESOLVE_NO_SYMLINKS };
        errno = 0;
        check(openat2_call(AT_FDCWD, "tok_oa2_lnk", &nosym, sizeof(nosym)) < 0
              && errno == ELOOP, "RESOLVE_NO_SYMLINKS -> ELOOP");
        unlink("tok_oa2_lnk");
    } else {
        check(0, "create tok_oa2_lnk");
    }
    mkdir("tok_oa2_d", 0755);
    if (symlink("tok_oa2_d", "tok_oa2_lnk") == 0) {
        struct open_how_t nosym = { O_RDONLY, 0, RESOLVE_NO_SYMLINKS };
        errno = 0;
        check(openat2_call(AT_FDCWD, "tok_oa2_lnk/../tok_oa2_a", &nosym, sizeof(nosym)) < 0
              && errno == ELOOP, "host <symlink>/.. RESOLVE_NO_SYMLINKS -> ELOOP");
        unlink("tok_oa2_lnk");
    } else {
        check(0, "create dir symlink tok_oa2_lnk");
    }

    // /dev/../<existing_file>/ 尾斜杠与虚拟层非法参数/中间段校验
    {
        char cwd[512];
        if (getcwd(cwd, sizeof(cwd))) {
            char via_dev[600];
            snprintf(via_dev, sizeof(via_dev), "/dev/..%s%stok_oa2_a/",
                     cwd, (cwd[strlen(cwd) - 1] == '/') ? "" : "/");
            struct open_how_t ro3 = { O_RDONLY, 0, 0 };
            errno = 0;
            check(openat2_call(AT_FDCWD, via_dev, &ro3, sizeof(ro3)) < 0 && errno == ENOTDIR,
                  "/dev/../<file>/ preserves trailing slash -> ENOTDIR");
        }
        struct open_how_t bad_opath = { O_PATH | O_RDWR, 0, 0 };
        errno = 0;
        check(openat2_call(AT_FDCWD, "/dev/null", &bad_opath, sizeof(bad_opath)) < 0
              && errno == EINVAL, "O_PATH|O_RDWR on /dev/null -> EINVAL");
        struct open_how_t ro4 = { O_RDONLY, 0, 0 };
        errno = 0;
        check(openat2_call(AT_FDCWD, "/dev/null/../dev/null", &ro4, sizeof(ro4)) < 0
              && errno == ENOTDIR, "/dev/null/.. -> ENOTDIR");
        struct open_how_t ro5 = { O_RDONLY, 0, 0 };
        long rdev = openat2_call(AT_FDCWD, "/proc/self/root/dev/null", &ro5, sizeof(ro5));
        check(rdev >= 0, "openat2 /proc/self/root/dev/null");
        if (rdev >= 0) close(rdev);
        long rproc = openat2_call(AT_FDCWD, "/proc/self/root/proc/self/cmdline", &ro5, sizeof(ro5));
        check(rproc >= 0, "openat2 /proc/self/root/proc/self/cmdline");
        if (rproc >= 0) close(rproc);
        errno = 0;
        check(openat2_call(AT_FDCWD, "/nonexistent_dir_oa2/../dev/null", &ro5, sizeof(ro5)) < 0
              && errno == ENOENT, "/nonexistent/../dev/null -> ENOENT");
    }

    // 虚拟 /proc 上的 RESOLVE_NO_SYMLINKS / RESOLVE_NO_MAGICLINKS / RESOLVE_BENEATH
    {
        struct open_how_t nosym = { O_RDONLY, 0, RESOLVE_NO_SYMLINKS };
        errno = 0;
        check(openat2_call(AT_FDCWD, "/proc/self/cmdline", &nosym, sizeof(nosym)) < 0
              && errno == ELOOP, "/proc/self/cmdline with RESOLVE_NO_SYMLINKS -> ELOOP");

        struct open_how_t nomagic = { O_RDONLY, 0, RESOLVE_NO_MAGICLINKS };
        errno = 0;
        check(openat2_call(AT_FDCWD, "/proc/self/exe", &nomagic, sizeof(nomagic)) < 0
              && errno == ELOOP, "/proc/self/exe with RESOLVE_NO_MAGICLINKS -> ELOOP");
        struct open_how_t dir_on_file = { O_RDONLY | O_DIRECTORY, 0, 0 };
        errno = 0;
        check(openat2_call(AT_FDCWD, "/proc/self/cmdline", &dir_on_file, sizeof(dir_on_file)) < 0
              && errno == ENOTDIR, "/proc/self/cmdline with O_DIRECTORY -> ENOTDIR");

        int pfd = open("/proc", O_RDONLY | O_DIRECTORY);
        if (pfd >= 0) {
            struct open_how_t beneath = { O_RDONLY, 0, RESOLVE_BENEATH };
            errno = 0;
            check(openat2_call(pfd, "..", &beneath, sizeof(beneath)) < 0
                  && errno == EXDEV, "/proc dirfd + '..' RESOLVE_BENEATH -> EXDEV");
            errno = 0;
            check(openat2_call(pfd, "../proc/self/cmdline", &beneath, sizeof(beneath)) < 0
                  && errno == EXDEV, "/proc dirfd + '../proc/...' RESOLVE_BENEATH -> EXDEV");
            errno = 0;
            check(openat2_call(pfd, "self/root", &beneath, sizeof(beneath)) < 0
                  && errno == EXDEV, "/proc dirfd + 'self/root' RESOLVE_BENEATH -> EXDEV");
            struct open_how_t inroot_p = { O_RDONLY, 0, RESOLVE_IN_ROOT };
            errno = 0;
            check(openat2_call(pfd, "self/root", &inroot_p, sizeof(inroot_p)) < 0
                  && errno == EXDEV, "/proc dirfd + 'self/root' RESOLVE_IN_ROOT -> EXDEV");
            errno = 0;
            check(openat2_call(pfd, "self/cwd/..", &beneath, sizeof(beneath)) < 0
                  && errno == EXDEV, "/proc dirfd + 'self/cwd/..' RESOLVE_BENEATH -> EXDEV");
            close(pfd);
        } else {
            check(0, "open /proc");
        }
        // /dev dirfd 下 fd（-> /proc/self/fd）在 RESOLVE_BENEATH / RESOLVE_IN_ROOT 下不得外跳；
        // 非受限 ../nonexistent/.. 离开虚拟层后须按宿主路径报 ENOENT。
        int devfd = open("/dev", O_RDONLY | O_DIRECTORY);
        if (devfd >= 0) {
            struct open_how_t beneath = { O_RDONLY, 0, RESOLVE_BENEATH };
            errno = 0;
            check(openat2_call(devfd, "fd", &beneath, sizeof(beneath)) < 0
                  && errno == EXDEV, "/dev dirfd + 'fd' RESOLVE_BENEATH -> EXDEV");
            struct open_how_t inroot_d = { O_RDONLY, 0, RESOLVE_IN_ROOT };
            errno = 0;
            check(openat2_call(devfd, "fd", &inroot_d, sizeof(inroot_d)) < 0
                  && errno == ENOENT, "/dev dirfd + 'fd' RESOLVE_IN_ROOT -> ENOENT");
            errno = 0;
            check(openat2_call(devfd, "stdin", &inroot_d, sizeof(inroot_d)) < 0
                  && errno == ENOENT, "/dev dirfd + 'stdin' RESOLVE_IN_ROOT -> ENOENT");
            struct open_how_t ro_d = { O_RDONLY, 0, 0 };
            errno = 0;
            check(openat2_call(devfd, "../nonexistent_dir_oa2/../dev/null", &ro_d, sizeof(ro_d)) < 0
                  && errno == ENOENT, "/dev dirfd + '../nonexistent/..' -> ENOENT");
            errno = 0;
            check(openat2_call(AT_FDCWD, "/dev/null/", &ro_d, sizeof(ro_d)) < 0
                  && errno == ENOTDIR, "/dev/null/ trailing slash -> ENOTDIR");
            errno = 0;
            check(openat2_call(AT_FDCWD, "/proc/self/cmdline/", &ro_d, sizeof(ro_d)) < 0
                  && errno == ENOTDIR, "/proc/self/cmdline/ trailing slash -> ENOTDIR");
            close(devfd);
        } else {
            check(0, "open /dev");
        }
        // <symlink>/.. 不可被词法折叠绕过 RESOLVE_NO_SYMLINKS / RESOLVE_NO_MAGICLINKS
        errno = 0;
        check(openat2_call(AT_FDCWD, "/proc/self/..", &nosym, sizeof(nosym)) < 0
              && errno == ELOOP, "/proc/self/.. with RESOLVE_NO_SYMLINKS -> ELOOP");
        errno = 0;
        check(openat2_call(AT_FDCWD, "/proc/self/root/..", &nomagic, sizeof(nomagic)) < 0
              && errno == ELOOP, "/proc/self/root/.. with RESOLVE_NO_MAGICLINKS -> ELOOP");
        // cwd=="/" 时 RESOLVE_IN_ROOT 访问 /proc、/dev 须命中 guest 虚拟层，
        // 且 RESOLVE_BENEATH 下 dev/fd（绝对 target -> /proc/self/fd）必返 EXDEV。
        int root_fd = open("/", O_RDONLY | O_DIRECTORY);
        if (root_fd >= 0) {
            struct open_how_t inroot_r = { O_RDONLY, 0, RESOLVE_IN_ROOT };
            long nfd = openat2_call(root_fd, "/dev/null", &inroot_r, sizeof(inroot_r));
            check(nfd >= 0, "openat2(/, /dev/null, RESOLVE_IN_ROOT)");
            if (nfd >= 0) close(nfd);
            struct open_how_t beneath_r = { O_RDONLY, 0, RESOLVE_BENEATH };
            errno = 0;
            check(openat2_call(root_fd, "dev/fd", &beneath_r, sizeof(beneath_r)) < 0
                  && errno == EXDEV, "openat2(/, dev/fd, RESOLVE_BENEATH) -> EXDEV");
            close(root_fd);
        } else {
            check(0, "open /");
        }
        // 非目录 fd 作为 dirfd 传相对路径必须报 ENOTDIR
        int ffd = open("tok_oa2_a", O_RDONLY);
        if (ffd >= 0) {
            struct open_how_t ro2 = { O_RDONLY, 0, 0 };
            errno = 0;
            check(openat2_call(ffd, "child", &ro2, sizeof(ro2)) < 0
                  && errno == ENOTDIR, "non-dir dirfd + relative path -> ENOTDIR");
            close(ffd);
        } else {
            check(0, "open tok_oa2_a for ENOTDIR test");
        }
    }

    // RESOLVE_IN_ROOT：".." 在 dirfd（视为根）处钳制不动 ->
    // "../tok_oa2_a" 解析为 dirfd 内的 tok_oa2_a（不存在）-> ENOENT。
    // 无钳制则物理解析到 dirfd 外的同名文件 -> 打开成功 -> 本项失败。
    int dfd = open("tok_oa2_d", O_RDONLY | O_DIRECTORY);
    check(dfd >= 0, "open dir fd");
    if (dfd >= 0) {
        struct open_how_t inroot = { O_RDONLY, 0, RESOLVE_IN_ROOT };
        errno = 0;
        check(openat2_call(dfd, "../tok_oa2_a", &inroot, sizeof(inroot)) < 0
              && errno == ENOENT, "IN_ROOT clamps .. at dirfd");

        // 控制组：dirfd 内正常创建与重开
        struct open_how_t cw = { O_CREAT | O_RDWR, 0600, 0 };
        long ifd = openat2_call(dfd, "inner", &cw, sizeof(cw));
        check(ifd >= 0, "openat2 create inside dirfd");
        if (ifd >= 0) {
            check(write(ifd, "in", 2) == 2, "write inner");
            close(ifd);
        }
        struct open_how_t inroot2 = { O_RDONLY, 0, RESOLVE_IN_ROOT };
        ifd = openat2_call(dfd, "inner", &inroot2, sizeof(inroot2));
        check(ifd >= 0, "reopen inner with IN_ROOT");
        if (ifd >= 0) {
            char buf[8] = {0};
            check(read(ifd, buf, 2) == 2 && memcmp(buf, "in", 2) == 0, "inner content");
            close(ifd);
        }
        // RESOLVE_IN_ROOT + "../../sub"：内核在 dfd 处钳制 ".."，返回的 dirfd 记录路径
        // 也须钳在 dfd 内，后续以该 sfd 作 dirfd 打开 "f" 必须命中 tok_oa2_d/sub/f。
        mkdir("tok_oa2_d/sub", 0755);
        int ff = open("tok_oa2_d/sub/f", O_CREAT | O_RDWR | O_TRUNC, 0600);
        if (ff >= 0) {
            check(write(ff, "ok", 2) == 2, "write sub/f");
            close(ff);
        } else {
            check(0, "create sub/f");
        }
        struct open_how_t dir_inroot = { O_RDONLY | O_DIRECTORY, 0, RESOLVE_IN_ROOT };
        long sfd = openat2_call(dfd, "../../sub", &dir_inroot, sizeof(dir_inroot));
        check(sfd >= 0, "openat2 IN_ROOT ../../sub");
        if (sfd >= 0) {
            int f2 = openat(sfd, "f", O_RDONLY);
            check(f2 >= 0, "openat via clamped IN_ROOT dirfd");
            if (f2 >= 0) {
                char buf[8] = {0};
                check(read(f2, buf, 2) == 2 && memcmp(buf, "ok", 2) == 0, "clamped dirfd content");
                close(f2);
            }
            close(sfd);
        }
        close(dfd);
    }
    unlink("tok_oa2_d/sub/f");
    rmdir("tok_oa2_d/sub");
    unlink("tok_oa2_d/inner");
    rmdir("tok_oa2_d");
    unlink("tok_oa2_a");
    chdir("/");
    rmdir(workdir);

    if (failures == 0) {
        printf("test_openat2 OK\n");
        return 0;
    }
    printf("TOTAL_FAILURES=%d\n", failures);
    return 1;
}
