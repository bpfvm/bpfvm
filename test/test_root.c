// --root chroot 隔离测试。全部断言在 guest 内自证（无需宿主侧校验）：
//   -  getcwd() == "/"（进入 chroot 后从根开始）。
//   -  /marker.txt 可写可读，内容一致（guest 视角绝对路径正常工作）。
//   -  argv[0] 反映 guest 命名空间（以 '/' 开头）。
//   -  目录 "/" 可列出 marker.txt。
//   -  "/../../../etc/passwd" 无法逃逸：chroot 生效时它规范化为 guest /etc/passwd
//      （rootfs 内不存在）-> open 失败；若 chroot 失效则逃逸到宿主 /etc/passwd -> open
//      成功，本项失败。这是隔离的充分自证：guest 自己就能发现逃逸。
//   -  符号链接逃逸（symlink target 不受词法 ".." 钳制，须由 VM 的 rootfd 锚定解析
//      阻断）：guest 自建指向绝对路径/含 .. 的相对路径/中间段的 symlink，open/stat
//      必须按 chroot(2) 语义解析（绝对 target 重定到 guest 根 -> rootfs 内无 /etc/passwd
//      即 ENOENT），逃逸到宿主文件 -> open 成功 -> 本项失败。控制组证明这是重定语义
//      而非一刀切拒绝：指向 guest 内文件的绝对/相对 symlink 正常工作。
//
// 全部通过 -> exit 0；任一失败 -> exit 非 0（打印 FAIL 行）。

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>

static int check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s\n", what);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int failures = 0;

    // getcwd 应为 "/"
    char cwd[1024];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        printf("FAIL: getcwd returned NULL\n");
        return 1;
    }
    failures += check(strcmp(cwd, "/") == 0, "getcwd should be '/' in chroot");

    // 写 /marker.txt 并读回校验
    int fd = open("/marker.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    failures += check(fd >= 0, "open /marker.txt for write");
    if (fd >= 0) {
        const char *msg = "chroot-ok";
        ssize_t n = write(fd, msg, strlen(msg));
        failures += check(n == (ssize_t)strlen(msg), "write marker");
        close(fd);
    }
    fd = open("/marker.txt", O_RDONLY);
    failures += check(fd >= 0, "open /marker.txt for read");
    if (fd >= 0) {
        char buf[64] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        failures += check(n == 9 && strcmp(buf, "chroot-ok") == 0,
                          "marker content mismatch on readback");
    }

    // argv[0] 应是 guest 视角路径（/test_root.out），不是宿主路径
    if (argc > 0) {
        failures += check(strncmp(argv[0], "/", 1) == 0,
                          "argv[0] should start with '/' (guest path)");
    }

    // 列出 / —— marker.txt 应可见
    DIR *d = opendir("/");
    int saw_marker = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, "marker.txt") == 0) saw_marker = 1;
        }
        closedir(d);
    }
    failures += check(saw_marker, "marker.txt should be visible in /");

    // 逃逸检测：/../../../etc/passwd 在真 chroot 下应 open 失败。
    fd = open("/../../../etc/passwd", O_RDONLY);
    if (fd >= 0) {
        printf("FAIL: escaped chroot via /../../../etc/passwd\n");
        close(fd);
        ++failures;
    }

    // ===== 符号链接逃逸 =====
    // symlink target 里的绝对路径/.. 由内核路径解析处理，不受输入路径的词法 ".."
    // 钳制约束——隔离必须由 VM 在解析层阻断（openat2 RESOLVE_IN_ROOT / chroot(2) 语义）。
    mkdir("/t", 0755);

    // 绝对 target：guest 自建 symlink 指向 /etc/passwd，open 必须重定到 guest 根
    //（rootfs 内无 /etc/passwd -> ENOENT）；逃逸则打开宿主 /etc/passwd。
    if (symlink("/etc/passwd", "/t/abs") != 0) {
        printf("FAIL: symlink(/etc/passwd, /t/abs): %s\n", strerror(errno));
        ++failures;
    }
    fd = open("/t/abs", O_RDONLY);
    if (fd >= 0) {
        printf("FAIL: escaped chroot via symlink with absolute target\n");
        close(fd);
        ++failures;
    }
    struct stat st;
    if (stat("/t/abs", &st) == 0) {
        printf("FAIL: escaped chroot via stat on absolute-target symlink\n");
        ++failures;
    }

    // 相对 target 含 ..：物理解析（非词法）下足以走出 root，必须失败。
    if (symlink("../../../../etc/passwd", "/t/rel") != 0) {
        printf("FAIL: symlink(../../...., /t/rel): %s\n", strerror(errno));
        ++failures;
    }
    fd = open("/t/rel", O_RDONLY);
    if (fd >= 0) {
        printf("FAIL: escaped chroot via symlink with ../.. target\n");
        close(fd);
        ++failures;
    }

    // 中间段 symlink：路径中途的出逃链接同样必须被钳制。
    if (symlink("/etc", "/t/mid") != 0) {
        printf("FAIL: symlink(/etc, /t/mid): %s\n", strerror(errno));
        ++failures;
    }
    fd = open("/t/mid/passwd", O_RDONLY);
    if (fd >= 0) {
        printf("FAIL: escaped chroot via intermediate symlink\n");
        close(fd);
        ++failures;
    }

    // rename 经出逃中间段：文件不得被移出 root（断言 ENOENT 排除非 root 宿主的 EACCES/EXDEV 假阴性）。
    fd = open("/t/victim.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
    errno = 0;
    if (rename("/t/victim.txt", "/t/mid/moved") == 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via rename into escaped dir (errno=%d)\n", errno);
        ++failures;
    }

    // 写侧逃逸：chmod/truncate/O_CREAT/link/execve 经出逃 symlink 不得触达宿主
    //（/t/abs 指向 /etc/passwd；follow 语义的操作重定到 guest /etc/passwd——不存在，
    // 必须 ENOENT；若逃逸到宿主，非 root 宿主会报 EPERM/EACCES 而非 ENOENT）。
    errno = 0;
    if (chmod("/t/abs", 0666) == 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via chmod on escape symlink (errno=%d)\n", errno);
        ++failures;
    }
    errno = 0;
    if (truncate("/t/abs", 0) == 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via truncate on escape symlink (errno=%d)\n", errno);
        ++failures;
    }
    errno = 0;
    fd = open("/t/abs", O_WRONLY | O_CREAT, 0644);
    if (fd >= 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via O_CREAT on escape symlink (errno=%d)\n", errno);
        if (fd >= 0) close(fd);
        ++failures;
    }
    // unlink 对符号链接本身生效（不 follow 末段，与内核一致）——必须删的是
    // guest 内的链接文件：逃逸场景下宿主 /etc/passwd 不受影响。
    if (unlink("/t/abs") != 0) {
        printf("FAIL: unlink on symlink should remove the link itself: %s\n", strerror(errno));
        ++failures;
    }
    if (symlink("/etc/passwd", "/t/abs") != 0) {
        printf("FAIL: re-symlink /t/abs: %s\n", strerror(errno));
        ++failures;
    }
    // link 经出逃路径：不得在宿主侧创建硬链接（源用已创建的 /t/victim.txt，断言 ENOENT）。
    errno = 0;
    if (link("/t/victim.txt", "/t/mid/hard") == 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via link into escaped dir (errno=%d)\n", errno);
        ++failures;
    }
    // linkat(AT_SYMLINK_FOLLOW) 与源路径尾斜杠经出逃符号链接：必须先在 RESOLVE_IN_ROOT 下解析，
    // 重定到 guest /etc/passwd（不存在 -> ENOENT），不得沿宿主命名空间跟随或探测宿主路径。
    errno = 0;
    if (linkat(AT_FDCWD, "/t/abs", AT_FDCWD, "/t/hard_esc", AT_SYMLINK_FOLLOW) == 0 || errno != ENOENT) {
        printf("FAIL: escaped chroot via linkat(AT_SYMLINK_FOLLOW) (errno=%d)\n", errno);
        ++failures;
    }
    errno = 0;
    if (link("/t/abs/", "/t/hard_esc2") == 0 || errno != ENOENT) {
        printf("FAIL: link trailing-slash symlink oracle leaked host (errno=%d)\n", errno);
        ++failures;
    }
    // execve 经出逃 symlink：钳制语义下重定为 guest /etc/passwd -> ENOENT（非 root 宿主
    // 若逃逸可能报 EACCES/ENOEXEC，断言 errno == ENOENT 排除假阴性）。
    errno = 0;
    if (execl("/t/abs", "/t/abs", (char *)NULL) >= 0 || errno != ENOENT) {
        printf("FAIL: exec escaped to host ELF (errno=%d)\n", errno);
        ++failures;
    }

    // 控制组：绝对/相对 target 指向 guest 内文件时，chroot 语义下必须正常工作
    //（绝对 target 重定到 guest 根，相对 target 正常解析）。
    fd = open("/t/secret.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        if (write(fd, "sec", 3) != 3) {
            printf("FAIL: write /t/secret.txt\n");
            ++failures;
        }
        close(fd);
    }
    if (symlink("/t/secret.txt", "/t/lk_abs") != 0 ||
        symlink("secret.txt", "/t/lk_rel") != 0) {
        printf("FAIL: create in-root symlinks: %s\n", strerror(errno));
        ++failures;
    }
    const char *via[] = {"/t/lk_abs", "/t/lk_rel"};
    for (int i = 0; i < 2; i++) {
        fd = open(via[i], O_RDONLY);
        if (fd < 0) {
            printf("FAIL: open %s (in-root symlink must work): %s\n", via[i], strerror(errno));
            ++failures;
            continue;
        }
        char buf[8] = {0};
        ssize_t n = read(fd, buf, 3);
        close(fd);
        if (n != 3 || memcmp(buf, "sec", 3) != 0) {
            printf("FAIL: content via %s mismatch\n", via[i]);
            ++failures;
        }
    }
    // linkat(AT_SYMLINK_FOLLOW) 控制组：chroot 内绝对 symlink 须能按 guest 根解析并建硬链接。
    if (linkat(AT_FDCWD, "/t/lk_abs", AT_FDCWD, "/t/hard_ok", AT_SYMLINK_FOLLOW) != 0) {
        printf("FAIL: linkat(AT_SYMLINK_FOLLOW) on in-root symlink: %s\n", strerror(errno));
        ++failures;
    } else {
        fd = open("/t/hard_ok", O_RDONLY);
        char buf[8] = {0};
        ssize_t rn = (fd >= 0) ? read(fd, buf, 3) : -1;
        if (fd >= 0) close(fd);
        if (rn != 3 || memcmp(buf, "sec", 3) != 0) {
            printf("FAIL: content via linkat(AT_SYMLINK_FOLLOW) mismatch\n");
            ++failures;
        }
        unlink("/t/hard_ok");
    }
    // O_DIRECTORY 带非零 mode、以及 O_CREAT 带 S_IFREG 等 07777 以上位（POSIX open 忽略之）：
    // 回归 open_in_root 透传给 openat2 时误报 EINVAL。
    fd = open("/t", O_RDONLY | O_DIRECTORY, 0644);
    if (fd < 0) {
        printf("FAIL: open(/t, O_RDONLY|O_DIRECTORY, 0644): %s\n", strerror(errno));
        ++failures;
    } else {
        close(fd);
    }
    fd = open("/t/mode_mask.txt", O_CREAT | O_RDWR, S_IFREG | 0644);
    if (fd < 0) {
        printf("FAIL: open(O_CREAT, S_IFREG|0644): %s\n", strerror(errno));
        ++failures;
    } else {
        close(fd);
        unlink("/t/mode_mask.txt");
    }
    // O_NOFOLLOW 末段 symlink -> ELOOP 回归。
    errno = 0;
    if (open("/t/lk_abs", O_RDONLY | O_NOFOLLOW) >= 0 || errno != ELOOP) {
        printf("FAIL: O_NOFOLLOW on symlink should give ELOOP (errno=%d)\n", errno);
        ++failures;
    }

    // 路径版 utimensat（含 AT_FDCWD+""+AT_EMPTY_PATH 作用于 cwd）与 faccessat(AT_FDCWD,"",AT_EMPTY_PATH)
    struct timespec now[2] = {{0, 0}, {0, 0}};
    if (utimensat(AT_FDCWD, "/t/secret.txt", now, 0) != 0) {
        printf("FAIL: utimensat on regular file: %s\n", strerror(errno));
        ++failures;
    }
    if (utimensat(AT_FDCWD, "", now, AT_EMPTY_PATH) != 0) {
        printf("FAIL: utimensat(AT_FDCWD, \"\", AT_EMPTY_PATH): %s\n", strerror(errno));
        ++failures;
    }
    if (faccessat(AT_FDCWD, "", F_OK, AT_EMPTY_PATH) != 0) {
        printf("FAIL: faccessat(AT_FDCWD, \"\", AT_EMPTY_PATH): %s\n", strerror(errno));
        ++failures;
    }
    // truncate 对目录报 EISDIR（不误打开）
    errno = 0;
    if (truncate("/t", 0) == 0 || errno != EISDIR) {
        printf("FAIL: truncate on dir should be EISDIR (errno=%d)\n", errno);
        ++failures;
    }

    // chmod 正向回归：chroot 下经 /proc/self/fd magic link 实现（嵌套时穿透外层
    // procfs 的 FdLinkGen，见 ProcPath::chmod），普通文件与跟随符号链接都必须成功；
    // 刻意挑 bit 0x100 置位的指针地址回归 3 参 SYS_fchmodat 不误读 r(4) 作 AT_SYMLINK_NOFOLLOW。
    if (chmod("/t/secret.txt", 0600) != 0) {
        printf("FAIL: chmod on regular file: %s\n", strerror(errno));
        ++failures;
    }
    {
        char pbuf[512];
        char *p = (((uintptr_t)pbuf & 0x100) != 0) ? pbuf : (pbuf + 256);
        strcpy(p, "/t/lk_abs");
        if (chmod(p, 0600) != 0) {
            printf("FAIL: chmod on symlink with bit 0x100 addr: %s\n", strerror(errno));
            ++failures;
        }
    }
    if (fchmodat(AT_FDCWD, "/t/secret.txt", 0600, AT_SYMLINK_NOFOLLOW) != 0) {
        printf("FAIL: fchmodat(AT_SYMLINK_NOFOLLOW) on regular file: %s\n", strerror(errno));
        ++failures;
    }
    errno = 0;
    if (fchmodat(AT_FDCWD, "/t/lk_abs", 0600, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOTSUP) {
        printf("FAIL: fchmodat(AT_SYMLINK_NOFOLLOW) on symlink should be ENOTSUP (errno=%d)\n", errno);
        ++failures;
    }

    // readlink 语义：非符号链接 EINVAL；符号链接原样返回 target 字符串
    //（与 chroot(2) 一致，guest 再 open 该 target 时才被重定回 guest 根）。
    char lkbuf[64];
    errno = 0;
    if (readlink("/t/secret.txt", lkbuf, sizeof(lkbuf)) >= 0 || errno != EINVAL) {
        printf("FAIL: readlink on regular file should be EINVAL (errno=%d)\n", errno);
        ++failures;
    }
    ssize_t n = readlink("/t/lk_abs", lkbuf, sizeof(lkbuf) - 1);
    if (n != (ssize_t)strlen("/t/secret.txt") || strncmp(lkbuf, "/t/secret.txt", (size_t)n) != 0) {
        printf("FAIL: readlink should return raw target string\n");
        ++failures;
    }

    // 外部继承 fd（如重定向 stdin）经 /proc/self/fd/N 以 O_PATH 重开后仍须保持 external 隔离，
    // 不得借二次重开提权或修改元数据（仅非 TTY 下成立，避免交互终端 --pty 手动跑误报）。
    if (!isatty(0)) {
        int pfd = open("/proc/self/fd/0", O_PATH);
        if (pfd >= 0) {
            char ppath[64];
            snprintf(ppath, sizeof(ppath), "/proc/self/fd/%d", pfd);
            errno = 0;
            int wfd = open(ppath, O_RDWR | O_TRUNC);
            if (wfd >= 0 || errno != EACCES) {
                printf("FAIL: reopen external O_PATH fd with O_RDWR|O_TRUNC should fail EACCES (fd=%d errno=%d)\n",
                       wfd, errno);
                if (wfd >= 0) close(wfd);
                ++failures;
            }
            errno = 0;
            if (chmod(ppath, 0600) == 0) {
                printf("FAIL: chmod on reopened external fd should fail\n");
                ++failures;
            }
            close(pfd);
        }
    }

    // /dev/tty、/dev/ptmx 以 O_PATH 打开后再经 /proc/self/fd/N 重开不得绕过虚拟设备隔离。
    {
        if (!isatty(0)) {
            int tp = open("/dev/tty", O_PATH);
            if (tp >= 0) {
                char ppath[64];
                snprintf(ppath, sizeof(ppath), "/proc/self/fd/%d", tp);
                errno = 0;
                int tfd = open(ppath, O_RDWR);
                if (tfd >= 0 || errno != ENXIO) {
                    printf("FAIL: reopen O_PATH /dev/tty without ctty should fail ENXIO (fd=%d errno=%d)\n",
                           tfd, errno);
                    if (tfd >= 0) close(tfd);
                    ++failures;
                }
                close(tp);
            }
        }
        int mp = open("/dev/ptmx", O_PATH);
        if (mp >= 0) {
            char ppath[64];
            snprintf(ppath, sizeof(ppath), "/proc/self/fd/%d", mp);
            int mfd = open(ppath, O_RDWR | O_NOCTTY);
            if (mfd < 0) {
                printf("FAIL: reopen O_PATH /dev/ptmx via /proc/self/fd: %s\n", strerror(errno));
                ++failures;
            } else {
                int ptn = -1;
                if (ioctl(mfd, TIOCGPTN, &ptn) != 0 || ptn < 0) {
                    printf("FAIL: TIOCGPTN on reopened /dev/ptmx: %s\n", strerror(errno));
                    ++failures;
                } else {
                    char spath[64];
                    snprintf(spath, sizeof(spath), "/dev/pts/%d", ptn);
                    struct stat pst;
                    if (stat(spath, &pst) != 0) {
                        printf("FAIL: reopened /dev/ptmx slave %s missing in virtual /dev/pts: %s\n",
                               spath, strerror(errno));
                        ++failures;
                    }
                }
                close(mfd);
            }
            close(mp);
        }
    }

    // procfs 与 fchmod 边界回归：/proc/self/exe 禁 O_TRUNC、/proc/self/fd/<reg> 禁 O_DIRECTORY、
    // /proc 禁 O_CREAT、fchmod 放行 root 内普通 fd 并拒绝外部 fd 0。
    {
        errno = 0;
        int exefd = open("/proc/self/exe", O_RDONLY | O_TRUNC);
        if (exefd >= 0 || errno != ETXTBSY) {
            printf("FAIL: open(/proc/self/exe, O_RDONLY|O_TRUNC) should fail ETXTBSY (fd=%d errno=%d)\n",
                   exefd, errno);
            if (exefd >= 0) close(exefd);
            ++failures;
        }
        int rfd = open("/t/secret.txt", O_RDONLY);
        if (rfd >= 0) {
            if (fchmod(rfd, 0600) != 0) {
                printf("FAIL: fchmod on in-root regular fd: %s\n", strerror(errno));
                ++failures;
            }
            char rpath[64];
            snprintf(rpath, sizeof(rpath), "/proc/self/fd/%d", rfd);
            errno = 0;
            int dfd2 = open(rpath, O_RDONLY | O_DIRECTORY);
            if (dfd2 >= 0 || errno != ENOTDIR) {
                printf("FAIL: open(/proc/self/fd/<reg>, O_DIRECTORY) should fail ENOTDIR (fd=%d errno=%d)\n",
                       dfd2, errno);
                if (dfd2 >= 0) close(dfd2);
                ++failures;
            }
            close(rfd);
        }
        if (!isatty(0)) {
            errno = 0;
            if (fchmod(0, 0600) == 0 || errno != EROFS) {
                printf("FAIL: fchmod on external fd 0 should fail EROFS (errno=%d)\n", errno);
                ++failures;
            }
        }
        errno = 0;
        int cpfd = open("/proc", O_CREAT | O_RDONLY, 0644);
        if (cpfd >= 0 || errno != EISDIR) {
            printf("FAIL: open(/proc, O_CREAT|O_RDONLY) should fail EISDIR (fd=%d errno=%d)\n",
                   cpfd, errno);
            if (cpfd >= 0) close(cpfd);
            ++failures;
        }
    }

    // chroot 内通过 SCM_RIGHTS 传递目录 fd 与匿名管道：目录 fd 保留 guest 路径支持 fchdir，
    // 匿名管道不误标 external_（futimens 不返 EROFS）。
    {
        int sv[2], pfd[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0 && pipe(pfd) == 0) {
            int dfd = open("/t", O_RDONLY | O_DIRECTORY);
            if (dfd >= 0) {
                int send_fds[2] = {dfd, pfd[0]};
                char byte = 'x';
                struct iovec iov = {&byte, 1};
                union {
                    char buf[CMSG_SPACE(sizeof(send_fds))];
                    struct cmsghdr align;
                } u;
                memset(&u, 0, sizeof(u));
                struct msghdr msg;
                memset(&msg, 0, sizeof(msg));
                msg.msg_iov = &iov;
                msg.msg_iovlen = 1;
                msg.msg_control = u.buf;
                msg.msg_controllen = sizeof(u.buf);
                struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
                cmsg->cmsg_level = SOL_SOCKET;
                cmsg->cmsg_type = SCM_RIGHTS;
                cmsg->cmsg_len = CMSG_LEN(sizeof(send_fds));
                memcpy(CMSG_DATA(cmsg), send_fds, sizeof(send_fds));
                if (sendmsg(sv[0], &msg, 0) == 1) {
                    char rbyte = 0;
                    struct iovec riov = {&rbyte, 1};
                    union {
                        char buf[CMSG_SPACE(sizeof(send_fds))];
                        struct cmsghdr align;
                    } ru;
                    memset(&ru, 0, sizeof(ru));
                    struct msghdr rmsg;
                    memset(&rmsg, 0, sizeof(rmsg));
                    rmsg.msg_iov = &riov;
                    rmsg.msg_iovlen = 1;
                    rmsg.msg_control = ru.buf;
                    rmsg.msg_controllen = sizeof(ru.buf);
                    if (recvmsg(sv[1], &rmsg, 0) == 1) {
                        struct cmsghdr *rc = CMSG_FIRSTHDR(&rmsg);
                        if (rc && rc->cmsg_level == SOL_SOCKET && rc->cmsg_type == SCM_RIGHTS) {
                            int rfds[2];
                            memcpy(rfds, CMSG_DATA(rc), sizeof(rfds));
                            char prev_cwd[64];
                            getcwd(prev_cwd, sizeof(prev_cwd));
                            if (fchdir(rfds[0]) != 0) {
                                printf("FAIL: fchdir on SCM_RIGHTS dirfd: %s\n", strerror(errno));
                                ++failures;
                            } else {
                                char now_cwd[64];
                                if (!getcwd(now_cwd, sizeof(now_cwd)) || strcmp(now_cwd, "/t") != 0) {
                                    printf("FAIL: getcwd after SCM_RIGHTS fchdir got '%s'\n", now_cwd);
                                    ++failures;
                                }
                                chdir(prev_cwd);
                            }
                            errno = 0;
                            if (futimens(rfds[1], NULL) != 0 && errno == EROFS) {
                                printf("FAIL: futimens on SCM_RIGHTS pipe should not fail EROFS\n");
                                ++failures;
                            }
                            close(rfds[0]);
                            close(rfds[1]);
                        } else {
                            printf("FAIL: SCM_RIGHTS cmsg missing\n");
                            ++failures;
                        }
                    } else {
                        printf("FAIL: SCM_RIGHTS recvmsg: %s\n", strerror(errno));
                        ++failures;
                    }
                } else {
                    printf("FAIL: SCM_RIGHTS sendmsg: %s\n", strerror(errno));
                    ++failures;
                }
                close(dfd);
            }
            close(pfd[0]);
            close(pfd[1]);
            close(sv[0]);
            close(sv[1]);
        }
    }

    if (failures == 0) {
        printf("ALL_PASS\n");
        return 0;
    }
    printf("TOTAL_FAILURES=%d\n", failures);
    return 1;
}
