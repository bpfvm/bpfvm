// test_unix_sock.c — 验证 bpfvm 的 AF_UNIX pathname socket。
// 覆盖：socket/bind/listen/connect/accept/send/recv + getsockname/getpeername 的
// 地址往返（sun_path 应与 bind 时一致——chroot 前缀转换对称性的回归）、小缓冲
// getsockname 的越界回归，以及抽象命名空间（sun_path[0]='\0'）的透传。
// 另注册 chroot 变体（CMakeLists 的 BPF_ROOT_TESTS），rootfs 相关适配见各节注释。

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stddef.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>

/* chroot rootfs 可能没有 /tmp：bind 落在 rootfs/tmp，遇 ENOENT 先建目录再试。
 * 非 chroot 时 /tmp 已存在，首次 bind 直接成功，不会走到 mkdir。 */
static int bind_or_mkdir(int fd, const struct sockaddr_un *addr)
{
    if (bind(fd, (const struct sockaddr *)addr, sizeof(*addr)) == 0) {
        return 0;
    }
    if (errno == ENOENT && (mkdir("/tmp", 0777) == 0 || errno == EEXIST)
        && bind(fd, (const struct sockaddr *)addr, sizeof(*addr)) == 0) {
        return 0;
    }
    return -1;
}

int main(void)
{
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    /* 路径要短：chroot 变体的 rootfs 前缀约 80 字符，加本路径后须仍在
     * sun_path(108) 内。 */
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/tus_%d", getpid());
    unlink(addr.sun_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket l"); return 1; }
    if (bind_or_mkdir(lfd, &addr) < 0) {
        fprintf(stderr, "bind main failed: path=%s errno=%d\n", addr.sun_path, errno);
        return 1;
    }
    if (listen(lfd, 1) < 0) { perror("listen"); return 1; }

    int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cfd < 0) { perror("socket c"); return 1; }
    if (connect(cfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("connect"); return 1; }

    struct sockaddr_un mine = {0}, peer = {0};
    socklen_t mlen = sizeof(mine), plen = sizeof(peer);
    if (getsockname(lfd, (struct sockaddr*)&mine, &mlen) < 0) { perror("getsockname"); return 1; }
    if (strcmp(mine.sun_path, addr.sun_path) != 0) {
        fprintf(stderr, "FAIL: getsockname='%s' want '%s'\n", mine.sun_path, addr.sun_path);
        return 1;
    }
    if (getpeername(cfd, (struct sockaddr*)&peer, &plen) < 0) { perror("getpeername"); return 1; }
    if (strcmp(peer.sun_path, addr.sun_path) != 0) {
        fprintf(stderr, "FAIL: getpeername='%s' want '%s'\n", peer.sun_path, addr.sun_path);
        return 1;
    }

    const char *msg = "ping";
    if (send(cfd, msg, strlen(msg), 0) != (ssize_t)strlen(msg)) { perror("send"); return 1; }
    struct sockaddr_un from = {0};
    socklen_t flen = sizeof(from);
    int afd = accept(lfd, (struct sockaddr*)&from, &flen);
    if (afd < 0) { perror("accept"); return 1; }

    char buf[64] = {0};
    if (recv(afd, buf, sizeof(buf) - 1, 0) < 0) { perror("recv"); return 1; }
    if (strcmp(buf, "ping") != 0) {
        fprintf(stderr, "FAIL: server got '%s'\n", buf);
        return 1;
    }
    const char *reply = "pong";
    if (send(afd, reply, strlen(reply), 0) != (ssize_t)strlen(reply)) { perror("send reply"); return 1; }
    memset(buf, 0, sizeof(buf));
    if (recv(cfd, buf, sizeof(buf) - 1, 0) < 0) { perror("recv client"); return 1; }
    if (strcmp(buf, "pong") != 0) {
        fprintf(stderr, "FAIL: client got '%s'\n", buf);
        return 1;
    }
    close(afd);
    close(cfd);
    close(lfd);
    unlink(addr.sun_path);

    /* 回归：getsockname 传入小于 sockaddr_un(110) 但装得下 root 前缀的缓冲。
     * chroot 下宿主路径长于缓冲：内核只写 min(容量,记录长度) 字节而 *len 报
     * 完整记录长度，VM 剥前缀时的扫描/清零越过写入范围会破坏缓冲外内存。
     * 定长 21 字符路径保证各变体的 rootfs 前缀下必然截断（recorded = 前缀+24
     * > 96，且前缀 <= 94 装得进可见区）。 */
    struct sockaddr_un saddr = {0};
    saddr.sun_family = AF_UNIX;
    snprintf(saddr.sun_path, sizeof(saddr.sun_path), "/tmp/tusb_%07d_pad", getpid());
    unlink(saddr.sun_path);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket sb"); return 1; }
    if (bind_or_mkdir(sfd, &saddr) < 0) { perror("bind sb"); return 1; }

    struct { char buf[96]; unsigned char guard[96]; } sb;
    memset(sb.guard, 0xAA, sizeof(sb.guard));
    socklen_t slen = sizeof(sb.buf);
    if (getsockname(sfd, (struct sockaddr*)&sb.buf, &slen) < 0) { perror("getsockname sb"); return 1; }
    sa_family_t fam = AF_UNIX;
    if (memcmp(sb.buf, &fam, sizeof(fam)) != 0 || sb.buf[sizeof(fam)] != '/') {
        fprintf(stderr, "FAIL: small-buffer getsockname family/path\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(sb.guard); i++) {
        if (sb.guard[i] != 0xAA) {
            fprintf(stderr, "FAIL: small-buffer getsockname clobbered adjacent memory\n");
            return 1;
        }
    }
    /* 极短缓冲（小于宿主 --root 前缀长度）：既不得泄漏宿主前缀，又要保留截断后的真实 guest 长度 */
    struct { char buf[8]; unsigned char guard[8]; } tb;
    memset(tb.guard, 0x55, sizeof(tb.guard));
    socklen_t tlen = sizeof(tb.buf);
    if (getsockname(sfd, (struct sockaddr*)&tb.buf, &tlen) < 0) { perror("getsockname tb"); return 1; }
    socklen_t expect_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(saddr.sun_path) + 1);
    if (memcmp(tb.buf, &fam, sizeof(fam)) != 0 ||
        memcmp(tb.buf + sizeof(fam), "/tmp/t", 6) != 0 ||
        tlen != expect_len) {
        fprintf(stderr, "FAIL: tiny-buffer getsockname leaked prefix or bad len (%u vs %u)\n",
                (unsigned)tlen, (unsigned)expect_len);
        return 1;
    }
    for (size_t i = 0; i < sizeof(tb.guard); i++) {
        if (tb.guard[i] != 0x55) {
            fprintf(stderr, "FAIL: tiny-buffer getsockname clobbered guard\n");
            return 1;
        }
    }
    close(sfd);
    unlink(saddr.sun_path);

    /* 抽象名不经文件系统、宿主全局（chroot 不隔离）：普通/chroot 两个 ctest 条目
     * 并发跑，guest pid 在各 VM 里都从小号起、无法去重，用单调钟纳秒做唯一后缀。 */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    struct sockaddr_un aaddr = {0};
    aaddr.sun_family = AF_UNIX;
    snprintf(aaddr.sun_path + 1, sizeof(aaddr.sun_path) - 1, "test_unix_sock_abs_%lld",
             (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(aaddr.sun_path + 1);
    int alf = socket(AF_UNIX, SOCK_STREAM, 0);
    if (alf < 0) { perror("socket abstract"); return 1; }
    if (bind(alf, (struct sockaddr*)&aaddr, alen) < 0) { perror("bind abstract"); return 1; }
    if (listen(alf, 1) < 0) { perror("listen abstract"); return 1; }
    int acf = socket(AF_UNIX, SOCK_STREAM, 0);
    if (acf < 0) { perror("socket abstract c"); return 1; }
    if (connect(acf, (struct sockaddr*)&aaddr, alen) < 0) { perror("connect abstract"); return 1; }
    if (send(acf, "a", 1, 0) != 1) { perror("send abstract"); return 1; }
    int aaf = accept(alf, NULL, NULL);
    if (aaf < 0) { perror("accept abstract"); return 1; }
    if (recv(aaf, buf, 1, 0) != 1) { perror("recv abstract"); return 1; }
    close(aaf);
    close(acf);
    close(alf);

    /* chroot 下 AF_UNIX 路径的 symlink 钳制（openat2 RESOLVE_IN_ROOT 语义，绝对
     * target 重定 guest 根）。非 chroot 模式下宿主路径直通，/tmp 内自建 symlink
     * 的重定/阻断断言同样成立（target 即宿主视角）。 */
    {
        char lnkc[64], lnkd[64], lnk_dg[64], lnk_esc[64];
        snprintf(lnkc, sizeof(lnkc), "/tmp/tus_lnkc_%d", getpid());
        snprintf(lnkd, sizeof(lnkd), "/tmp/tus_d_%d", getpid());
        snprintf(lnk_dg, sizeof(lnk_dg), "/tmp/tus_lnk_d_%d", getpid());
        snprintf(lnk_esc, sizeof(lnk_esc), "/tmp/tus_lnk_e_%d", getpid());

        /* 控制组（兼逃逸检测）：绝对 target 指向 guest 内已 bind 的 socket，connect
         * 经 symlink 必须成功（重定语义，非一刀切拒绝）。chroot 变体下它同时是
         * 逃逸检测：bind 创建的 socket 落在 rootfs 内、宿主同名路径不存在，若
         * connect 物理跟随 symlink 逃到宿主侧则必然 ENOENT 失败。 */
        struct sockaddr_un raddr = {0};
        raddr.sun_family = AF_UNIX;
        snprintf(raddr.sun_path, sizeof(raddr.sun_path), "/tmp/tusr_%d", getpid());
        unlink(raddr.sun_path);
        int rfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (rfd < 0) { perror("socket r"); return 1; }
        if (bind_or_mkdir(rfd, &raddr) < 0) { perror("bind r"); return 1; }
        if (listen(rfd, 1) < 0) { perror("listen r"); return 1; }
        unlink(lnkc);
        if (symlink(raddr.sun_path, lnkc) != 0) {
            perror("symlink c"); return 1;
        }
        struct sockaddr_un laddr = {0};
        laddr.sun_family = AF_UNIX;
        strcpy(laddr.sun_path, lnkc);
        int lcf = socket(AF_UNIX, SOCK_STREAM, 0);
        if (lcf < 0) { perror("socket lc"); return 1; }
        if (connect(lcf, (struct sockaddr*)&laddr, sizeof(laddr)) < 0) {
            fprintf(stderr, "FAIL: connect via absolute-target symlink: errno=%d\n", errno);
            return 1;
        }
        close(lcf);
        close(rfd);

        /* bind 经中间段 symlink：绝对 target 重定后，socket 文件须落在 guest 视角
         * 的原路径（/tmp），guest 可 unlink 之；逃逸则宿主侧创建、guest 内不可达。 */
        unlink(lnkd);
        if (symlink("/tmp", lnkd) != 0) {
            perror("symlink d"); return 1;
        }
        struct sockaddr_un baddr = {0};
        baddr.sun_family = AF_UNIX;
        snprintf(baddr.sun_path, sizeof(baddr.sun_path), "/tmp/b_%d.sock", getpid());
        unlink(baddr.sun_path);
        snprintf(baddr.sun_path, sizeof(baddr.sun_path), "%s/b_%d.sock", lnkd, getpid());
        int bfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (bfd < 0) { perror("socket b"); return 1; }
        if (bind(bfd, (struct sockaddr*)&baddr, sizeof(baddr)) < 0) {
            fprintf(stderr, "FAIL: bind via intermediate symlink: errno=%d\n", errno);
            return 1;
        }
        close(bfd);
        snprintf(baddr.sun_path, sizeof(baddr.sun_path), "/tmp/b_%d.sock", getpid());
        if (unlink(baddr.sun_path) != 0) {
            fprintf(stderr, "FAIL: bound socket not at redirected guest path: errno=%d\n", errno);
            return 1;
        }

        /* sendto 的目标地址经 symlink。控制组（两种模式都跑）：经 symlink 向
         * guest 内已 bind 的 DGRAM socket sendto 必须成功。逃逸组（仅 chroot
         * 变体，BPFVM_CHROOT 注入；非 chroot 模式下指向宿主 /dev/log 是合法
         * 发送，无确定结果）：chroot 语义重定到 guest /dev/log（rootfs 内不
         * 存在）-> ENOENT；若物理逃逸且宿主有 logger 则报文送达宿主。 */
        struct sockaddr_un dgaddr = {0};
        dgaddr.sun_family = AF_UNIX;
        snprintf(dgaddr.sun_path, sizeof(dgaddr.sun_path), "/tmp/tusd_%d", getpid());
        unlink(dgaddr.sun_path);
        int dfd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (dfd < 0) { perror("socket dgram"); return 1; }
        if (bind_or_mkdir(dfd, &dgaddr) < 0) { perror("bind dgram"); return 1; }
        unlink(lnk_dg);
        if (symlink(dgaddr.sun_path, lnk_dg) != 0) {
            perror("symlink dgram"); return 1;
        }
        struct sockaddr_un dls = {0};
        dls.sun_family = AF_UNIX;
        strcpy(dls.sun_path, lnk_dg);
        if (sendto(dfd, "ok", 2, 0, (struct sockaddr*)&dls, sizeof(dls)) != 2) {
            fprintf(stderr, "FAIL: sendto via in-root symlink: errno=%d\n", errno);
            return 1;
        }
        unlink(lnk_dg);
        if (getenv("BPFVM_CHROOT")) {
            unlink(lnk_esc);
            if (symlink("/dev/log", lnk_esc) != 0) {
                perror("symlink esc"); return 1;
            }
            struct sockaddr_un els = {0};
            els.sun_family = AF_UNIX;
            strcpy(els.sun_path, lnk_esc);
            errno = 0;
            if (sendto(dfd, "x", 1, 0, (struct sockaddr*)&els, sizeof(els)) >= 0 || errno != ENOENT) {
                fprintf(stderr, "FAIL: sendto via escape symlink should be ENOENT, got errno=%d\n", errno);
                return 1;
            }
            unlink(lnk_esc);
        }
        close(dfd);
        unlink(raddr.sun_path);
        unlink(dgaddr.sun_path);
        unlink(lnkc);
        unlink(lnkd);
    }

    printf("test_unix_sock OK\n");
    return 0;
}
