/* recvmmsg/sendmmsg：UDP 回环批量收发。curl 的 QUIC 层依赖 recvmmsg。
 * 覆盖：批量收满、部分收（EAGAIN 收尾）、超时返回 -EAGAIN、timeout 剩余时间
 * 写回调用者 timespec（原生内核语义，musl LP64 直传指针）、sendmmsg 多条发送、
 * 跨块（>16）+MSG_WAITFORONE、vlen=0、raw syscall 直调 sendmmsg（musl LP64 的
 * sendmmsg 是用户态 sendmsg 模拟，不打 syscall，直调才走 VM 的 do_sendmmsg）。 */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int fails;

#define CHECK(cond, name)                                          \
    do {                                                           \
        if (!(cond)) {                                             \
            printf("FAIL %s (errno=%d)\n", name, errno);           \
            fails++;                                               \
        }                                                          \
    } while (0)

int main(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0);
    int b = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(a >= 0 && b >= 0, "socket");

    struct sockaddr_in aa = {0}, bb = {0};
    aa.sin_family = AF_INET;
    aa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bb = aa;
    CHECK(bind(a, (struct sockaddr *)&aa, sizeof(aa)) == 0, "bind a");
    CHECK(bind(b, (struct sockaddr *)&bb, sizeof(bb)) == 0, "bind b");

    struct sockaddr_in la = {0}, lb = {0};
    socklen_t ll = sizeof(la);
    CHECK(getsockname(a, (struct sockaddr *)&la, &ll) == 0, "getsockname a");
    ll = sizeof(lb);
    CHECK(getsockname(b, (struct sockaddr *)&lb, &ll) == 0, "getsockname b");

    /* sendmmsg: b -> a 发两条 */
    struct mmsghdr sm[2];
    char m0[] = "hello0";
    char m1[] = "hello1";
    struct iovec siov0 = {m0, sizeof(m0) - 1};
    struct iovec siov1 = {m1, sizeof(m1) - 1};
    memset(sm, 0, sizeof(sm));
    sm[0].msg_hdr.msg_name = &la;
    sm[0].msg_hdr.msg_namelen = sizeof(la);
    sm[0].msg_hdr.msg_iov = &siov0;
    sm[0].msg_hdr.msg_iovlen = 1;
    sm[1].msg_hdr.msg_name = &la;
    sm[1].msg_hdr.msg_namelen = sizeof(la);
    sm[1].msg_hdr.msg_iov = &siov1;
    sm[1].msg_hdr.msg_iovlen = 1;
    int ns = sendmmsg(b, sm, 2, 0);
    CHECK(ns == 2, "sendmmsg count");
    CHECK(sm[0].msg_len == sizeof(m0) - 1, "sendmmsg len0");

    /* recvmmsg 一次收 3 条（实际只有 2 条，第 3 次 EAGAIN 收尾）。
     * 注意宿主内核（6.12）的 recvmmsg 超时只在迭代之间检查：部分批次时
     * 最后一次阻塞 recv 不受 deadline 约束（无 MSG_WAITFORONE 会卡死），
     * 用 SO_RCVTIMEO 兜底让两侧都确定返回。 */
    struct timeval rto = {0, 500000};
    CHECK(setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof(rto)) == 0,
          "setsockopt SO_RCVTIMEO");
    struct mmsghdr rm[3];
    char r0[64] = {0}, r1[64] = {0}, r2[64] = {0};
    struct iovec riov[3] = {{r0, sizeof(r0)}, {r1, sizeof(r1)}, {r2, sizeof(r2)}};
    struct sockaddr_in src;
    memset(rm, 0, sizeof(rm));
    for (int i = 0; i < 3; i++) {
        rm[i].msg_hdr.msg_name = &src;
        rm[i].msg_hdr.msg_namelen = sizeof(src);
        rm[i].msg_hdr.msg_iov = &riov[i];
        rm[i].msg_hdr.msg_iovlen = 1;
    }
    struct timespec ts = {1, 0};
    int nr = recvmmsg(a, rm, 3, 0, &ts);
    CHECK(nr == 2, "recvmmsg count");
    /* 第 3 条阻塞 SO_RCVTIMEO(500ms) 后收尾，内核把剩余时间(~500ms<1s)写回 ts */
    CHECK(ts.tv_sec == 0, "recvmmsg timeout writeback");
    CHECK(rm[0].msg_len == 6 && strcmp(r0, "hello0") == 0, "recvmmsg m0");
    CHECK(rm[1].msg_len == 6 && strcmp(r1, "hello1") == 0, "recvmmsg m1");
    CHECK(src.sin_port == lb.sin_port, "recvmmsg src port");

    /* 空收带超时 -> -EAGAIN。VM 侧 poll 首包超时返回 EAGAIN；宿主侧 SO_RCVTIMEO
     * 兜底（且 ptrace/信号打断可能泄漏 ERESTART* 重启码 512..516，一并容忍）。 */
    memset(rm, 0, sizeof(rm));
    rm[0].msg_hdr.msg_iov = &riov[0];
    rm[0].msg_hdr.msg_iovlen = 1;
    struct timespec ts2 = {0, 100 * 1000 * 1000};
    nr = recvmmsg(a, rm, 1, 0, &ts2);
    CHECK(nr == -1 && (errno == EAGAIN || errno == EINTR ||
                       (errno >= 512 && errno <= 516)),
          "recvmmsg timeout EAGAIN");

    /* vlen=0：VM 与内核都直接返回 0，不碰 msgvec */
    CHECK(recvmmsg(a, rm, 0, 0, NULL) == 0, "recvmmsg vlen 0");
    CHECK(syscall(__NR_sendmmsg, b, sm, 0, 0) == 0, "sendmmsg vlen 0");

    /* 跨块（vlen>16）+MSG_WAITFORONE：内核语义是整次调用收到首条后全部非阻塞，
     * 17 条应立即排干返回 17；若后续块错误地重新阻塞，会被 SO_RCVTIMEO 截断
     * 少收（VM 分块实现 vs 内核单次调用的分界回归测试）。 */
    char wpay[17][8];
    for (int i = 0; i < 17; i++) {
        memcpy(wpay[i], "w00", 4);
        wpay[i][1] = (char)('0' + i / 10);
        wpay[i][2] = (char)('0' + i % 10);
        CHECK(sendto(b, wpay[i], 4, 0, (struct sockaddr *)&la, sizeof(la)) == 4,
              "waitforone sendto");
    }
    struct mmsghdr wm[32];
    char wbuf[32][8];
    struct iovec wiov[32];
    memset(wm, 0, sizeof(wm));
    for (int i = 0; i < 32; i++) {
        wiov[i].iov_base = wbuf[i];
        wiov[i].iov_len = sizeof(wbuf[i]);
        wm[i].msg_hdr.msg_iov = &wiov[i];
        wm[i].msg_hdr.msg_iovlen = 1;
    }
    nr = recvmmsg(a, wm, 32, MSG_WAITFORONE, NULL);
    CHECK(nr == 17, "recvmmsg waitforone count");
    CHECK(nr > 0 && wm[nr - 1].msg_len == 4, "recvmmsg waitforone last len");

    /* raw syscall 直调 sendmmsg：见文件头注释（glibc 宿主侧直连内核 sendmmsg） */
    struct mmsghdr sm2[2];
    char m2[] = "hello2", m3[] = "hello3";
    struct iovec siov2[2] = {{m2, sizeof(m2) - 1}, {m3, sizeof(m3) - 1}};
    memset(sm2, 0, sizeof(sm2));
    for (int i = 0; i < 2; i++) {
        sm2[i].msg_hdr.msg_name = &la;
        sm2[i].msg_hdr.msg_namelen = sizeof(la);
        sm2[i].msg_hdr.msg_iov = &siov2[i];
        sm2[i].msg_hdr.msg_iovlen = 1;
    }
    long ns2 = syscall(__NR_sendmmsg, b, sm2, 2, 0);
    CHECK(ns2 == 2, "sendmmsg raw syscall count");
    CHECK(sm2[0].msg_len == 6 && sm2[1].msg_len == 6, "sendmmsg raw msg_len");
    memset(rm, 0, sizeof(rm));
    for (int i = 0; i < 2; i++) {
        rm[i].msg_hdr.msg_iov = &riov[i];
        rm[i].msg_hdr.msg_iovlen = 1;
    }
    nr = recvmmsg(a, rm, 2, 0, NULL);
    CHECK(nr == 2, "recvmmsg drain raw sendmmsg");
    CHECK(rm[0].msg_len == 6 && strncmp(r0, "hello2", 6) == 0,
          "recvmmsg hello2 payload");

    close(a);
    close(b);

    if (fails) {
        printf("%d failures\n", fails);
        return 1;
    }
    printf("recvmmsg ok\n");
    return 0;
}
