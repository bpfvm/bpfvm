/* BpfLibcallLower 的 with.overflow intrinsic lowering 回归测试。
 * volatile 实参防止常量折叠吃掉 intrinsic（折叠后测不到 pass 改写路径）。
 * 覆盖 i64/32/16 的 uadd/sadd/usub/ssub/umul/smul 及 INT_MIN*-1 等边界。 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

static int fails;

#define OVERFLOW_BUILTIN(name, expr, expect, var, expect_val)              \
    do {                                                                   \
        int _got = (expr);                                                 \
        if (_got != (expect) || (var) != (expect_val)) {                   \
            printf("FAIL %s: of=%d %s=%lld\n", name, _got, #var,           \
                   (long long)(var));                                      \
            fails++;                                                       \
        }                                                                  \
    } while (0)

int main(void) {
    volatile long long v3 = 3, v4 = 4, vbig = 0x100000000LL, vmin = INT64_MIN,
                       vm1 = -1, vmax = INT64_MAX, vm2 = INT64_MIN;
    volatile unsigned long long vuz = 0, vbigu = 0x100000000ULL, v2 = 2;
    volatile int vi100 = 100, vi200 = 200, vibig = 0x10000, vimax = INT32_MAX,
                 vimin = INT32_MIN, vneg1i = -1;
    volatile unsigned vumax = 0xFFFFFFFFu, v3u = 3, v7u = 7;
    volatile short vsbig = 30000, vs100 = 100, vs200 = 200;

    long long r;
    unsigned long long u;
    int ri;
    unsigned ui;
    short rs;

    OVERFLOW_BUILTIN("smul 3*4", __builtin_mul_overflow(v3, v4, &r) == 0, 1,
                     r, 12);
    OVERFLOW_BUILTIN("smul 2^32*2^32", __builtin_mul_overflow(vbig, vbig, &r),
                     1, r, r);
    OVERFLOW_BUILTIN("smul INT64_MIN*1",
                     __builtin_mul_overflow(vmin, (long long)1, &r) == 0, 1,
                     r, INT64_MIN);
    OVERFLOW_BUILTIN("smul INT64_MIN*-1",
                     __builtin_mul_overflow(vmin, vm1, &r), 1, r, r);
    OVERFLOW_BUILTIN("smul -1*INT64_MIN",
                     __builtin_mul_overflow(vm1, vmin, &r), 1, r, r);
    OVERFLOW_BUILTIN("smul INT64_MIN*2",
                     __builtin_mul_overflow(vmin, (long long)2, &r), 1, r, r);
    OVERFLOW_BUILTIN("smul -1*-1", __builtin_mul_overflow(vm1, vm1, &r) == 0,
                     1, r, 1);
    OVERFLOW_BUILTIN("umul 0*x",
                     __builtin_mul_overflow(vuz, 12345ULL, &u) == 0, 1, u, 0);
    OVERFLOW_BUILTIN("umul wrap", __builtin_mul_overflow(vbigu, vbigu, &u), 1,
                     u, 0);
    OVERFLOW_BUILTIN("umul 0x100000000*2",
                     __builtin_mul_overflow(0x100000000ULL, v2, &u) == 0, 1, u,
                     0x200000000ULL);
    OVERFLOW_BUILTIN("sadd MAX+1", __builtin_add_overflow(vmax, (long long)1, &r),
                     1, r, r);
    OVERFLOW_BUILTIN("sadd MAX-1",
                     __builtin_add_overflow(vmax, vm1, &r) == 0, 1,
                     r, INT64_MAX - 1);
    OVERFLOW_BUILTIN("sadd MIN+MIN", __builtin_add_overflow(vm2, vmin, &r), 1,
                     r, r);
    OVERFLOW_BUILTIN("ssub MIN-1", __builtin_sub_overflow(vm2, (long long)1, &r),
                     1, r, r);
    OVERFLOW_BUILTIN("ssub 5-3", __builtin_sub_overflow(v3 + 2, v3, &r) == 0, 1,
                     r, 2);
    OVERFLOW_BUILTIN("uadd ULLONG_MAX+1",
                     __builtin_add_overflow(ULLONG_MAX, 1ULL, &u), 1, u, u);
    OVERFLOW_BUILTIN("uadd 5+6", __builtin_add_overflow(5ULL, 6ULL, &u) == 0, 1,
                     u, 11);
    OVERFLOW_BUILTIN("usub 0-1", __builtin_sub_overflow(vuz, 1ULL, &u), 1, u, u);
    OVERFLOW_BUILTIN("usub 7-9", __builtin_sub_overflow(7ULL, 9ULL, &u), 1, u, u);
    OVERFLOW_BUILTIN("imul wrap", __builtin_mul_overflow(vibig, vibig, &ri), 1,
                     ri, ri);
    OVERFLOW_BUILTIN("imul 100*200",
                     __builtin_mul_overflow(vi100, vi200, &ri) == 0, 1, ri,
                     20000);
    OVERFLOW_BUILTIN("iadd MAX+1", __builtin_add_overflow(vimax, 1, &ri), 1,
                     ri, ri);
    OVERFLOW_BUILTIN("iadd MIN+MIN", __builtin_add_overflow(vimin, vimin, &ri),
                     1, ri, ri);
    OVERFLOW_BUILTIN("imul INT_MIN*-1", __builtin_mul_overflow(vimin, vneg1i, &ri),
                     1, ri, ri);
    OVERFLOW_BUILTIN("imul INT_MIN*1",
                     __builtin_mul_overflow(vimin, 1, &ri) == 0, 1, ri, INT32_MIN);
    OVERFLOW_BUILTIN("umul32 wrap", __builtin_mul_overflow(vumax, 2u, &ui), 1,
                     ui, ui);
    OVERFLOW_BUILTIN("umul32 3*7", __builtin_mul_overflow(v3u, v7u, &ui) == 0, 1,
                     ui, 21);
    OVERFLOW_BUILTIN("smul16 wrap", __builtin_mul_overflow(vsbig, vsbig, &rs), 1,
                     rs, rs);
    OVERFLOW_BUILTIN("smul16 100*200",
                     __builtin_mul_overflow(vs100, vs200, &rs) == 0, 1, rs,
                     20000);

    if (fails) {
        printf("%d failures\n", fails);
        return 1;
    }
    printf("overflow ok\n");
    return 0;
}
