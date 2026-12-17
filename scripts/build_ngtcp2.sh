#!/bin/bash
# 构建 ngtcp2 for BPF（root/lib/libngtcp2.{a,so} + libngtcp2_crypto_ossl.{a,so} +
# root/include/ngtcp2/ + .pc）。QUIC 传输层实现（纯 C），crypto/ossl 后端走
# OpenSSL >= 3.5 的 SSL_set_quic_tls_cbs 接口，curl --with-ngtcp2 依赖。
# 源码浅克隆 ngtcp2 v1.26.0 到 thirdparty/ngtcp2/。
# 依赖：基础构建 + openssl 组件（3.5 分支）。
set -e
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
make_ld_wrapper
require_base

NGTCP2_DIR="${ROOT_DIR}/thirdparty/ngtcp2"
PREFIX="${ROOT_DIR}/root"
BUILD_DIR="${ROOT_DIR}/build/ngtcp2"

[ -f "${PREFIX}/lib/libssl.a" ] || {
    echo "错误: 缺少 root/lib/libssl.a，先运行 ./scripts/build_root.sh openssl" >&2
    exit 1
}

clone_if_missing "${NGTCP2_DIR}" https://github.com/ngtcp2/ngtcp2.git v1.26.0

if [ ! -f "${NGTCP2_DIR}/configure" ]; then
    (cd "${NGTCP2_DIR}" && autoreconf -i)
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
cd "${BUILD_DIR}"

echo "=== ngtcp2: configure ==="
#   PKG_CONFIG_LIBDIR：限定只搜 root/lib/pkgconfig（含 openssl.pc，指向我们的
#   libssl/libcrypto），避免 configure 探测到宿主的 openssl。
#   --with-openssl：启用 libngtcp2_crypto_ossl（configure 用 SSL_set_quic_tls_cbs
#   编译探测确认 QUIC 接口存在）。
#   栈 64KB：crypto/conn 状态机函数局部缓冲超默认 16KB（与 nghttp2 同因）。
NGTCP2_CFLAGS="${CFLAGS_NOG/${STACK_FLAG}/-mllvm -bpf-stack-size=65536}"
CC="clang" \
CFLAGS="${NGTCP2_CFLAGS}" \
LDFLAGS="${COMMON_LDFLAGS} -L${PREFIX}/lib" \
LIBS="-l:libc.so" \
PKG_CONFIG_LIBDIR="${PREFIX}/lib/pkgconfig" \
"${NGTCP2_DIR}/configure" --host=bpf-unknown-linux \
    --prefix="/" \
    --enable-lib-only --disable-shared --disable-cryptotest \
    --with-openssl

echo "=== ngtcp2: make ==="
make -j"${JOBS}"
make install DESTDIR="${PREFIX}"
rm -f "${PREFIX}/lib/libngtcp2.la" "${PREFIX}/lib/libngtcp2_crypto_ossl.la"
relocate_pc "${PREFIX}/lib/pkgconfig/libngtcp2.pc" \
    "${PREFIX}/lib/pkgconfig/libngtcp2_crypto_ossl.pc"

echo "=== ngtcp2: 合成 .so ==="
# shared.c（crypto 公共层）自 v1.x 起直接编入各后端库，无独立 libngtcp2_crypto
synth_so libngtcp2
synth_so libngtcp2_crypto_ossl -l:libngtcp2.so
echo "done: root/lib/libngtcp2{,_crypto_ossl}.{a,so} + include/ngtcp2/ (git $(git -C "${NGTCP2_DIR}" log -1 --format=%h))"
