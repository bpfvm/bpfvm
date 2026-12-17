#!/bin/bash
# 构建 nghttp3 for BPF（root/lib/libnghttp3.{a,so} + root/include/nghttp3/ +
# root/lib/pkgconfig/libnghttp3.pc）。HTTP/3 协议实现（纯 C，QUIC 之上的 HTTP 层），
# curl --with-nghttp3 依赖。源码浅克隆 nghttp3 v1.19.0 到 thirdparty/nghttp3/。
# 依赖：基础构建。
set -e
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
make_ld_wrapper
require_base

NGHTTP3_DIR="${ROOT_DIR}/thirdparty/nghttp3"
PREFIX="${ROOT_DIR}/root"
BUILD_DIR="${ROOT_DIR}/build/nghttp3"

clone_if_missing "${NGHTTP3_DIR}" https://github.com/ngtcp2/nghttp3.git v1.19.0

# lib/sfparse 是 git 子模块（RFC 8941 结构化字段解析，nghttp3_http.c 包含它），
# 浅克隆不自动拉取
if [ ! -f "${NGHTTP3_DIR}/lib/sfparse/sfparse.h" ]; then
    git -C "${NGHTTP3_DIR}" submodule update --init --depth 1 lib/sfparse
fi

if [ ! -f "${NGHTTP3_DIR}/configure" ]; then
    (cd "${NGHTTP3_DIR}" && autoreconf -i)
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
cd "${BUILD_DIR}"

echo "=== nghttp3: configure ==="
#   栈 64KB：qpack/帧解析函数局部缓冲超默认 16KB（与 nghttp2 同因）。
NGHTTP3_CFLAGS="${CFLAGS_NOG/${STACK_FLAG}/-mllvm -bpf-stack-size=65536}"
CC="clang" \
CFLAGS="${NGHTTP3_CFLAGS}" \
LDFLAGS="${COMMON_LDFLAGS} -L${PREFIX}/lib" \
LIBS="-l:libc.so" \
"${NGHTTP3_DIR}/configure" --host=bpf-unknown-linux \
    --prefix="/" \
    --enable-lib-only --disable-shared

echo "=== nghttp3: make ==="
make -j"${JOBS}"
make install DESTDIR="${PREFIX}"
rm -f "${PREFIX}/lib/libnghttp3.la"
relocate_pc "${PREFIX}/lib/pkgconfig/libnghttp3.pc"

echo "=== nghttp3: 合成 libnghttp3.so ==="
synth_so libnghttp3
echo "done: root/lib/libnghttp3.{a,so} + include/nghttp3/ (git $(git -C "${NGHTTP3_DIR}" log -1 --format=%h))"
