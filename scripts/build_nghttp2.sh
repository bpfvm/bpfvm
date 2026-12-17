#!/bin/bash
# 构建 nghttp2 for BPF（root/lib/libnghttp2.{a,so} + root/include/nghttp2/ +
# root/lib/pkgconfig/libnghttp2.pc）。HTTP/2 协议实现（纯 C），curl --with-nghttp2 依赖。
# 源码浅克隆 nghttp2 v1.71.0 到 thirdparty/nghttp2/。依赖：基础构建。
set -e
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
make_ld_wrapper
require_base

NGHTTP2_DIR="${ROOT_DIR}/thirdparty/nghttp2"
PREFIX="${ROOT_DIR}/root"
BUILD_DIR="${ROOT_DIR}/build/nghttp2"

clone_if_missing "${NGHTTP2_DIR}" https://github.com/nghttp2/nghttp2.git v1.71.0

# git 树不带生成的 configure（dist 包才有），autoreconf 补齐
if [ ! -f "${NGHTTP2_DIR}/configure" ]; then
    (cd "${NGHTTP2_DIR}" && autoreconf -i)
fi

# out-of-tree 构建，源码树保持干净
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
cd "${BUILD_DIR}"

echo "=== nghttp2: configure ==="
#   --enable-lib-only：只编 lib（app/examples/tests 需要 libev/libevent/python，全裁）。
#   LIBS 挂 libc.so：configure 的链接型探测（无 -c）裸链没有 libc 必挂。
#   --host：交叉模式，跳过运行型探测（BPF 二进制无法在宿主执行）。
#   栈 64KB：nghttp2_session_recv 等状态机函数局部缓冲超默认 16KB。
NGHTTP2_CFLAGS="${CFLAGS_NOG/${STACK_FLAG}/-mllvm -bpf-stack-size=65536}"
CC="clang" \
CFLAGS="${NGHTTP2_CFLAGS}" \
LDFLAGS="${COMMON_LDFLAGS} -L${PREFIX}/lib" \
LIBS="-l:libc.so" \
"${NGHTTP2_DIR}/configure" --host=bpf-unknown-linux \
    --prefix="/" \
    --enable-lib-only --disable-shared

echo "=== nghttp2: make ==="
make -j"${JOBS}"
make install DESTDIR="${PREFIX}"
rm -f "${PREFIX}/lib/libnghttp2.la"
relocate_pc "${PREFIX}/lib/pkgconfig/libnghttp2.pc"

echo "=== nghttp2: 合成 libnghttp2.so ==="
synth_so libnghttp2
echo "done: root/lib/libnghttp2.{a,so} + include/nghttp2/ (git $(git -C "${NGHTTP2_DIR}" log -1 --format=%h))"
