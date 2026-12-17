#!/bin/bash
# 构建 curl for BPF（root/bin/curl，CLI 静态打入 libcurl + 全部依赖，自包含动态 PIE）。
# HTTP/1.1 + HTTP/2（nghttp2）+ HTTP/3（ngtcp2 + nghttp3 + OpenSSL 3.5 QUIC-TLS API）。
# 源码浅克隆 curl curl-8_23_0 到 thirdparty/curl/。
# 依赖：基础构建 + openssl(3.5) + zlib + nghttp2 + nghttp3 + ngtcp2 组件。
set -e
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
make_ld_wrapper

# 依赖组件产物检查（缺哪个提示构建哪个）
for f in libssl.a libcrypto.a libz.a libnghttp2.a libnghttp3.a libngtcp2.a \
         libngtcp2_crypto_ossl.a; do
    [ -f "${ROOT_DIR}/root/lib/${f}" ] || {
        echo "错误: 缺少 root/lib/${f}，先构建对应组件（openssl/zlib/nghttp2/nghttp3/ngtcp2）" >&2
        exit 1
    }
done

CURL_DIR="${ROOT_DIR}/thirdparty/curl"
PREFIX="${ROOT_DIR}/root"
BUILD_DIR="${ROOT_DIR}/build/curl"

clone_if_missing "${CURL_DIR}" https://github.com/curl/curl.git curl-8_23_0

if [ ! -f "${CURL_DIR}/configure" ]; then
    (cd "${CURL_DIR}" && autoreconf -i)
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
cd "${BUILD_DIR}"

CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
[ -f "${CA_BUNDLE}" ] || {
    echo "错误: 缺少 CA 包 ${CA_BUNDLE}（--with-ca-embed 的内嵌源）" >&2
    exit 1
}

echo "=== curl: configure ==="
#   PKG_CONFIG_LIBDIR：只搜 root/lib/pkgconfig，杜绝 configure 摸到宿主库
#   （curl 的 openssl/nghttp2/nghttp3/ngtcp2 检测走 pkg-config）。
#   --without-*：宿主机上装了的可选库（libpsl/brotli/zstd/idn2/ssh2）必须显式关掉，
#   否则 pkg-config 之外的默认探测路径仍可能命中宿主实现。
#   --with-ca-embed：CA 包内嵌进二进制（chroot/--root 下宿主路径不可达，运行时
#   零 CA 文件依赖；configure 的宏对缺文件只静默跳过，故上方先显式预检）。
#   栈 64KB：连接状态机等函数局部缓冲超默认 16KB（与 nghttp2 同因）。
CURL_CFLAGS="${CFLAGS_NOG/${STACK_FLAG}/-mllvm -bpf-stack-size=65536}"
CC="clang" \
CFLAGS="${CURL_CFLAGS}" \
LDFLAGS="${COMMON_LDFLAGS} -L${PREFIX}/lib" \
LIBS="-l:libc.so" \
PKG_CONFIG_LIBDIR="${PREFIX}/lib/pkgconfig" \
"${CURL_DIR}/configure" --host=bpf-unknown-linux \
    --prefix="/" \
    --with-openssl="${PREFIX}" \
    --with-nghttp2="${PREFIX}" \
    --with-nghttp3="${PREFIX}" \
    --with-ngtcp2="${PREFIX}" \
    --with-zlib="${PREFIX}" \
    --with-ca-embed="${CA_BUNDLE}" \
    --without-libpsl --without-brotli --without-zstd --without-libidn2 \
    --without-libssh2 --without-gssapi --without-librtmp \
    --disable-ldap --disable-ldaps --disable-manual --disable-shared

# curl 的 Makefile 在 make 期故意清空 LIBS（BLANK_AT_MAKETIME，防宿主库泄漏），
# configure 探测用的 env LIBS 不进链接规则。bpfvm-ld 是 -nostdlib 语义，每条
# 最终链接都必须显式带 libc；LIBS 在链接规则中位于 $(LDADD) 之后，顺序正确。
for mk in "${BUILD_DIR}/lib/Makefile" "${BUILD_DIR}/src/Makefile"; do
    sed -i 's/^LIBS = .*/LIBS = -l:libc.so/' "${mk}"
done

echo "=== curl: make ==="
make -j"${JOBS}"

[ -x "${BUILD_DIR}/src/curl" ] || {
    echo "错误: make 未产出 src/curl" >&2
    exit 1
}
make install DESTDIR="${PREFIX}"
rm -f "${PREFIX}/lib/libcurl.la"
relocate_pc "${PREFIX}/lib/pkgconfig/libcurl.pc"
sanitize_host_paths "${PREFIX}/bin/curl-config"

echo "done: root/bin/curl (git $(git -C "${CURL_DIR}" log -1 --format=%h))"
