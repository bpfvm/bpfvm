#!/bin/bash
# 公共构建环境（被各 build 脚本 source，不要直接执行）。
# 统一：ROOT_DIR（脚本相对）、COMMON_CFLAGS、pass .so 探测、LD wrapper 工厂。
# 被 source 时 BASH_SOURCE[0] 指向本文件，其目录的上一级即项目根。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 避免宿主 PKG_CONFIG_PATH / LD_LIBRARY_PATH / LIBRARY_PATH 干扰交叉探测、
# 让 libtool 在删除 .la 后误拾取宿主库或泄露宿主路径
unset PKG_CONFIG_PATH LD_LIBRARY_PATH LIBRARY_PATH
CLANG_RES="$(clang -print-resource-dir)/include"
BPFVM_LD="${ROOT_DIR}/build/bpfvm-ld"

# 并行度：各构建脚本的 make -j 统一取此值。
JOBS="${JOBS:-$(nproc)}"

PASS_WIDEARGS="${ROOT_DIR}/build/libBpfWideArgs.so"
PASS_SOFTFP="${ROOT_DIR}/build/libBpfSoftFp.so"
PASS_LIBCALLLOWER="${ROOT_DIR}/build/libBpfLibcallLower.so"

# BPF 交叉编译 flags（C 源：musl/dash/sbase/busybox）。
# -nostdinc：不用宿主 glibc 头，只用 musl(root/include，由 scripts/build_musl.sh 安装) + BPF guest 头(include)。
# -fno-builtin：必须保留。否则 clang 会把 mempcpy/strchr/stpcpy/... 等 builtin
#   优化成对 memcpy 等的调用，而 BPF 后端在 ISel 拒绝这类 builtin lowering
#   （实测 dash 的 arith_yylex.c:mempcpy 即触发）。强制走 libc 的库实现即可。
#   浮点由 BpfSoftFp pass 在 IR 层处理（见 CLAUDE.md），不依赖 -fno-builtin。
# -D_GNU_SOURCE：musl 的 bits/*.h 用 _POSIX/_GNU/_BSD feature 宏门控；显式开启全部
#   POSIX/GNU/BSD 接口（musl 应用惯例，避免 struct sigaction 等类型缺失）。
# -mllvm -bpf-stack-size=16384：dash cd.c:setpwd 等函数局部超限，统一用 16384（与 musl/test 一致）。
#   单独成变量：组件脚本（如 build_ffi.sh）按名替换覆盖，避免对字面值做 pattern
#   替换——字面值改动会让替换静默失效。
# -ffunction-sections：每函数一个输入段。bpfvm-ld 给每个可执行段头插帧槽
# （frame_slot.h，值来自 .stack_sizes）；多函数共段时仅首函数有精确槽、
# 其余运行期回退 -S，故全链路保持此 flag。
STACK_FLAG="-mllvm -bpf-stack-size=16384"
COMMON_CFLAGS="-target bpf -mcpu=v4 -O1 ${STACK_FLAG} -ffunction-sections -nostdinc -fno-builtin -D_GNU_SOURCE -ffile-prefix-map=${ROOT_DIR}=."
[ -f "$PASS_WIDEARGS" ] && COMMON_CFLAGS="$COMMON_CFLAGS -fpass-plugin=$PASS_WIDEARGS"
[ -f "$PASS_SOFTFP" ] && COMMON_CFLAGS="$COMMON_CFLAGS -fpass-plugin=$PASS_SOFTFP"
# BpfLibcallLower：intrinsic -> musl libcall（memcpy/memmove/memset/trap/floor/ceil/trunc/round）。
[ -f "$PASS_LIBCALLLOWER" ] && COMMON_CFLAGS="$COMMON_CFLAGS -fpass-plugin=$PASS_LIBCALLLOWER"
COMMON_CFLAGS="$COMMON_CFLAGS -isystem ${ROOT_DIR}/root/include -isystem ${CLANG_RES} -g -fstack-size-section"
# -fstack-size-section：让 clang 产出 .stack_sizes 段（每函数一条：函数地址 + ULEB128 栈大小）。
#   bpfvm-ld 在链接期据此修复 DW_OP_fbreg 偏移（clang BPF 后端把栈变量偏移算错的 bug，
#   见 README「工具链 / bpfvm-ld -> 调试信息 (DWARF)」一节）

COMMON_LDFLAGS="-target bpf -nostdlib"

# COMMON_CFLAGS 去 -g 版：第三方 C 库/程序（openssl/zlib/readline/cpython）一律用它
# —— clang -target bpf -g 对部分函数声明 ICE（LLVM #213714，详见 AGENTS.md），
# 损失的 DWARF 可接受（不调这些库的内部）。
CFLAGS_NOG="${COMMON_CFLAGS// -g / }"

# 组件脚本（build_<comp>.sh）开工前检查基础产物：musl 头 + libc.a/libc.so
# （均由 scripts/build_musl.sh 产出；基础构建 = ./scripts/build_root.sh 无参数）。
require_base() {
    [ -f "${ROOT_DIR}/root/lib/libc.a" ] && [ -f "${ROOT_DIR}/root/lib/libc.so" ] || {
        echo "错误: 缺少基础产物 root/lib/libc.{a,so}，先运行一次 ./scripts/build_root.sh（无参数）" >&2
        exit 1
    }
}

# 将 .pc 文件中的宿主绝对路径改为相对 pcfiledir 的可重定位路径，避免泄露宿主目录
relocate_pc() {
    local f
    local -a files=()
    for f in "$@"; do
        [ -f "${f}" ] && [ ! -L "${f}" ] && files+=("${f}")
    done
    [ ${#files[@]} -gt 0 ] || return 0
    ROOT_DIR="${ROOT_DIR}" perl -pi -e '
        BEGIN { $root = $ENV{ROOT_DIR}; $sys = "$root/root"; }
        s{^prefix=(?:/|\Q$sys\E)[ \t]*$}{prefix=\${pcfiledir}/../..};
        s{-L[^\x27"\s]*\Q$root\E[^\x27"\s]*}{}g;
        s{\Q$sys\E}{\${pcfiledir}/../..}g;
        s{\Q$root\E}{.}g;
    ' -- "${files[@]}"
}

# 将脚本/配置文本中的宿主构建路径（ROOT_DIR、HOME）替换为通用占位
sanitize_host_paths() {
    local f
    local -a files=()
    for f in "$@"; do
        [ -f "${f}" ] && [ ! -L "${f}" ] && files+=("${f}")
    done
    [ ${#files[@]} -gt 0 ] || return 0
    ROOT_DIR="${ROOT_DIR}" HOME="${HOME:-}" perl -pi -e '
        BEGIN {
            $root = $ENV{ROOT_DIR};
            $sys  = "$root/root";
            $home = $ENV{HOME};
            $home =~ s{/+$}{};
        }
        s{\Q$sys\E/}{/}g;
        s{\Q$sys\E(?=["\x27\s,:;)\]\}=\\]|$)}{/}g;
        s{\Q$root\E(?=/|["\x27\s,:;)\]\}=\\]|$)}{.}g;
        s{\Q$home\E(?=/|["\x27\s,:;)\]\}=\\]|$)}{/root}g if $home ne "" && $home ne "/root";
    ' -- "${files[@]}"
}

# 从 root/lib/<name>.a 合成 root/lib/<name>.so。上游自带的共享库构建假定 gnu ld
# （-Wl,-soname 等），对 BPF 不可用，统一由 bpfvm-ld -shared 从静态库合成 PIE ET_DYN，
# DT_NEEDED libc.so。额外依赖以追加参数传入（如 libssl 传 -l:libcrypto.so）。
synth_so() {
    local NAME="$1"; shift
    "${BPFVM_LD}" -shared --soname "${NAME}.so" \
        -L "${ROOT_DIR}/root/lib" "${ROOT_DIR}/root/lib/${NAME}.a" \
        "$@" -l:libc.so \
        -o "${ROOT_DIR}/root/lib/${NAME}.so"
}

# 第三方源码缺失时自动 git clone（浅克隆；需锁定版本的组件传 ref，如 CPython 的 v3.13.1）。
# 目标位置残留死链等非目录空壳时清掉再克隆（[ -d ] 对死链为 false，不清会撞"文件已存在"）。
clone_if_missing() {
    local DIR="$1" URL="$2" REF="${3:-}"
    [ -d "${DIR}" ] && return 0
    [ -e "${DIR}" ] || [ -L "${DIR}" ] && rm -f "${DIR}"
    echo "=== clone $(basename "${DIR}") (${REF:-默认分支}) ==="
    if [ -n "${REF}" ]; then
        git clone --depth 1 --branch "${REF}" "${URL}" "${DIR}" || exit 1
    else
        git clone --depth 1 "${URL}" "${DIR}" || exit 1
    fi
}

# 让 clang -target bpf 的链接前端（bpf-gcc）改用 bpfvm-ld，绕过 binutils bpf-ld。
# clang -target bpf 把链接委托给 /usr/bin/bpf-gcc，bpf-gcc 再用 /usr/lib/gcc/bpf/14/ld
# （binutils bpf-ld）。让它改用 bpfvm-ld 的三个坑：
#   -  clang 不把 -B 转发给 bpf-gcc（实测 -### 里没有 -B；-Wl,-B 传给 ld 也没用）；
#   -  -fuse-ld=bpfvm-ld 被 bpf-gcc 拒绝（只认 bfd/gold/lld）；
#   -  bpf-gcc 认 COMPILER_PATH 环境变量——但它对所有 gcc 生效（含 host gcc）。
# 两类程序区别对待：
#   - sbase/busybox：纯 bpf（无 host cc），直接给 make 设 COMPILER_PATH 即可。
#   - dash：用 CC_FOR_BUILD=gcc 编 host 代码生成器(mkinit/mksyntax/mknodes/mksignames)，
#     与 bpf shell(clang) 在一次 make 里交织——不能给整条 make 设 COMPILER_PATH（会污染
#     host gcc 的链接）。所以只 wrap clang：wrapper 内部 export COMPILER_PATH，bpf-gcc（clang
#     的子进程）继承得到，host gcc（make 直接调）沾不到。
# 共用一个 ld->bpfvm-ld 目录（COMPILER_PATH 指向它）；失败会直接报错，不再被 bpf-ld 静默替掉。
# 调用：make_ld_wrapper -> 设 LD_WRAPPER_DIR / REAL_CLANG，并将仅含 clang wrapper 的
# bin 子目录前置到 PATH（EXIT 时清理）。ld 留在 LD_WRAPPER_DIR 中、仅经 wrapper 内的
# COMPILER_PATH 暴露给 clang 子进程，避免宿主 gcc 的 collect2 从 PATH 拾取 bpfvm-ld。
# 通过 PATH 覆盖而非把 wrapper 绝对路径传给 CC，避免随机临时目录写入 *-config / _sysconfigdata。
make_ld_wrapper() {
    [ -n "${LD_WRAPPER_DIR:-}" ] && [ -x "${LD_WRAPPER_DIR}/bin/clang" ] && return 0
    LD_WRAPPER_DIR=$(mktemp -d -p "${ROOT_DIR}" bpfvm-ldpath.XXXXXX)
    mkdir -p "${LD_WRAPPER_DIR}/bin"
    ln -sf "${BPFVM_LD}" "${LD_WRAPPER_DIR}/ld"
    REAL_CLANG="$(command -v clang)"
    cat > "${LD_WRAPPER_DIR}/bin/clang" <<EOF
#!/bin/bash
export COMPILER_PATH="${LD_WRAPPER_DIR}"
exec "${REAL_CLANG}" "\$@"
EOF
    chmod +x "${LD_WRAPPER_DIR}/bin/clang"
    export PATH="${LD_WRAPPER_DIR}/bin:${PATH}"
    trap 'rm -rf "${LD_WRAPPER_DIR}"' EXIT
}
