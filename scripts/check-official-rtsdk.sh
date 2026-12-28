#!/usr/bin/env bash
# 官方库 1:1 差分对拍门禁（不跑官方 gtest 当门禁）：
# 用官方 RTSDK C 2.4.1.L2 (librssl.so) 的 eta-official-parity-oracle.c 生成/解码
# 消息类全标志位与全部原语向量，Go parity-probe 对同一批线上字节解码，逐字段 diff。
#
# 前置：本机已按官方 CMake 构建出 librssl.so（默认 /opt/rtsdk-L2）。
# 用法：RTSDK_SRC_DIR=/opt/rtsdk-L2 bash scripts/check-official-rtsdk.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

RTSDK_SRC_DIR="${RTSDK_SRC_DIR:-/opt/rtsdk-L2}"
INC="$RTSDK_SRC_DIR/Cpp-C/Eta/Include"
LIB="$(find "$RTSDK_SRC_DIR/Cpp-C/Eta/Libs" -name 'librssl.so' 2>/dev/null | head -1)"
[ -f "$INC/Codec/rtr/rsslMsg.h" ] || { echo "FAIL 缺少官方头文件: $INC"; exit 1; }
[ -n "$LIB" ] || { echo "FAIL 缺少官方 librssl.so（需先构建官方 RTSDK C）"; exit 1; }
LIB_DIR="$(dirname "$LIB")"

export PATH="/usr/local/go/bin:$PATH"
export GOWORK=off CGO_ENABLED=0 GOFLAGS=-mod=readonly
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "== [1/4] 编译官方 C oracle（$(strings "$LIB" | grep -m1 'VERSION eta')）=="
CFLAGS="-DLinux -I$INC/Util -I$INC/Codec -I$INC/Reactor -I$INC/Transport -I$INC/RDM -I$INC/Cache -I$INC/Converter -I$INC/ansi"
gcc $CFLAGS -o "$TMP/oracle" "$ROOT/docs/reference/eta-official-parity-oracle.c" \
  -L"$LIB_DIR" -lrssl -Wl,-rpath,"$LIB_DIR"
echo "PASS oracle 编译"

echo "== [2/4] 消息类全标志位 1:1 对拍 =="
"$TMP/oracle" gen > "$TMP/msg.tsv"
cut -f1 "$TMP/msg.tsv" | go run ./examples/parity-probe > "$TMP/msg.go"
diff -u "$TMP/msg.tsv" <(paste <(cut -f1 "$TMP/msg.tsv") "$TMP/msg.go")
echo "PASS 消息向量 $(wc -l < "$TMP/msg.tsv")/$(wc -l < "$TMP/msg.go") 逐字段一致"

echo "== [3/4] 原语全长度/全 hint 1:1 对拍 =="
"$TMP/oracle" prim > "$TMP/prim.txt"
go run ./examples/parity-probe prim < "$TMP/prim.txt" > "$TMP/prim.go"
diff -u "$TMP/prim.txt" "$TMP/prim.go"
echo "PASS 原语向量 $(wc -l < "$TMP/prim.txt")/$(wc -l < "$TMP/prim.go") 逐字段一致"

echo "== [4/4] 已固化黄金语料与 Go 门禁 =="
diff -u "$TMP/msg.tsv" "$ROOT/rwf/testdata/official_parity_messages.tsv"
diff -u "$TMP/prim.txt" "$ROOT/rwf/testdata/official_parity_primitives.txt"
go test -count=1 ./rwf
echo "OFFICIAL PARITY GATE: PASS"
