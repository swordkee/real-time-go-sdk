#!/usr/bin/env bash
# 翻译一致性门禁：用真实 ETA C（librssl.so）+ 上游字典作为 oracle，
# 锁死 RWF 消息类标志位、ENUMERATED 字典行、RIPC 协议不变量与 omm/directory 状态语义。
# 用法：ETA_INC=... ETA_LIB=... ETA_DICT=... bash scripts/check-translation-parity.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ETA_INC="${ETA_INC:-/mnt/e/work/lsmall/backup/Real-Time-SDK/Cpp-C/Eta/Include}"
ETA_LIB="${ETA_LIB:-/mnt/e/work/lsmall/go-lianshuo/go-quote-receive/third_party/lseg/lib}"
ETA_DICT="${ETA_DICT:-/mnt/e/work/lsmall/backup/Real-Time-SDK/Cpp-C/etc/RDMFieldDictionary}"
for p in "$ETA_INC" "$ETA_LIB" "$ETA_DICT"; do
  [ -e "$p" ] || { echo "FAIL 缺少真实 RTSDK 资产: $p（请设置 ETA_INC/ETA_LIB/ETA_DICT）"; exit 1; }
done

export PATH="/usr/local/go/bin:$PATH"
export GOWORK=off CGO_ENABLED=0 GOFLAGS=-mod=readonly
TMP="$(mktemp -d)"
cleanup() {
  [ -f "$TMP/message.go" ] && cp "$TMP/message.go" "$ROOT/rwf/message.go"
  [ -f "$TMP/ripc.go" ] && cp "$TMP/ripc.go" "$ROOT/ripc/ripc.go"
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "== [1/5] 编译真实 ETA C oracle 并核对 C 常量/黄金 hex =="
CFLAGS="-DLinux -I$ETA_INC/Util -I$ETA_INC/Codec -I$ETA_INC/Reactor -I$ETA_INC/Transport -I$ETA_INC/RDM -I$ETA_INC/Cache -I$ETA_INC/Converter -I$ETA_INC/ansi"
gcc $CFLAGS -o "$TMP/enc" "$ROOT/docs/reference/eta-rwf-enc-oracle.c" -L"$ETA_LIB" -lrssl
gcc $CFLAGS -o "$TMP/flags" "$ROOT/docs/reference/eta-rwf-flags-oracle.c" -L"$ETA_LIB" -lrssl
LD_LIBRARY_PATH="$ETA_LIB" "$TMP/enc" > "$TMP/enc.out"
LD_LIBRARY_PATH="$ETA_LIB" "$TMP/flags" > "$TMP/flags.out"
# C 头文件常量必须与 Go 测试锁一致
grep -qF 'CONST STATUS_POST_USER_INFO=0x0100 STATUS_REQ_MSG_KEY=0x0200' "$TMP/flags.out"
grep -qF 'CONST GENERIC_MSG_KEY=0x0004 GENERIC_SEQ_NUM=0x0008' "$TMP/flags.out"
grep -qF 'CONST POST_POST_ID=0x0002 POST_MSG_KEY=0x0004 POST_SEQ_NUM=0x0008 POST_PERM_DATA=0x0080 POST_PART_NUM=0x0100 POST_USER_RIGHTS=0x0200' "$TMP/flags.out"
grep -qF 'CONST ACK_MSG_KEY=0x0010 ACK_NAK_CODE=0x0020 ACK_SEQ_NUM=0x0008' "$TMP/flags.out"
# 必须先确认 4 类 C 编码都成功（避免 encode failed 时 0 命中造成假通过）
n_frames="$(grep -hc '^\(STATUS\|GENERIC\|POST\|ACK\) len=' "$TMP/flags.out")"
[ "$n_frames" -eq 4 ] || { echo "FAIL C oracle 编码成功帧数=$n_frames，期望 4"; cat "$TMP/flags.out"; exit 1; }
# 每条 C 编码黄金 hex 必须出现在 Go 测试中（防止自造夹具假绿）
while read -r line; do
  hex="${line##*hex=}"
  grep -qF "$hex" "$ROOT/rwf/upstream_flags_test.go" || grep -qF "$hex" "$ROOT/rwf/encode/encode_test.go" || {
    echo "FAIL C 黄金 hex 未在 Go 测试中锁定: $line"; exit 1; }
done < <(grep -h '^STATUS\|^GENERIC\|^POST\|^ACK\|^LOGIN\|^ITEM\|^CLOSE' "$TMP/flags.out" "$TMP/enc.out")
echo "PASS C oracle 常量 + 黄金 hex"

echo "== [2/5] 全量 build / vet / test（含完整上游 RDMFieldDictionary）=="
go build ./...
go vet ./...
RDM_FIELD_DICTIONARY="$ETA_DICT" go test -count=1 ./...
echo "PASS build/vet/test"

echo "== [3/5] RMTES RTSDK-9363 变异自检 =="
bash "$ROOT/rmtes/mutation_check.sh"

echo "== [4/5] STATUS 标志位变异自检（改回旧错值必须转红）=="
cp "$ROOT/rwf/message.go" "$TMP/message.go"
python3 - "$ROOT/rwf/message.go" <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
old = "\tStatusHasPostUserInfo   = 0x0100"
assert s.count(old) == 1
open(p, "w", encoding="utf-8", newline="\n").write(s.replace(old, "\tStatusHasPostUserInfo   = 0x0400", 1))
PY
if go test -count=1 ./rwf >/dev/null 2>&1; then
  echo "FAIL STATUS 标志位变异后测试仍绿（门禁假绿）"; exit 1
fi
cp "$TMP/message.go" "$ROOT/rwf/message.go"
go test -count=1 ./rwf >/dev/null
echo "PASS STATUS 标志位变异转红/还原转绿"

echo "== [5/5] RIPC v14 降级 fail-closed 变异自检 =="
cp "$ROOT/ripc/ripc.go" "$TMP/ripc.go"
python3 - "$ROOT/ripc/ripc.go" <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
old = "\tif c.ripcVersion <= ripcVer13 {\n\t\treturn fmt.Errorf(\"%w: 客户端请求 v14 key exchange 但协商 ripcVersion=%d\", ErrProtocol, c.ripcVersion)\n\t}"
assert s.count(old) == 1
open(p, "w", encoding="utf-8", newline="\n").write(s.replace(old, "\tif false {", 1))
PY
if go test -count=1 ./ripc >/dev/null 2>&1; then
  echo "FAIL RIPC 降级 fail-closed 变异后测试仍绿（门禁假绿）"; exit 1
fi
cp "$TMP/ripc.go" "$ROOT/ripc/ripc.go"
go test -count=1 ./ripc >/dev/null
echo "PASS RIPC 降级 fail-closed 变异转红/还原转绿"
echo "TRANSLATION PARITY GATE: PASS"
