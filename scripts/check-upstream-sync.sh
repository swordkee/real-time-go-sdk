#!/usr/bin/env bash
# 上游 RTSDK 2.4.1.L2 同步门禁：基线钉死 + 全量构建/测试 + 可证伪变异自检。
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"

UPSTREAM_PIN="54722c8350a6"
fail=0

echo "== [1/4] 上游基线钉死 =="
if grep -qF "$UPSTREAM_PIN" README.md docs/upstream-sync-20261224.md; then
  echo "PASS 基线 = $UPSTREAM_PIN"
else
  echo "FAIL 基线未钉死为 $UPSTREAM_PIN"
  fail=1
fi

echo "== [2/4] 全量 build / vet / test =="
export CGO_ENABLED=0 GOWORK=off
go build ./...
go vet ./...
go test -count=1 ./...
echo "PASS build/vet/test"

echo "== [3/4] RMTES RTSDK-9363 变异自检（4/4）=="
bash rmtes/mutation_check.sh

echo "== [4/4] rwf RTSDK-11199 变异自检（HAS_NAME 守卫）=="
BAK="$(mktemp -d)"
cleanup() {
  cp "$BAK/message.go" "$ROOT/rwf/message.go"
  rm -rf "$BAK"
}
trap cleanup EXIT
cp rwf/message.go "$BAK/message.go"

run_rwf() { go test -count=1 ./rwf >/dev/null 2>&1; }
if ! run_rwf; then
  echo "FAIL rwf 基线应为绿"
  fail=1
fi
python3 - <<'PY'
p = "rwf/message.go"
s = open(p, encoding="utf-8").read()
old = "\tif k.Flags&MsgKeyHasName != 0 {\n\t\tif k.Name, err = r.buffer8(); err != nil {\n\t\t\treturn k, 0, err\n\t\t}\n\t\t// name type 只在 name 存在时才在线上\n\t\tif k.Flags&MsgKeyHasNameType != 0 {\n"
assert s.count(old) == 1, "变异锚点不唯一"
new = "\tif k.Flags&(MsgKeyHasName|MsgKeyHasNameType) != 0 {\n\t\tif k.Name, err = r.buffer8(); err != nil {\n\t\t\treturn k, 0, err\n\t\t}\n\t\tif k.Flags&MsgKeyHasNameType != 0 {\n"
open(p, "w", encoding="utf-8", newline="\n").write(s.replace(old, new, 1))
PY
if run_rwf; then
  echo "FAIL [HAS_NAME 守卫删除] 变异后测试仍为绿（门禁假绿）"
  fail=1
else
  echo "PASS [HAS_NAME 守卫删除] 变异后测试转红"
fi
cp "$BAK/message.go" rwf/message.go
if run_rwf; then
  echo "PASS [HAS_NAME 守卫还原] 测试转绿"
else
  echo "FAIL [HAS_NAME 守卫还原] 测试未转绿"
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "UPSTREAM SYNC GATE: FAIL"
  exit 1
fi
echo "UPSTREAM SYNC GATE: PASS"
