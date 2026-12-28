#!/usr/bin/env bash
# RMTES 门禁变异自检：证明测试不是假绿。
# 两组变异：① 改错 C 表项；② 删除控制字符分支。
# 每组要求：变异后 go test 转红，还原后转绿。
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT" || exit 1

BAK=""
cleanup() {
  if [ -n "$BAK" ] && [ -d "$BAK" ]; then
    cp "$BAK/tables.go" "$ROOT/rmtes/tables.go"
    cp "$BAK/rmtes.go" "$ROOT/rmtes/rmtes.go"
    rm -rf "$BAK"
  fi
}
trap cleanup EXIT

run_tests() {
  env CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=readonly go test ./rmtes >/dev/null 2>&1
}

fail=0
expect_red() {
  if run_tests; then
    echo "FAIL [$1] 变异后测试仍为绿（门禁假绿）"
    fail=1
  else
    echo "PASS [$1] 变异后测试转红"
  fi
}
expect_green() {
  if run_tests; then
    echo "PASS [$1] 还原后测试转绿"
  else
    echo "FAIL [$1] 还原后测试未转绿"
    fail=1
  fi
}

BAK="$(mktemp -d)"
cp rmtes/tables.go "$BAK/tables.go"
cp rmtes/rmtes.go "$BAK/rmtes.go"

echo "== 基线 =="
expect_green "基线"

echo "== 变异 1：C 表项改错（tblRBCS2[0] 0x00A1 -> 0x0041）=="
python3 - <<'PY'
import re
p = "rmtes/tables.go"
s = open(p, encoding="utf-8").read()
new, n = re.subn(r"(var tblRBCS2 = \[\.\.\.\]uint16\{\s*)0x00A1", r"\g<1>0x0041", s, count=1)
assert n == 1, "变异锚点未命中"
open(p, "w", encoding="utf-8", newline="\n").write(new)
PY
expect_red "表项改错"
cp "$BAK/tables.go" rmtes/tables.go
expect_green "表项还原"

echo "== 变异 2：删除控制字符分支（if in < 0x20 -> if in < 0x00）=="
python3 - <<'PY'
p = "rmtes/rmtes.go"
s = open(p, encoding="utf-8").read()
assert s.count("if in < 0x20 {") == 1, "变异锚点不唯一"
open(p, "w", encoding="utf-8", newline="\n").write(s.replace("if in < 0x20 {", "if in < 0x00 {"))
PY
expect_red "控制分支删除"
cp "$BAK/rmtes.go" rmtes/rmtes.go
expect_green "控制分支还原"

# RTSDK-9363 新增锁的变异自检（上游 54722c8350a6；
# 旧代码缺 controlParse 的 iIter >= endPtr 与 RREP 的 cache 容量上限）。
echo "== 变异 3：删除 controlParse 末尾越界守卫（iIter >= endPtr -> false）=="
python3 - <<'PY'
p = "rmtes/rmtes.go"
s = open(p, encoding="utf-8").read()
old = "\tfor {\n\t\ti++\n\t\tlength++\n\t\tif i >= n {\n\t\t\treturn 0, escError\n\t\t}\n"
assert s.count(old) == 1, "变异锚点不唯一"
open(p, "w", encoding="utf-8", newline="\n").write(s.replace(old, "\tfor {\n\t\ti++\n\t\tlength++\n", 1))
PY
expect_red "controlParse 末尾守卫删除"
cp "$BAK/rmtes.go" rmtes/rmtes.go
expect_green "controlParse 末尾守卫还原"

echo "== 变异 4：放宽 RREP 缓存上限（applyCacheLimit -> 1MiB）=="
python3 - <<'PY'
p = "rmtes/rmtes.go"
s = open(p, encoding="utf-8").read()
old = "\tlimit := inputLen*maxCacheBytes + 4096\n"
assert s.count(old) == 1, "变异锚点不唯一"
open(p, "w", encoding="utf-8", newline="\n").write(s.replace(old, "\tlimit := 1 << 20\n", 1))
PY
expect_red "RREP 缓存上限放宽"
cp "$BAK/rmtes.go" rmtes/rmtes.go
expect_green "RREP 缓存上限还原"

if [ "$fail" -ne 0 ]; then
  echo "MUTATION CHECK: FAIL"
  exit 1
fi
echo "MUTATION CHECK: PASS (4/4 变异均能转红)"
