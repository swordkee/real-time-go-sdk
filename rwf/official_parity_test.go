package rwf

import (
	"bufio"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 以下黄金语料由官方 RTSDK C 2.4.1.L2 (librssl.so) 的
// docs/reference/eta-official-parity-oracle.c 生成；本测试让 Go 解码器
// 对同一批线上字节输出逐字节相同的 canonical 行，构成 1:1 差分门禁。
func TestOfficialMessageParityVectors(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "official_parity_messages.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "\t", 2)
		if len(parts) != 2 {
			continue
		}
		b, err := hex.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("line %d bad hex: %v", n+1, err)
		}
		m, err := DecodeMsg(b)
		if err != nil {
			t.Errorf("vector %d decode err=%v", n+1, err)
			continue
		}
		if got := FormatCanonical(m); got != parts[1] {
			t.Errorf("vector %d mismatch:\n C=%s\nGo=%s", n+1, parts[1], got)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 60 {
		t.Errorf("语料条数仅 %d，期望 >=60", n)
	}
}

func TestOfficialPrimitiveParityVectors(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "official_parity_primitives.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		typ, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		fs := strings.Fields(rest)
		hexStr := ""
		if len(fs) > 0 && !strings.HasPrefix(fs[0], "ret=") {
			hexStr = fs[0]
		}
		p, err := hex.DecodeString(hexStr)
		if err != nil {
			t.Fatalf("line %d bad hex: %v", n+1, err)
		}
		if got := FormatPrimitive(typ, p); got != line {
			t.Errorf("vector %d mismatch:\n C=%s\nGo=%s", n+1, line, got)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 200 {
		t.Errorf("语料条数仅 %d，期望 >=200", n)
	}
}
