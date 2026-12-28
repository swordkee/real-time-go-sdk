package main

// parity-probe：把 stdin 的每行 <hex>[\t...]（或 prim 模式下 <TYPE> <hex>）
// 用 Go rwf 解码器解成与官方 ETA C eta-official-parity-oracle.c 逐字节同构的 canonical 行。
import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/swordkee/real-time-go-sdk/rwf"
)

func main() {
	primMode := len(os.Args) > 1 && os.Args[1] == "prim"
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if primMode {
			fs := strings.Fields(line)
			if len(fs) < 1 {
				continue
			}
			hexStr := ""
			if len(fs) >= 2 && !strings.HasPrefix(fs[1], "ret=") {
				hexStr = fs[1]
			}
			p, err := hex.DecodeString(hexStr)
			if err != nil {
				fmt.Println("DECODE_ERR=", err)
				continue
			}
			fmt.Println(rwf.FormatPrimitive(fs[0], p))
			continue
		}
		h := strings.TrimSpace(strings.SplitN(line, "\t", 2)[0])
		if h == "" {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			fmt.Printf("DECODE_ERR=%v\n", err)
			continue
		}
		m, err := rwf.DecodeMsg(b)
		if err != nil {
			fmt.Printf("DECODE_ERR=%v\n", err)
			continue
		}
		fmt.Println(rwf.FormatCanonical(m))
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
