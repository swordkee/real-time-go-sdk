package rwf

import (
	"os"
	"path/filepath"
	"testing"
)

// Cpp-C/etc/RDMFieldDictionary 中 2167 行形如：
//
//	RDN_EXCHID "IDN EXCHANGE ID" 4 NULL ENUMERATED 3 ( 3 ) ENUM 1
//
// 其中 "( 3 )" 是枚举表规模，(数值) 之后才是 RWF 类型 ENUM。
// 旧实现取闭合引号后第 5 个 token（"("）⇒ 所有这些字段被判 DataUnknown。
func TestUpstreamEnumeratedDictionaryRows(t *testing.T) {
	d, err := LoadFieldDictionary(filepath.Join("testdata", "RDMFieldDictionary.enum.fixture"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		fid  uint16
		typ  uint8
	}{
		{"RDN_EXCHID", 4, DataEnum},
		{"PRCTCK_1", 14, DataEnum},
		{"CURRENCY", 15, DataEnum},
		{"DIVIDENDTP", 37, DataEnum},
		{"BID", 22, DataReal},
		{"HDLN_PE", 30013, DataArray},
		{"CASH_RATES", 30141, DataVector},
		{"ALERT_LIST", 30014, DataSeries},
	} {
		def, ok := d.ByFID(c.fid)
		if !ok || def.Name != c.name || def.DataType != c.typ {
			t.Errorf("fid=%d = %+v(ok=%v)，期望 {%s, %d}", c.fid, def, ok, c.name, c.typ)
		}
	}
}

// 指向完整上游字典时锁住 ENUM 字段总数（脚本门禁设置 RDM_FIELD_DICTIONARY）。
func TestUpstreamFullDictionaryEnumCount(t *testing.T) {
	p := os.Getenv("RDM_FIELD_DICTIONARY")
	if p == "" {
		t.Skip("未设置 RDM_FIELD_DICTIONARY（完整上游字典对拍由 check-translation-parity.sh 执行）")
	}
	d, err := LoadFieldDictionary(p)
	if err != nil {
		t.Fatal(err)
	}
	enums := 0
	for i := uint16(1); i <= 20000; i++ {
		if def, ok := d.ByFID(i); ok && def.DataType == DataEnum {
			enums++
		}
	}
	if enums < 2100 {
		t.Errorf("上游字典 ENUM 字段数 = %d，期望 >=2100（ENUMERATED 行未正确解析）", enums)
	}
}
