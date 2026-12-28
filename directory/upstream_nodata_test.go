package directory

import "testing"

// C Ema/Src/Access/Impl/DirectoryServiceStore.cpp:1984-2002 + Eta/Impl/Codec/mapDecoder.c:39-43：
// 空目录体（containerType=RSSL_DT_NO_DATA，rsslDecodeMap 返回 RSSL_RET_NO_DATA）
// 应视为「无 service」的成功解码，而不是协议错误。
func TestUpstreamEmptyDirectoryNoData(t *testing.T) {
	frame := refreshFrame(DomainSource, DefaultStreamID, nil)
	frame[9] = 0 // containerType=NO_DATA 线上值（RSSL_DT_NO_DATA=128）
	services, err := DecodeResponse(frame)
	if err != nil {
		t.Fatalf("NO_DATA 空目录应成功，实际 err=%v", err)
	}
	if len(services) != 0 {
		t.Errorf("空目录应返回 0 个 service，实际 %d", len(services))
	}

	// MAP 容器但 0 字节 body：C mapDecoder.c:39-43 同样返回 NO_DATA
	frame9 := refreshFrame(DomainSource, DefaultStreamID, nil)
	services, err = DecodeResponse(frame9)
	if err != nil || len(services) != 0 {
		t.Errorf("MAP 空体应视为空目录，实际 services=%v err=%v", services, err)
	}
}
