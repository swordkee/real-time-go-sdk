package rwf

import (
	"encoding/hex"
	"testing"
)

// 黄金向量由真实 ETA C（librssl.so 3.10.1.0，rsslEncodeMsg + 上游 C 头文件常量）
// 生成，生成程序见 docs/reference/eta-rwf-flags-oracle.c。
// 本测试直接断言 C 常量值与 C 编码帧的解码结果，防止「Go 常量与自造夹具自洽」的假绿。
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpstreamMsgFlagConstants(t *testing.T) {
	// Cpp-C/Eta/Include/Codec/rtr/rsslStatusMsg.h:78-79
	if StatusHasPostUserInfo != 0x0100 || StatusHasReqMsgKey != 0x0200 {
		t.Errorf("STATUS flags 与 C 不符: postUser=%#x reqMsgKey=%#x", StatusHasPostUserInfo, StatusHasReqMsgKey)
	}
	// rsslGenericMsg.h:73-74
	if GenericHasMsgKey != 0x0004 || GenericHasSeqNum != 0x0008 {
		t.Errorf("GENERIC flags 与 C 不符: msgKey=%#x seqNum=%#x", GenericHasMsgKey, GenericHasSeqNum)
	}
	// rsslPostMsg.h:68-77
	if PostHasPostID != 0x0002 || PostHasMsgKey != 0x0004 || PostHasSeqNum != 0x0008 ||
		PostHasPermData != 0x0080 || PostHasPartNum != 0x0100 || PostHasPostUserRights != 0x0200 {
		t.Errorf("POST flags 与 C 不符: %#x", []uint16{
			PostHasPostID, PostHasMsgKey, PostHasSeqNum, PostHasPermData, PostHasPartNum, PostHasPostUserRights,
		})
	}
	// rsslAckMsg.h:68-72
	if AckHasMsgKey != 0x0010 || AckHasNakCode != 0x0020 || AckHasSeqNum != 0x0008 {
		t.Errorf("ACK flags 与 C 不符: msgKey=%#x nak=%#x seq=%#x", AckHasMsgKey, AckHasNakCode, AckHasSeqNum)
	}
}

func TestUpstreamOracleStatusFrame(t *testing.T) {
	// STATUS len=48 hex=002e030600000005833a000900026f6b02473102504480080707045841473d0101020304050607088006060352455101
	b := mustHex(t, "002e030600000005833a000900026f6b02473102504480080707045841473d0101020304050607088006060352455101")
	m, err := DecodeMsg(b)
	if err != nil {
		t.Fatalf("C STATUS 帧解码失败: %v", err)
	}
	if m.Class != MsgClassStatus || m.StreamID != 5 {
		t.Fatalf("class/stream=%d/%d", m.Class, m.StreamID)
	}
	if m.State == nil || m.State.StreamState != StreamOpen || m.State.DataState != DataOK ||
		m.State.Code != 0 || string(m.State.Text) != "ok" {
		t.Errorf("state=%+v", m.State)
	}
	if string(m.GroupID) != "G1" {
		t.Errorf("groupId=%q", m.GroupID)
	}
	if string(m.Key.Name) != "XAG=" || m.Key.ServiceID != 7 || m.Key.NameType != 1 {
		t.Errorf("msgKey=%+v", m.Key)
	}
	if !m.HasPostUser {
		t.Error("未解析 postUserInfo")
	}
	if !m.HasReqKey || string(m.ReqKey.Name) != "REQ" || m.ReqKey.NameType != 1 {
		t.Errorf("reqMsgKey=%+v has=%v", m.ReqKey, m.HasReqKey)
	}
}

func TestUpstreamOracleGenericFrame(t *testing.T) {
	// GENERIC len=34 hex=002007060000000880ec000000000b0000000c8006060347454e010d800402025251
	b := mustHex(t, "002007060000000880ec000000000b0000000c8006060347454e010d800402025251")
	m, err := DecodeMsg(b)
	if err != nil {
		t.Fatalf("C GENERIC 帧解码失败: %v", err)
	}
	if m.SeqNum != 11 || !m.HasSeqNum || m.SecondarySeqNum != 12 {
		t.Errorf("seq=%d has=%v secondary=%d", m.SeqNum, m.HasSeqNum, m.SecondarySeqNum)
	}
	if string(m.Key.Name) != "GEN" || m.Key.NameType != 1 {
		t.Errorf("msgKey=%+v", m.Key)
	}
	if m.PartNum != 13 {
		t.Errorf("partNum=%d", m.PartNum)
	}
	if !m.HasReqKey || string(m.ReqKey.Name) != "RQ" {
		t.Errorf("reqMsgKey=%+v has=%v", m.ReqKey, m.HasReqKey)
	}
}

func TestUpstreamOraclePostFrame(t *testing.T) {
	// POST len=40 hex=0026080600000009838e000a0b0c0d0e0f1011000000150000001602504d80060603505354011703
	b := mustHex(t, "0026080600000009838e000a0b0c0d0e0f1011000000150000001602504d80060603505354011703")
	m, err := DecodeMsg(b)
	if err != nil {
		t.Fatalf("C POST 帧解码失败: %v", err)
	}
	if !m.HasPostUser || m.SeqNum != 21 || m.PostID != 22 {
		t.Errorf("postUserInfo/seq/postId = %v/%d/%d", m.HasPostUser, m.SeqNum, m.PostID)
	}
	if string(m.Key.Name) != "PST" || m.Key.NameType != 1 {
		t.Errorf("msgKey=%+v", m.Key)
	}
	if m.PartNum != 23 || m.PostUserRights != 3 {
		t.Errorf("partNum/rights = %d/%d", m.PartNum, m.PostUserRights)
	}
}

func TestUpstreamOracleAckFrame(t *testing.T) {
	// ACK len=29 hex=001b06010000000a3a000000001f0a026e61000000208005020341434b
	b := mustHex(t, "001b06010000000a3a000000001f0a026e61000000208005020341434b")
	m, err := DecodeMsg(b)
	if err != nil {
		t.Fatalf("C ACK 帧解码失败: %v", err)
	}
	if m.AckID != 31 || m.NAKCode != 10 {
		t.Errorf("ackId/nakCode = %d/%d", m.AckID, m.NAKCode)
	}
	if m.SeqNum != 32 || !m.HasSeqNum {
		t.Errorf("seq=%d has=%v", m.SeqNum, m.HasSeqNum)
	}
	if string(m.Key.Name) != "ACK" {
		t.Errorf("msgKey=%+v", m.Key)
	}
}
