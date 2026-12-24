package rwf

import (
	"errors"
	"testing"
)

// RTSDK-11199（上游 54722c8350a6，Cpp-C/Eta/Impl/Converter/jsonToRwfBase.C）：
// 读取 msgKey.nameType 前必须检查 RSSL_MKF_HAS_NAME_TYPE（并遵守 HAS_NAME
// 的连带约束）。Go decodeKey 在 k.Flags&MsgKeyHasName 内再判 MsgKeyHasNameType，
// 这里用最小 key 向量锁住「不越界读 nameType」与「key 长度自校验」两条不变量。
func TestUpstreamRTSDK11199KeyNameTypeGuard(t *testing.T) {
	cases := []struct {
		name      string
		key       []byte
		wantFlags uint16
		wantName  string
		wantType  uint8
		wantErr   error
	}{
		{
			name:      "HAS_NAME 无 HAS_NAME_TYPE 时多出的字节必须被长度自校验拒绝",
			key:       []byte{0x02, 0x01, 'A', 0x01},
			wantFlags: MsgKeyHasName,
			wantErr:   ErrInvalidData,
		},
		{
			name:      "HAS_NAME_TYPE 但无 HAS_NAME 时不得读取 nameType",
			key:       []byte{0x04},
			wantFlags: MsgKeyHasNameType,
		},
		{
			name:      "HAS_NAME|HAS_NAME_TYPE 正常",
			key:       []byte{0x06, 0x01, 'A', 0x01},
			wantFlags: MsgKeyHasName | MsgKeyHasNameType,
			wantName:  "A",
			wantType:  1,
		},
		{
			name:    "HAS_NAME|HAS_NAME_TYPE 但 nameType 截断",
			key:     []byte{0x06, 0x01, 'A'},
			wantErr: ErrIncompleteData,
		},
		{
			name:      "HAS_SERVICE_ID + HAS_NAME + HAS_NAME_TYPE",
			key:       []byte{0x07, 0x03, 0x03, 'R', 'I', 'C', 0x01},
			wantFlags: MsgKeyHasServiceID | MsgKeyHasName | MsgKeyHasNameType,
			wantName:  "RIC",
			wantType:  1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := DecodeKey(tc.key)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("DecodeKey(% x) err = %v, want %v", tc.key, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeKey(% x) error: %v", tc.key, err)
			}
			if k.Flags != tc.wantFlags {
				t.Fatalf("flags = 0x%04x, want 0x%04x", k.Flags, tc.wantFlags)
			}
			if string(k.Name) != tc.wantName || k.NameType != tc.wantType {
				t.Fatalf("name=%q nameType=%d, want %q/%d", string(k.Name), k.NameType, tc.wantName, tc.wantType)
			}
		})
	}
}
