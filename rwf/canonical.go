package rwf

import (
	"encoding/hex"
	"fmt"
)

// FormatCanonical 输出与官方 ETA C docs/reference/eta-official-parity-oracle.c
// 的 canonical() 逐字节同构的规范化解码行，供 1:1 差分对拍。
func FormatCanonical(m *Msg) string {
	b := newCanonicalBuilder()
	b.addf("cls=%d dom=%d sid=%d ctr=%d flags=%d", m.Class, m.Domain, m.StreamID, m.ContainerType, m.Key.Flags)
	b.addf("mflags=%d", m.Flags)
	b.key("key", m.Key)

	if m.Class == MsgClassRefresh || (m.Class == MsgClassStatus && m.Flags&StatusHasState != 0) {
		if m.State != nil {
			b.addf("state=%d,%d,%d", m.State.StreamState, m.State.DataState, m.State.Code)
			b.hex("stateText", m.State.Text)
		}
	}
	if m.HasQos {
		b.addf("qos=%d,%d,%d,%d,%d", m.Qos.Timeliness, m.Qos.Rate, m.Qos.Dynamic, m.Qos.TimeInfo, m.Qos.RateInfo)
	}
	if m.HasWorstQos {
		b.addf("worstQos=%d,%d,%d,%d,%d", m.WorstQos.Timeliness, m.WorstQos.Rate,
			m.WorstQos.Dynamic, m.WorstQos.TimeInfo, m.WorstQos.RateInfo)
	}
	if m.HasSeqNum {
		b.addf("seq=%d", m.SeqNum)
	}
	if m.Class == MsgClassGeneric && m.Flags&GenericHasSecondarySeqNum != 0 {
		b.addf("secondarySeq=%d", m.SecondarySeqNum)
	}
	if m.Class == MsgClassUpdate {
		b.addf("updateType=%d", m.UpdateTyp)
	}
	if m.Class == MsgClassAck {
		b.addf("ackId=%d", m.AckID)
		if m.Flags&AckHasNakCode != 0 {
			b.addf("nakCode=%d", m.NAKCode)
		}
	}
	if m.Class == MsgClassPost && m.Flags&PostHasPostID != 0 {
		b.addf("postId=%d", m.PostID)
	}
	if m.Class == MsgClassRefresh || (m.Class == MsgClassStatus && m.Flags&StatusHasGroupID != 0) {
		b.hex("groupId", m.GroupID)
	}
	hasPerm := (m.Class == MsgClassRefresh && m.Flags&RefreshHasPermData != 0) ||
		(m.Class == MsgClassUpdate && m.Flags&UpdateHasPermData != 0) ||
		(m.Class == MsgClassStatus && m.Flags&StatusHasPermData != 0) ||
		(m.Class == MsgClassGeneric && m.Flags&GenericHasPermData != 0) ||
		(m.Class == MsgClassPost && m.Flags&PostHasPermData != 0)
	if hasPerm {
		b.hex("permData", m.PermData)
	}
	if m.HasPostUser {
		b.addf("postUser=%d,%d", m.PostUserAddr, m.PostUserID)
	}
	if (m.Class == MsgClassRefresh && m.Flags&RefreshHasPartNum != 0) ||
		(m.Class == MsgClassGeneric && m.Flags&GenericHasPartNum != 0) ||
		(m.Class == MsgClassPost && m.Flags&PostHasPartNum != 0) {
		b.addf("partNum=%d", m.PartNum)
	}
	if m.Class == MsgClassPost && m.Flags&PostHasPostUserRights != 0 {
		b.addf("rights=%d", m.PostUserRights)
	}
	if m.HasReqKey {
		b.key("reqKey", m.ReqKey)
	}
	if m.Class == MsgClassAck && m.Flags&AckHasText != 0 {
		b.hex("ackText", m.AckText)
	}
	if (m.Class == MsgClassRefresh && m.Flags&RefreshHasExtendedHeader != 0) ||
		(m.Class == MsgClassStatus && m.Flags&StatusHasExtendedHeader != 0) ||
		(m.Class == MsgClassPost && m.Flags&PostHasExtendedHeader != 0) {
		b.hex("extHdr", m.ExtHeader)
	}
	b.hex("body", m.Body)
	return b.s
}

// FormatPrimitive 输出与官方 C prim() 逐字节同构的原语解码行。
func FormatPrimitive(typ string, p []byte) string {
	h := hex.EncodeToString(p)
	switch typ {
	case "REAL":
		v, err := DecodeReal(p)
		blank := 0
		if v.Blank {
			blank = 1
		}
		return fmt.Sprintf("REAL %s ret=%d blank=%d hint=%d value=%d str=%s",
			h, cRet(err), blank, v.Hint, v.Value, v.String())
	case "UINT":
		v, err := DecodeUInt(p)
		return fmt.Sprintf("UINT %s ret=%d value=%d", h, cRet(err), v)
	case "INT":
		v, err := DecodeInt(p)
		return fmt.Sprintf("INT %s ret=%d value=%d", h, cRet(err), v)
	case "ENUM":
		v, err := DecodeEnum(p)
		return fmt.Sprintf("ENUM %s ret=%d value=%d", h, cRet(err), v)
	case "DATE":
		v, err := DecodeDate(p)
		return fmt.Sprintf("DATE %s ret=%d value=%04d-%02d-%02d", h, cRet(err), v.Year, v.Month, v.Day)
	case "TIME":
		v, err := DecodeTime(p)
		return fmt.Sprintf("TIME %s ret=%d value=%02d:%02d:%02d.%03d,%d,%d",
			h, cRet(err), v.Hour, v.Minute, v.Second, v.Millisecond, v.Microsecond, v.Nanosecond)
	case "DATETIME":
		v, err := DecodeDateTime(p)
		return fmt.Sprintf("DATETIME %s ret=%d value=%04d-%02d-%02d %02d:%02d:%02d.%03d,%d,%d",
			h, cRet(err), v.Date.Year, v.Date.Month, v.Date.Day,
			v.Time.Hour, v.Time.Minute, v.Time.Second, v.Time.Millisecond, v.Time.Microsecond, v.Time.Nanosecond)
	case "BUFFER":
		v, err := DecodeBuffer(p)
		return fmt.Sprintf("BUFFER %s ret=%d value=%s", h, cRet(err), hex.EncodeToString(v))
	}
	return "UNKNOWN"
}

func cRet(err error) int {
	switch {
	case err == nil:
		return 0
	case err == ErrBlankData:
		return 15
	case err == ErrIncompleteData:
		return -26
	case err == ErrInvalidData:
		return -29
	default:
		return -1
	}
}

type canonicalBuilder struct{ s string }

func newCanonicalBuilder() *canonicalBuilder { return &canonicalBuilder{} }

func (b *canonicalBuilder) addf(format string, args ...any) {
	if b.s != "" {
		b.s += " "
	}
	b.s += fmt.Sprintf(format, args...)
}

func (b *canonicalBuilder) hex(tag string, v []byte) {
	b.addf("%s=%s", tag, hex.EncodeToString(v))
}

func (b *canonicalBuilder) key(tag string, k MsgKey) {
	b.addf("%s.flags=%d", tag, k.Flags)
	b.addf("%s.svc=%d", tag, k.ServiceID)
	b.addf("%s.nameType=%d", tag, k.NameType)
	b.addf("%s.filter=%d", tag, k.Filter)
	b.addf("%s.ident=%d", tag, k.Identifier)
	b.addf("%s.attribType=%d", tag, k.AttribType)
	b.hex(tag, k.Name)
}
