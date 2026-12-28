/* eta-official-parity-oracle.c — 官方 ETA C (librssl.so 2.4.1.L2) 1:1 差分对拍 oracle。
 *
 * 用法：
 *   eta-official-parity-oracle gen   → 输出 <hex>\t<canonical C decode> 语料（每行一条）
 *   eta-official-parity-oracle dec <hex> → 只输出该 hex 的 canonical C decode
 *
 * gen 用官方 rsslEncodeMsg 逐类逐标志生成线上字节，再用官方 rsslDecodeMsg 解码，
 * 输出逐字段规范化结果；Go 侧解码器对同一 hex 输出相同 canonical 行即 1:1 一致。
 *
 * 编译（Linux，需官方 RTSDK C 头文件与 librssl.so）：
 *   gcc -DLinux -o /tmp/eta_parity_oracle eta-official-parity-oracle.c \
 *     -I"$INC/Util" -I"$INC/Codec" -I"$INC/Reactor" -I"$INC/Transport" \
 *     -I"$INC/RDM" -I"$INC/Cache" -I"$INC/Converter" -I"$INC/ansi" \
 *     -L"$LIB" -lrssl
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rtr/rsslTransport.h>
#include <rtr/rsslMsg.h>
#include <rtr/rsslIterators.h>
#include <rtr/rsslDataPackage.h>
#include <rtr/rsslMsgEncoders.h>
#include <rtr/rsslMsgDecoders.h>
#include <rtr/rsslPrimitiveDecoders.h>
#include <rtr/rsslFieldList.h>

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void dump_hex(const char *p, RsslUInt32 n)
{
	for (RsslUInt32 i = 0; i < n; i++) printf("%02x", (unsigned char)p[i]);
}

static void print_buf(const char *tag, const RsslBuffer *b)
{
	printf(" %s=", tag);
	dump_hex(b->data ? b->data : "", b->length);
}

static void print_key(const char *tag, const RsslMsgKey *k)
{
	printf(" %s.flags=%u %s.svc=%u %s.nameType=%u %s.filter=%u %s.ident=%d %s.attribType=%u",
		tag, (unsigned)k->flags, tag, (unsigned)k->serviceId, tag, (unsigned)k->nameType,
		tag, (unsigned)k->filter, tag, (int)k->identifier, tag, (unsigned)k->attribContainerType);
	print_buf(tag, &k->name);
}

/* 逐字段规范化输出，Go parity-probe 必须输出逐字节相同的一行。 */
static void canonical(const unsigned char *buf, RsslUInt32 len)
{
	RsslBuffer rbuf = { len, (char *)buf };
	RsslDecodeIterator it;
	rsslClearDecodeIterator(&it);
	rsslSetDecodeIteratorRWFVersion(&it, 14, 1);
	rsslSetDecodeIteratorBuffer(&it, &rbuf);
	RsslMsg m;
	rsslClearMsg(&m); /* 官方 API 约定：解码前清空消息结构，避免 CLOSE 等无 key 类读到残留 */
	RsslRet ret = rsslDecodeMsg(&it, &m);
	if (ret != RSSL_RET_SUCCESS) { printf("DECODE_ERR=%d", (int)ret); return; }

	printf("cls=%u dom=%u sid=%d ctr=%u flags=%u",
		(unsigned)m.msgBase.msgClass, (unsigned)m.msgBase.domainType,
		(int)m.msgBase.streamId, (unsigned)m.msgBase.containerType,
		(unsigned)m.msgBase.msgKey.flags);
	/* flags 按各消息类打印（未使用的类为 0） */
	switch (m.msgBase.msgClass) {
	case RSSL_MC_REQUEST: printf(" mflags=%u", (unsigned)m.requestMsg.flags); break;
	case RSSL_MC_REFRESH: printf(" mflags=%u", (unsigned)m.refreshMsg.flags); break;
	case RSSL_MC_UPDATE:  printf(" mflags=%u", (unsigned)m.updateMsg.flags); break;
	case RSSL_MC_STATUS:  printf(" mflags=%u", (unsigned)m.statusMsg.flags); break;
	case RSSL_MC_GENERIC: printf(" mflags=%u", (unsigned)m.genericMsg.flags); break;
	case RSSL_MC_POST:    printf(" mflags=%u", (unsigned)m.postMsg.flags); break;
	case RSSL_MC_ACK:     printf(" mflags=%u", (unsigned)m.ackMsg.flags); break;
	case RSSL_MC_CLOSE:   printf(" mflags=%u", (unsigned)m.closeMsg.flags); break;
	}
	print_key("key", &m.msgBase.msgKey);

	if (m.msgBase.msgClass == RSSL_MC_REFRESH || m.msgBase.msgClass == RSSL_MC_STATUS) {
		RsslState *s = (m.msgBase.msgClass == RSSL_MC_REFRESH) ? &m.refreshMsg.state : &m.statusMsg.state;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH ||
			(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_STATE))) {
			printf(" state=%u,%u,%u", (unsigned)s->streamState, (unsigned)s->dataState, (unsigned)s->code);
			print_buf("stateText", &s->text);
		}
	}
	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_QOS)) ||
		(m.msgBase.msgClass == RSSL_MC_REQUEST && (m.requestMsg.flags & RSSL_RQMF_HAS_QOS))) {
		RsslQos *q = (m.msgBase.msgClass == RSSL_MC_REFRESH) ? &m.refreshMsg.qos : &m.requestMsg.qos;
		printf(" qos=%u,%u,%u,%u,%u", (unsigned)q->timeliness, (unsigned)q->rate,
			(unsigned)q->dynamic, (unsigned)q->timeInfo, (unsigned)q->rateInfo);
	}
	if (m.msgBase.msgClass == RSSL_MC_REQUEST && (m.requestMsg.flags & RSSL_RQMF_HAS_WORST_QOS))
		printf(" worstQos=%u,%u,%u,%u,%u", (unsigned)m.requestMsg.worstQos.timeliness,
			(unsigned)m.requestMsg.worstQos.rate, (unsigned)m.requestMsg.worstQos.dynamic,
			(unsigned)m.requestMsg.worstQos.timeInfo, (unsigned)m.requestMsg.worstQos.rateInfo);

	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_SEQ_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_UPDATE && (m.updateMsg.flags & RSSL_UPMF_HAS_SEQ_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_GENERIC && (m.genericMsg.flags & RSSL_GNMF_HAS_SEQ_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_SEQ_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_ACK && (m.ackMsg.flags & RSSL_AKMF_HAS_SEQ_NUM))) {
		RsslUInt32 seq = 0;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH) seq = m.refreshMsg.seqNum;
		else if (m.msgBase.msgClass == RSSL_MC_UPDATE) seq = m.updateMsg.seqNum;
		else if (m.msgBase.msgClass == RSSL_MC_GENERIC) seq = m.genericMsg.seqNum;
		else if (m.msgBase.msgClass == RSSL_MC_POST) seq = m.postMsg.seqNum;
		else seq = m.ackMsg.seqNum;
		printf(" seq=%u", (unsigned)seq);
	}
	if (m.msgBase.msgClass == RSSL_MC_GENERIC && (m.genericMsg.flags & RSSL_GNMF_HAS_SECONDARY_SEQ_NUM))
		printf(" secondarySeq=%u", (unsigned)m.genericMsg.secondarySeqNum);
	if (m.msgBase.msgClass == RSSL_MC_UPDATE)
		printf(" updateType=%u", (unsigned)m.updateMsg.updateType);
	if (m.msgBase.msgClass == RSSL_MC_ACK) printf(" ackId=%u", (unsigned)m.ackMsg.ackId);
	if (m.msgBase.msgClass == RSSL_MC_ACK && (m.ackMsg.flags & RSSL_AKMF_HAS_NAK_CODE))
		printf(" nakCode=%u", (unsigned)m.ackMsg.nakCode);
	if (m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_POST_ID))
		printf(" postId=%u", (unsigned)m.postMsg.postId);

	if (m.msgBase.msgClass == RSSL_MC_REFRESH ||
		(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_GROUP_ID))) {
		RsslBuffer *g = (m.msgBase.msgClass == RSSL_MC_REFRESH) ? &m.refreshMsg.groupId : &m.statusMsg.groupId;
		print_buf("groupId", g);
	}
	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_PERM_DATA)) ||
		(m.msgBase.msgClass == RSSL_MC_UPDATE && (m.updateMsg.flags & RSSL_UPMF_HAS_PERM_DATA)) ||
		(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_PERM_DATA)) ||
		(m.msgBase.msgClass == RSSL_MC_GENERIC && (m.genericMsg.flags & RSSL_GNMF_HAS_PERM_DATA)) ||
		(m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_PERM_DATA))) {
		RsslBuffer *p = 0;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH) p = &m.refreshMsg.permData;
		else if (m.msgBase.msgClass == RSSL_MC_UPDATE) p = &m.updateMsg.permData;
		else if (m.msgBase.msgClass == RSSL_MC_STATUS) p = &m.statusMsg.permData;
		else if (m.msgBase.msgClass == RSSL_MC_GENERIC) p = &m.genericMsg.permData;
		else p = &m.postMsg.permData;
		print_buf("permData", p);
	}
	if ((m.msgBase.msgClass == RSSL_MC_POST) ||
		(m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_POST_USER_INFO)) ||
		(m.msgBase.msgClass == RSSL_MC_UPDATE && (m.updateMsg.flags & RSSL_UPMF_HAS_POST_USER_INFO)) ||
		(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_POST_USER_INFO))) {
		RsslPostUserInfo *pu = 0;
		if (m.msgBase.msgClass == RSSL_MC_POST) pu = &m.postMsg.postUserInfo;
		else if (m.msgBase.msgClass == RSSL_MC_REFRESH) pu = &m.refreshMsg.postUserInfo;
		else if (m.msgBase.msgClass == RSSL_MC_UPDATE) pu = &m.updateMsg.postUserInfo;
		else pu = &m.statusMsg.postUserInfo;
		printf(" postUser=%u,%u", (unsigned)pu->postUserAddr, (unsigned)pu->postUserId);
	}
	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_PART_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_GENERIC && (m.genericMsg.flags & RSSL_GNMF_HAS_PART_NUM)) ||
		(m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_PART_NUM))) {
		RsslUInt16 pn = 0;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH) pn = m.refreshMsg.partNum;
		else if (m.msgBase.msgClass == RSSL_MC_GENERIC) pn = m.genericMsg.partNum;
		else pn = m.postMsg.partNum;
		printf(" partNum=%u", (unsigned)pn);
	}
	if (m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_POST_USER_RIGHTS))
		printf(" rights=%u", (unsigned)m.postMsg.postUserRights);
	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_REQ_MSG_KEY)) ||
		(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_REQ_MSG_KEY)) ||
		(m.msgBase.msgClass == RSSL_MC_GENERIC && (m.genericMsg.flags & RSSL_GNMF_HAS_REQ_MSG_KEY))) {
		RsslMsgKey *rk = 0;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH) rk = &m.refreshMsg.reqMsgKey;
		else if (m.msgBase.msgClass == RSSL_MC_STATUS) rk = &m.statusMsg.reqMsgKey;
		else rk = &m.genericMsg.reqMsgKey;
		print_key("reqKey", rk);
	}
	if (m.msgBase.msgClass == RSSL_MC_ACK && (m.ackMsg.flags & RSSL_AKMF_HAS_TEXT))
		print_buf("ackText", &m.ackMsg.text);
	if ((m.msgBase.msgClass == RSSL_MC_REFRESH && (m.refreshMsg.flags & RSSL_RFMF_HAS_EXTENDED_HEADER)) ||
		(m.msgBase.msgClass == RSSL_MC_STATUS && (m.statusMsg.flags & RSSL_STMF_HAS_EXTENDED_HEADER)) ||
		(m.msgBase.msgClass == RSSL_MC_POST && (m.postMsg.flags & RSSL_PSMF_HAS_EXTENDED_HEADER)))
	{
		RsslBuffer *e = 0;
		if (m.msgBase.msgClass == RSSL_MC_REFRESH) e = &m.refreshMsg.extendedHeader;
		else if (m.msgBase.msgClass == RSSL_MC_STATUS) e = &m.statusMsg.extendedHeader;
		else e = &m.postMsg.extendedHeader;
		print_buf("extHdr", e);
	}
	print_buf("body", &m.msgBase.encDataBody);
}

/* 构造通用消息（所有可选字段都填好，避免 rsslEncodeMsg 校验失败），打印 hex + canonical。 */
static void emit(RsslMsg *msg, unsigned char *out, RsslUInt32 cap)
{
	RsslBuffer rbuf = { cap, (char *)out };
	RsslEncodeIterator it;
	rsslClearEncodeIterator(&it);
	rsslSetEncodeIteratorBuffer(&it, &rbuf);
	rsslSetEncodeIteratorRWFVersion(&it, 14, 1);
	RsslRet ret = rsslEncodeMsg(&it, msg);
	if (ret != RSSL_RET_SUCCESS) return;
	RsslUInt32 len = (RsslUInt32)((unsigned char *)it._curBufPtr - out);
	dump_hex(out, len);
	putchar('\t');
	canonical(out, len);
	putchar('\n');
}

static void set_key(RsslMsgKey *k, RsslUInt16 svc, RsslUInt16 flags)
{
	rsslClearMsgKey(k);
	k->flags = flags;
	k->serviceId = svc;
	k->nameType = 1;
	k->name.data = (char *)"XAG=";
	k->name.length = 4;
	k->filter = 0x00000007;
	k->identifier = -42;
	k->attribContainerType = RSSL_DT_NO_DATA;
}

/* 原始 payload 解码 canonical：覆盖 primitiveDecoders.c 全部已翻译原语。 */
static void prim(const char *type, const unsigned char *p, RsslUInt32 n)
{
	RsslBuffer b = { n, (char *)p };
	RsslDecodeIterator it;
	rsslClearDecodeIterator(&it);
	rsslSetDecodeIteratorRWFVersion(&it, 14, 1);
	rsslSetDecodeIteratorBuffer(&it, &b);
	/* 模拟 rsslDecodeFieldEntry 之后进入下一层原语解码的状态 */
	it._decodingLevel = 0;
	it._curBufPtr = (char *)p;
	it._levelInfo[0]._endBufPtr = (char *)p + n;
	it._levelInfo[1]._endBufPtr = (char *)p + n;
	printf("%s ", type);
	dump_hex(p, n);
	if (strcmp(type, "REAL") == 0) {
		RsslReal v; RsslRet r = rsslDecodeReal(&it, &v);
		char str[64] = {0};
		RsslBuffer ob = { sizeof(str), str };
		if (r == RSSL_RET_SUCCESS) rsslRealToString(&ob, &v);
		printf(" ret=%d blank=%d hint=%u value=%lld str=%s\n", (int)r, (int)v.isBlank,
			(unsigned)v.hint, (long long)v.value, str);
	} else if (strcmp(type, "UINT") == 0) {
		RsslUInt64 v = 0; RsslRet r = rsslDecodeUInt(&it, &v);
		printf(" ret=%d value=%llu\n", (int)r, (unsigned long long)v);
	} else if (strcmp(type, "INT") == 0) {
		RsslInt64 v = 0; RsslRet r = rsslDecodeInt(&it, &v);
		printf(" ret=%d value=%lld\n", (int)r, (long long)v);
	} else if (strcmp(type, "ENUM") == 0) {
		RsslEnum v = 0; RsslRet r = rsslDecodeEnum(&it, &v);
		printf(" ret=%d value=%u\n", (int)r, (unsigned)v);
	} else if (strcmp(type, "DATE") == 0) {
		RsslDate v; rsslClearDate(&v); RsslRet r = rsslDecodeDate(&it, &v);
		printf(" ret=%d value=%04u-%02u-%02u\n", (int)r, (unsigned)v.year, (unsigned)v.month, (unsigned)v.day);
	} else if (strcmp(type, "TIME") == 0) {
		RsslTime v; rsslClearTime(&v); RsslRet r = rsslDecodeTime(&it, &v);
		printf(" ret=%d value=%02u:%02u:%02u.%03u,%u,%u\n", (int)r, (unsigned)v.hour, (unsigned)v.minute,
			(unsigned)v.second, (unsigned)v.millisecond, (unsigned)v.microsecond, (unsigned)v.nanosecond);
	} else if (strcmp(type, "DATETIME") == 0) {
		RsslDateTime v; rsslClearDateTime(&v); RsslRet r = rsslDecodeDateTime(&it, &v);
		printf(" ret=%d value=%04u-%02u-%02u %02u:%02u:%02u.%03u,%u,%u\n", (int)r,
			(unsigned)v.date.year, (unsigned)v.date.month, (unsigned)v.date.day,
			(unsigned)v.time.hour, (unsigned)v.time.minute, (unsigned)v.time.second,
			(unsigned)v.time.millisecond, (unsigned)v.time.microsecond, (unsigned)v.time.nanosecond);
	} else if (strcmp(type, "BUFFER") == 0) {
		RsslBuffer v; rsslClearBuffer(&v); RsslRet r = rsslDecodeBuffer(&it, &v);
		printf(" ret=%d value=", (int)r); dump_hex(v.data ? v.data : "", v.length); putchar('\n');
	}
}

static void prim_corpus(void)
{
	/* REAL：format/hint 覆盖 0..35（含 INF/NEG_INF/NAN/blank），长度 0/1/2/4/8/9 */
	prim("REAL", (const unsigned char *)"", 0);
	for (int hint = 0; hint < 36; hint++) {
		unsigned char p[9] = { (unsigned char)hint, 0x06, 0x82, 0x68, 0x00, 0x00, 0x00, 0x00, 0x00 };
		prim("REAL", p, 1);
		prim("REAL", p, 2);
		prim("REAL", p, 4);
		if (hint < 22) prim("REAL", p, 8);
		prim("REAL", p, 9);
	}
	/* UINT/INT：0..9 长度 + 符号边界 */
	for (int n = 0; n <= 9; n++) {
		unsigned char p[9];
		for (int i = 0; i < 9; i++) p[i] = (unsigned char)(0x80 | (i * 0x11));
		prim("UINT", p, (RsslUInt32)n);
		prim("INT", p, (RsslUInt32)n);
	}
	unsigned char zeros[9] = {0};
	for (int n = 1; n <= 8; n++) { prim("UINT", zeros, (RsslUInt32)n); prim("INT", zeros, (RsslUInt32)n); }
	/* ENUM：0..3 */
	for (int n = 0; n <= 3; n++) prim("ENUM", (const unsigned char *)"\x01\x02\x03", (RsslUInt32)n);
	/* DATE：0/4 + 非法 3 */
	prim("DATE", (const unsigned char *)"", 0);
	prim("DATE", (const unsigned char *)"\x17\x0b\x07\xea", 4);
	prim("DATE", (const unsigned char *)"\x00\x00\x00\x00", 4);
	prim("DATE", (const unsigned char *)"\x01\x02\x03", 3);
	/* TIME：0/2/3/5/7/8 + 非法 1/4/6/9，含 blank 哨兵与 micro/nano 打包 */
	prim("TIME", (const unsigned char *)"", 0);
	prim("TIME", (const unsigned char *)"\xff\xff", 2);
	prim("TIME", (const unsigned char *)"\x06\x2d", 2);
	prim("TIME", (const unsigned char *)"\xff\xff\xff", 3);
	prim("TIME", (const unsigned char *)"\x06\x2d\x00", 3);
	prim("TIME", (const unsigned char *)"\xff\xff\xff\xff\xff", 5);
	prim("TIME", (const unsigned char *)"\x06\x2d\x00\x00\x64", 5);
	prim("TIME", (const unsigned char *)"\xff\xff\xff\xff\xff\x07\xff", 7);
	prim("TIME", (const unsigned char *)"\x06\x2d\x00\x00\x64\x00\x05", 7);
	prim("TIME", (const unsigned char *)"\xff\xff\xff\xff\xff\x3f\xff\xff", 8);
	prim("TIME", (const unsigned char *)"\x06\x2d\x00\x00\x64\x10\x05\x07", 8);
	for (int n = 1; n <= 9; n += 2) if (n != 7 && n != 9) prim("TIME", zeros, (RsslUInt32)n);
	/* DATETIME：0/6/7/9/11/12 + 非法 8/10，含 blank 哨兵 */
	prim("DATETIME", (const unsigned char *)"", 0);
	prim("DATETIME", (const unsigned char *)"\x00\x00\x00\x00\xff\xff\xff\xff\xff\x3f\xff\xff", 12);
	prim("DATETIME", (const unsigned char *)"\x17\x0c\x07\xea\x06\x2d\x00\x00\x64\x10\x05\x07", 12);
	prim("DATETIME", (const unsigned char *)"\x17\x0c\x07\xea\x06\x2d", 6);
	prim("DATETIME", (const unsigned char *)"\x17\x0c\x07\xea\x06\x2d\x00", 7);
	prim("DATETIME", (const unsigned char *)"\x17\x0c\x07\xea\x06\x2d\x00\x00\x64", 9);
	prim("DATETIME", (const unsigned char *)"\x17\x0c\x07\xea\x06\x2d\x00\x00\x64\x00\x05", 11);
	prim("DATETIME", zeros, 8);
	prim("DATETIME", zeros, 10);
	/* BUFFER */
	prim("BUFFER", (const unsigned char *)"", 0);
	prim("BUFFER", (const unsigned char *)"ABC", 3);
}

static void set_common(RsslMsg *m, RsslUInt8 cls, RsslInt32 sid)
{
	rsslClearMsg(m);
	m->msgBase.msgClass = cls;
	m->msgBase.domainType = RSSL_DMT_MARKET_PRICE;
	m->msgBase.containerType = RSSL_DT_NO_DATA;
	m->msgBase.streamId = sid;
	set_key(&m->msgBase.msgKey, 359, RSSL_MKF_HAS_SERVICE_ID | RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE);
}

int main(int argc, char **argv)
{
	RsslError error;
	if (rsslInitialize(RSSL_LOCK_NONE, &error) != RSSL_RET_SUCCESS) {
		fprintf(stderr, "rsslInitialize failed: %s\n", error.text);
		return 1;
	}
	unsigned char out[4096];

	if (argc >= 2 && strcmp(argv[1], "prim") == 0) {
		prim_corpus();
		rsslUninitialize();
		return 0;
	}

	if (argc >= 3 && strcmp(argv[1], "dec") == 0) {
		size_t n = strlen(argv[2]) / 2;
		char *buf = (char *)malloc(n ? n : 1);
		for (size_t i = 0; i < n; i++) {
			int hi = hexval(argv[2][2 * i]), lo = hexval(argv[2][2 * i + 1]);
			if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex\n"); return 2; }
			buf[i] = (char)((hi << 4) | lo);
		}
		canonical((const unsigned char *)buf, (RsslUInt32)n);
		putchar('\n');
		free(buf);
		rsslUninitialize();
		return 0;
	}

	if (argc < 2 || strcmp(argv[1], "gen") != 0) {
		fprintf(stderr, "usage: %s gen | dec <hex>\n", argv[0]);
		return 2;
	}

	/* ---- REFRESH：逐位覆盖 12 个解码相关 flags + 边界 key ---- */
	for (RsslUInt16 f = 0; f <= 0x2000; f = (RsslUInt16)((f == 0) ? 1 : f << 1)) {
		if (f == 0x0004 || f == 0x0800 || f == 0x4000) continue; /* 非解码字段 */
		RsslMsg m; set_common(&m, RSSL_MC_REFRESH, 3);
		m.refreshMsg.flags = (RsslUInt16)(f);
		m.refreshMsg.state.streamState = RSSL_STREAM_OPEN;
		m.refreshMsg.state.dataState = RSSL_DATA_OK;
		m.refreshMsg.state.code = RSSL_SC_NONE;
		m.refreshMsg.state.text.data = (char *)"ok"; m.refreshMsg.state.text.length = 2;
		m.refreshMsg.seqNum = 12345;
		m.refreshMsg.groupId.data = (char *)"G1"; m.refreshMsg.groupId.length = 2;
		m.refreshMsg.permData.data = (char *)"PD"; m.refreshMsg.permData.length = 2;
		m.refreshMsg.qos.timeliness = RSSL_QOS_TIME_REALTIME;
		m.refreshMsg.qos.rate = RSSL_QOS_RATE_TICK_BY_TICK;
		m.refreshMsg.qos.dynamic = 1;
		m.refreshMsg.extendedHeader.data = (char *)"EH"; m.refreshMsg.extendedHeader.length = 2;
		m.refreshMsg.postUserInfo.postUserAddr = 0x01020304;
		m.refreshMsg.postUserInfo.postUserId = 0x05060708;
		m.refreshMsg.partNum = 17;
		if (f & RSSL_RFMF_HAS_REQ_MSG_KEY) set_key(&m.refreshMsg.reqMsgKey, 0, RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE);
		emit(&m, out, sizeof(out));
	}

	/* ---- UPDATE：逐位 flags ---- */
	for (RsslUInt16 f = 1; f <= 0x0200; f = (RsslUInt16)(f << 1)) {
		if (f == 0x0040 || f == 0x0080 || f == 0x0100 || f == 0x0400) continue;
		RsslMsg m; set_common(&m, RSSL_MC_UPDATE, 4);
		m.updateMsg.flags = f;
		m.updateMsg.updateType = 1;
		m.updateMsg.seqNum = 50222;
		m.updateMsg.conflationCount = 5; m.updateMsg.conflationTime = 250;
		m.updateMsg.permData.data = (char *)"UP"; m.updateMsg.permData.length = 2;
		m.updateMsg.extendedHeader.data = (char *)"UE"; m.updateMsg.extendedHeader.length = 2;
		m.updateMsg.postUserInfo.postUserAddr = 0x11121314;
		m.updateMsg.postUserInfo.postUserId = 0x15161718;
		emit(&m, out, sizeof(out));
	}

	/* ---- STATUS：逐位 flags（含 CLEAR_CACHE/PRIVATE_STREAM/QUALIFIED_STREAM 负向锁） ---- */
	for (RsslUInt16 f = 1; f <= 0x0400; f = (RsslUInt16)(f << 1)) {
		RsslMsg m; set_common(&m, RSSL_MC_STATUS, 5);
		m.statusMsg.flags = f;
		m.statusMsg.state.streamState = RSSL_STREAM_OPEN;
		m.statusMsg.state.dataState = RSSL_DATA_SUSPECT;
		m.statusMsg.state.code = RSSL_SC_NONE;
		m.statusMsg.state.text.data = (char *)"suspect"; m.statusMsg.state.text.length = 7;
		m.statusMsg.groupId.data = (char *)"SG"; m.statusMsg.groupId.length = 2;
		m.statusMsg.permData.data = (char *)"SP"; m.statusMsg.permData.length = 2;
		m.statusMsg.extendedHeader.data = (char *)"SE"; m.statusMsg.extendedHeader.length = 2;
		m.statusMsg.postUserInfo.postUserAddr = 0x21222324;
		m.statusMsg.postUserInfo.postUserId = 0x25262728;
		if (f & RSSL_STMF_HAS_REQ_MSG_KEY) set_key(&m.statusMsg.reqMsgKey, 0, RSSL_MKF_HAS_NAME);
		emit(&m, out, sizeof(out));
	}

	/* ---- GENERIC：逐位 flags ---- */
	for (RsslUInt16 f = 1; f <= 0x0080; f = (RsslUInt16)(f << 1)) {
		RsslMsg m; set_common(&m, RSSL_MC_GENERIC, 8);
		m.genericMsg.flags = f;
		m.genericMsg.seqNum = 11; m.genericMsg.secondarySeqNum = 12;
		m.genericMsg.permData.data = (char *)"GP"; m.genericMsg.permData.length = 2;
		m.genericMsg.extendedHeader.data = (char *)"GE"; m.genericMsg.extendedHeader.length = 2;
		m.genericMsg.partNum = 13;
		if (f & RSSL_GNMF_HAS_REQ_MSG_KEY) set_key(&m.genericMsg.reqMsgKey, 0, RSSL_MKF_HAS_NAME);
		emit(&m, out, sizeof(out));
	}

	/* ---- POST：逐位 flags ---- */
	for (RsslUInt16 f = 1; f <= 0x0200; f = (RsslUInt16)(f << 1)) {
		RsslMsg m; set_common(&m, RSSL_MC_POST, 9);
		m.postMsg.flags = f;
		m.postMsg.postUserInfo.postUserAddr = 0x0A0B0C0D;
		m.postMsg.postUserInfo.postUserId = 0x0E0F1011;
		m.postMsg.seqNum = 21; m.postMsg.postId = 22;
		m.postMsg.permData.data = (char *)"PM"; m.postMsg.permData.length = 2;
		m.postMsg.extendedHeader.data = (char *)"PE"; m.postMsg.extendedHeader.length = 2;
		m.postMsg.partNum = 23; m.postMsg.postUserRights = 3;
		emit(&m, out, sizeof(out));
	}

	/* ---- ACK：逐位 flags ---- */
	for (RsslUInt16 f = 1; f <= 0x0040; f = (RsslUInt16)(f << 1)) {
		RsslMsg m; set_common(&m, RSSL_MC_ACK, 10);
		m.ackMsg.flags = f;
		m.ackMsg.ackId = 31; m.ackMsg.nakCode = RSSL_NAKC_SYMBOL_UNKNOWN;
		m.ackMsg.text.data = (char *)"na"; m.ackMsg.text.length = 2;
		m.ackMsg.seqNum = 32;
		m.ackMsg.extendedHeader.data = (char *)"AE"; m.ackMsg.extendedHeader.length = 2;
		emit(&m, out, sizeof(out));
	}

	/* ---- REQUEST：逐位解码相关 flags + 边界 serviceId ---- */
	for (RsslUInt16 f = 1; f <= 0x0080; f = (RsslUInt16)(f << 1)) {
		RsslMsg m; set_common(&m, RSSL_MC_REQUEST, 11);
		m.requestMsg.flags = (RsslUInt16)(f | RSSL_RQMF_STREAMING);
		m.requestMsg.priorityClass = 1; m.requestMsg.priorityCount = 2;
		m.requestMsg.qos.timeliness = RSSL_QOS_TIME_REALTIME;
		m.requestMsg.qos.rate = RSSL_QOS_RATE_TICK_BY_TICK;
		m.requestMsg.qos.dynamic = 1;
		m.requestMsg.worstQos.timeliness = RSSL_QOS_TIME_DELAYED_UNKNOWN;
		m.requestMsg.worstQos.rate = RSSL_QOS_RATE_JIT_CONFLATED;
		m.requestMsg.worstQos.dynamic = 1;
		m.requestMsg.extendedHeader.data = (char *)"RE"; m.requestMsg.extendedHeader.length = 2;
		emit(&m, out, sizeof(out));
	}
	for (int i = 0; i < 4; i++) {
		RsslUInt16 svc_arr[4] = { 0, 253, 254, 65535 };
		RsslMsg m; set_common(&m, RSSL_MC_REQUEST, 12);
		set_key(&m.msgBase.msgKey, svc_arr[i], RSSL_MKF_HAS_SERVICE_ID | RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE | RSSL_MKF_HAS_FILTER | RSSL_MKF_HAS_IDENTIFIER);
		m.requestMsg.flags = RSSL_RQMF_STREAMING;
		emit(&m, out, sizeof(out));
	}

	/* ---- CLOSE ---- */
	{
		RsslMsg m; set_common(&m, RSSL_MC_CLOSE, 13);
		emit(&m, out, sizeof(out));
		m.closeMsg.flags = RSSL_CLMF_HAS_EXTENDED_HEADER;
		m.closeMsg.extendedHeader.data = (char *)"CE"; m.closeMsg.extendedHeader.length = 2;
		emit(&m, out, sizeof(out));
	}

	rsslUninitialize();
	return 0;
}
