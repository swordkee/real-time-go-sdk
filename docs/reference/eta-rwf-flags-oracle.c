/* eta-rwf-flags-oracle.c — 用 ETA C (librssl.so) 编码 STATUS/GENERIC/POST/ACK 消息，
 * 打印逐字节 hex 与标志常量，为纯 Go rwf 解码器提供**来自真实 C 库**的黄金向量。
 *
 * 编译（Linux）：
 *   INC=<Real-Time-SDK>/Cpp-C/Eta/Include
 *   gcc -DLinux -o /tmp/eta_flags_oracle eta-rwf-flags-oracle.c \
 *     -I"$INC/Util" -I"$INC/Codec" -I"$INC/Reactor" -I"$INC/Transport" \
 *     -I"$INC/RDM" -I"$INC/Cache" -I"$INC/Converter" -I"$INC/ansi" \
 *     -L<librssl.so 所在目录> -lrssl
 *   LD_LIBRARY_PATH=<该目录> /tmp/eta_flags_oracle
 */
#include <stdio.h>
#include <string.h>

#include <rtr/rsslTransport.h>
#include <rtr/rsslMsg.h>
#include <rtr/rsslIterators.h>
#include <rtr/rsslDataPackage.h>
#include <rtr/rsslMsgEncoders.h>

static void dump(const char *name, const unsigned char *buf, RsslUInt32 len)
{
    printf("%s len=%u hex=", name, len);
    for (RsslUInt32 i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

static int encode(RsslMsg *msg, unsigned char *out, RsslUInt32 cap, RsslUInt32 *outLen)
{
    RsslBuffer rbuf;
    RsslEncodeIterator it;
    rbuf.data = (char *)out;
    rbuf.length = cap;
    rsslClearEncodeIterator(&it);
    rsslSetEncodeIteratorBuffer(&it, &rbuf);
    rsslSetEncodeIteratorRWFVersion(&it, 14, 1);
    RsslRet ret = rsslEncodeMsg(&it, msg);
    if (ret != RSSL_RET_SUCCESS) {
        printf("encode failed ret=%d (%s)\n", ret, rsslRetCodeToString(ret));
        return -1;
    }
    *outLen = (RsslUInt32)((unsigned char *)it._curBufPtr - out);
    return 0;
}

int main(void)
{
    RsslError error;
    if (rsslInitialize(RSSL_LOCK_NONE, &error) != RSSL_RET_SUCCESS) {
        printf("rsslInitialize failed: %s\n", error.text);
        return 1;
    }
    unsigned char out[2048];
    RsslUInt32 len = 0;

    /* 打印 C 头文件真实 flag 常量（供门禁直接比对，不依赖 Go 侧常量） */
    printf("CONST STATUS_POST_USER_INFO=0x%04x STATUS_REQ_MSG_KEY=0x%04x\n",
        (unsigned)RSSL_STMF_HAS_POST_USER_INFO, (unsigned)RSSL_STMF_HAS_REQ_MSG_KEY);
    printf("CONST GENERIC_MSG_KEY=0x%04x GENERIC_SEQ_NUM=0x%04x\n",
        (unsigned)RSSL_GNMF_HAS_MSG_KEY, (unsigned)RSSL_GNMF_HAS_SEQ_NUM);
    printf("CONST POST_POST_ID=0x%04x POST_MSG_KEY=0x%04x POST_SEQ_NUM=0x%04x POST_PERM_DATA=0x%04x POST_PART_NUM=0x%04x POST_USER_RIGHTS=0x%04x\n",
        (unsigned)RSSL_PSMF_HAS_POST_ID, (unsigned)RSSL_PSMF_HAS_MSG_KEY,
        (unsigned)RSSL_PSMF_HAS_SEQ_NUM, (unsigned)RSSL_PSMF_HAS_PERM_DATA,
        (unsigned)RSSL_PSMF_HAS_PART_NUM, (unsigned)RSSL_PSMF_HAS_POST_USER_RIGHTS);
    printf("CONST ACK_MSG_KEY=0x%04x ACK_NAK_CODE=0x%04x ACK_SEQ_NUM=0x%04x\n",
        (unsigned)RSSL_AKMF_HAS_MSG_KEY, (unsigned)RSSL_AKMF_HAS_NAK_CODE,
        (unsigned)RSSL_AKMF_HAS_SEQ_NUM);

    /* 1) STATUS: HAS_STATE|HAS_MSG_KEY|HAS_POST_USER_INFO|HAS_REQ_MSG_KEY|HAS_GROUP_ID|HAS_PERM_DATA */
    {
        RsslMsg msg;
        rsslClearMsg(&msg);
        msg.msgBase.msgClass = RSSL_MC_STATUS;
        msg.msgBase.domainType = RSSL_DMT_MARKET_PRICE;
        msg.msgBase.containerType = RSSL_DT_NO_DATA;
        msg.msgBase.streamId = 5;
        msg.statusMsg.flags = RSSL_STMF_HAS_STATE | RSSL_STMF_HAS_MSG_KEY |
            RSSL_STMF_HAS_POST_USER_INFO | RSSL_STMF_HAS_REQ_MSG_KEY |
            RSSL_STMF_HAS_GROUP_ID | RSSL_STMF_HAS_PERM_DATA;
        msg.statusMsg.state.streamState = RSSL_STREAM_OPEN;
        msg.statusMsg.state.dataState = RSSL_DATA_OK;
        msg.statusMsg.state.code = RSSL_SC_NONE;
        msg.statusMsg.state.text.data = (char *)"ok";
        msg.statusMsg.state.text.length = 2;
        msg.statusMsg.groupId.data = (char *)"G1";
        msg.statusMsg.groupId.length = 2;
        msg.statusMsg.permData.data = (char *)"PD";
        msg.statusMsg.permData.length = 2;
        msg.msgBase.msgKey.flags = RSSL_MKF_HAS_SERVICE_ID | RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE;
        msg.msgBase.msgKey.serviceId = 7;
        msg.msgBase.msgKey.name.data = (char *)"XAG=";
        msg.msgBase.msgKey.name.length = 4;
        msg.msgBase.msgKey.nameType = 1; /* RSSL_ENAME_TYPE_RIC */
        msg.statusMsg.reqMsgKey.flags = RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE;
        msg.statusMsg.reqMsgKey.name.data = (char *)"REQ";
        msg.statusMsg.reqMsgKey.name.length = 3;
        msg.statusMsg.reqMsgKey.nameType = 1;
        msg.statusMsg.postUserInfo.postUserAddr = 0x01020304;
        msg.statusMsg.postUserInfo.postUserId = 0x05060708;
        if (encode(&msg, out, sizeof(out), &len) == 0)
            dump("STATUS", out, len);
    }

    /* 2) GENERIC: HAS_SEQ_NUM|HAS_SECONDARY_SEQ_NUM|HAS_MSG_KEY|HAS_PART_NUM|HAS_REQ_MSG_KEY */
    {
        RsslMsg msg;
        rsslClearMsg(&msg);
        msg.msgBase.msgClass = RSSL_MC_GENERIC;
        msg.msgBase.domainType = RSSL_DMT_MARKET_PRICE;
        msg.msgBase.containerType = RSSL_DT_NO_DATA;
        msg.msgBase.streamId = 8;
        msg.genericMsg.flags = RSSL_GNMF_HAS_SEQ_NUM | RSSL_GNMF_HAS_SECONDARY_SEQ_NUM |
            RSSL_GNMF_HAS_MSG_KEY | RSSL_GNMF_HAS_PART_NUM | RSSL_GNMF_HAS_REQ_MSG_KEY;
        msg.genericMsg.seqNum = 11;
        msg.genericMsg.secondarySeqNum = 12;
        msg.genericMsg.partNum = 13;
        msg.msgBase.msgKey.flags = RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE;
        msg.msgBase.msgKey.name.data = (char *)"GEN";
        msg.msgBase.msgKey.name.length = 3;
        msg.msgBase.msgKey.nameType = 1; /* RSSL_ENAME_TYPE_RIC */
        msg.genericMsg.reqMsgKey.flags = RSSL_MKF_HAS_NAME;
        msg.genericMsg.reqMsgKey.name.data = (char *)"RQ";
        msg.genericMsg.reqMsgKey.name.length = 2;
        if (encode(&msg, out, sizeof(out), &len) == 0)
            dump("GENERIC", out, len);
    }

    /* 3) POST: HAS_POST_ID|HAS_SEQ_NUM|HAS_MSG_KEY|HAS_PERM_DATA|HAS_PART_NUM|HAS_POST_USER_RIGHTS */
    {
        RsslMsg msg;
        rsslClearMsg(&msg);
        msg.msgBase.msgClass = RSSL_MC_POST;
        msg.msgBase.domainType = RSSL_DMT_MARKET_PRICE;
        msg.msgBase.containerType = RSSL_DT_NO_DATA;
        msg.msgBase.streamId = 9;
        msg.postMsg.flags = RSSL_PSMF_HAS_POST_ID | RSSL_PSMF_HAS_SEQ_NUM |
            RSSL_PSMF_HAS_MSG_KEY | RSSL_PSMF_HAS_PERM_DATA |
            RSSL_PSMF_HAS_PART_NUM | RSSL_PSMF_HAS_POST_USER_RIGHTS;
        msg.postMsg.postUserInfo.postUserAddr = 0x0A0B0C0D;
        msg.postMsg.postUserInfo.postUserId = 0x0E0F1011;
        msg.postMsg.seqNum = 21;
        msg.postMsg.postId = 22;
        msg.postMsg.permData.data = (char *)"PM";
        msg.postMsg.permData.length = 2;
        msg.msgBase.msgKey.flags = RSSL_MKF_HAS_NAME | RSSL_MKF_HAS_NAME_TYPE;
        msg.msgBase.msgKey.name.data = (char *)"PST";
        msg.msgBase.msgKey.name.length = 3;
        msg.msgBase.msgKey.nameType = 1; /* RSSL_ENAME_TYPE_RIC */
        msg.postMsg.partNum = 23;
        msg.postMsg.postUserRights = 3;
        if (encode(&msg, out, sizeof(out), &len) == 0)
            dump("POST", out, len);
    }

    /* 4) ACK: HAS_TEXT|HAS_SEQ_NUM|HAS_NAK_CODE|HAS_MSG_KEY */
    {
        RsslMsg msg;
        rsslClearMsg(&msg);
        msg.msgBase.msgClass = RSSL_MC_ACK;
        msg.msgBase.domainType = RSSL_DMT_LOGIN;
        msg.msgBase.containerType = RSSL_DT_NO_DATA;
        msg.msgBase.streamId = 10;
        msg.ackMsg.flags = RSSL_AKMF_HAS_TEXT | RSSL_AKMF_HAS_SEQ_NUM |
            RSSL_AKMF_HAS_NAK_CODE | RSSL_AKMF_HAS_MSG_KEY;
        msg.ackMsg.ackId = 31;
        msg.ackMsg.nakCode = RSSL_NAKC_SYMBOL_UNKNOWN;
        msg.ackMsg.text.data = (char *)"na";
        msg.ackMsg.text.length = 2;
        msg.ackMsg.seqNum = 32;
        msg.msgBase.msgKey.flags = RSSL_MKF_HAS_NAME;
        msg.msgBase.msgKey.name.data = (char *)"ACK";
        msg.msgBase.msgKey.name.length = 3;
        if (encode(&msg, out, sizeof(out), &len) == 0)
            dump("ACK", out, len);
    }

    rsslUninitialize();
    return 0;
}
