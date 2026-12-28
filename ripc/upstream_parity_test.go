package ripc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// 本文件锁住与 RTSDK C（54722c8350a6）ipcReadSession / ipcWaitAck / ipcSendClientKey
// 逐条对齐的协议不变量；向量按 C 源码构造，不复用 Go 实现常量做自证。

// rawConn 返回一条已完成握手的 Conn（服务端握手脚本可定制）。
func handshakeConn(t *testing.T, cfg Config, ack []byte) (*Conn, net.Conn) {
	t.Helper()
	srv, cli := tcpPair(t)
	go func() {
		if _, err := tryReadFrame(srv); err != nil {
			return
		}
		writeAll(t, srv, ack)
		drainFrame(srv)
	}()
	c, err := New(cli, cfg)
	if err != nil {
		srv.Close()
		cli.Close()
		t.Fatalf("握手失败: %v", err)
	}
	return c, srv
}

func testCfg() Config {
	cfg := DefaultConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = 1
	cfg.Timeout = 2 * time.Second
	return cfg
}

// C rsslSocketTransportImpl.c:7885 + 6113-6150：v14 客户端请求 key exchange 后
// 对端降级到 RIPC_VERSION_13 ⇒ ipcSendClientKey 返回 RIPC_CONN_ERROR（fail-closed）。
func TestUpstreamDowngradeFailsClosed(t *testing.T) {
	srv, cli := tcpPair(t)
	defer srv.Close()
	defer cli.Close()
	cfg := testCfg() // cfg.ConnVersion = connVer14（请求 v14）
	go func() {
		_, _ = tryReadFrame(srv)
		writeAll(t, srv, connAck(8 /* RIPC_VERSION_13 */, 6144, 60, false))
		drainFrame(srv)
	}()
	_, err := New(cli, cfg)
	if err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("v14->v13 降级必须 fail-closed（ErrProtocol），实际 err=%v", err)
	}
}

// C rsslSocketTransportImpl.c:7468,7481：v14 请求了 key exchange 却收到缺段的 connack
// 必须 fail-closed（不能靠 b[19] 判断做 fail-open 放宽）。
func TestUpstreamV14ConnAckRequiresKeyExchange(t *testing.T) {
	ack := connAck(9, 6144, 60, false)
	// 删掉 keyExchange,0,0 三段（偏移 19..21），仅留组件版本段
	ack = append(ack[:19], ack[22:]...)
	binary.BigEndian.PutUint16(ack[:2], uint16(len(ack)))
	srv, cli := tcpPair(t)
	defer srv.Close()
	defer cli.Close()
	go func() {
		_, _ = tryReadFrame(srv)
		writeAll(t, srv, ack)
		drainFrame(srv)
	}()
	if _, err := New(cli, testCfg()); err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("v14 connack 缺 key exchange 段必须 fail-closed，实际 err=%v", err)
	}
}

// C rsslSocketTransportImpl.c:7481-7515：TR_SL_1 时 cc>=46 且 encLen==24，
// 否则 RIPC_CONN_ERROR。
func TestUpstreamKeyExchangeEncLenGuard(t *testing.T) {
	bad := connAck(9, 6144, 60, true)
	// connAck 尾部布局：... keyExchange, trSL1, 24(encLen), 8B P, 8B G, 8B sendKey, 1,0
	bad[len(bad)-27] = 8 // encLen 篡改为 8（短于 C 要求的 24）
	srv, cli := tcpPair(t)
	defer srv.Close()
	defer cli.Close()
	go func() {
		_, _ = tryReadFrame(srv)
		writeAll(t, srv, bad)
		drainFrame(srv)
	}()
	if _, err := New(cli, testCfg()); err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("encLen!=24 必须 fail-closed（ErrProtocol），实际 err=%v", err)
	}
}

// C rsslSocketTransportImpl.c:1018-1029：未压缩帧必须带 IPC_DATA(0x02) 完整性位。
func TestUpstreamUncompressedRequiresIPCData(t *testing.T) {
	c, srv := handshakeConn(t, testCfg(), connAck(9, 6144, 60, false))
	defer c.Close()
	defer srv.Close()

	for _, op := range []byte{0x00, ipcPacking} {
		frame := []byte{0x00, 0x08, op, 'A', 'B', 'C', 'D', 'E'}
		if err := c.dispatchFrame(frame); err == nil || !errors.Is(err, ErrProtocol) {
			t.Errorf("opcode=%#x 缺 IPC_DATA 必须拒绝，实际 err=%v", op, err)
		}
	}
	// 真实 C 心跳帧 00 03 02 仍必须识别为 ping
	if err := c.dispatchFrame([]byte{0x00, 0x03, ipcData}); err != nil {
		t.Errorf("ping 帧被误拒: %v", err)
	}
	select {
	case ev := <-c.events:
		if !ev.ping {
			t.Error("00 03 02 应产生 ping 事件")
		}
	default:
		t.Error("00 03 02 未产生 ping 事件")
	}
}

// C rsslSocketTransportImpl.c:946,1006：帧长不得超过协商的 maxMsgSize
// (= maxUserMsgSize + dataHeaderLen)。
func TestUpstreamFrameBoundByNegotiatedMaxMsg(t *testing.T) {
	c, srv := handshakeConn(t, testCfg(), connAck(9, 16, 60, false))
	defer c.Close()
	defer srv.Close()
	big := make([]byte, 64)
	binary.BigEndian.PutUint16(big[:2], uint16(len(big)))
	c.br = bufio.NewReader(bytes.NewReader(big))
	if _, err := c.readRawFrame(); err == nil || !errors.Is(err, ErrProtocol) {
		t.Fatalf("超过协商 maxMsgSize 的帧必须拒绝，实际 err=%v", err)
	}
}

// C rsslSocketTransportImpl.c:1157-1203, 2407-2408, 2705, 1522：
// IPC_COMP_FRAG 两帧压缩时，首帧 b[2] 携带 IPC_PACKING，extOp 携带 IPC_FRAG_HEADER；
// 解压后必须按首帧头的 packing + frag 语义拆包/装配，而不是按第二帧的 IPC_COMP_DATA。
func TestUpstreamCompressedFragPacking(t *testing.T) {
	srv, cli := tcpPair(t)
	defer srv.Close()
	defer cli.Close()
	cfg := testCfg()
	ack := connAck(9, 6144, 60, false)
	// C ipcWaitAck: comp=2 (LZ4)
	binary.BigEndian.PutUint16(ack[16:18], compLZ4)

	m1 := []byte("message-one")
	m2 := []byte("message-two")
	var packed bytes.Buffer
	for _, m := range [][]byte{m1, m2} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(m)))
		packed.Write(l[:])
		packed.Write(m)
	}
	// raw LZ4 block（literal-only 序列，LZ4_decompress_safe 合法输入）
	comp := lz4LiteralBlock(packed.Bytes())
	cut := len(comp) / 2
	const fragID = 7
	first := make([]byte, 10+cut)
	binary.BigEndian.PutUint16(first[:2], uint16(len(first)))
	first[2] = ipcExtendedFlags | ipcCompData | ipcPacking | ipcCompFrag
	first[3] = extFragHeader
	binary.BigEndian.PutUint32(first[4:8], uint32(len(packed.Bytes())))
	binary.BigEndian.PutUint16(first[8:10], fragID)
	copy(first[10:], comp[:cut])
	second := make([]byte, 3+len(comp)-cut)
	binary.BigEndian.PutUint16(second[:2], uint16(len(second)))
	second[2] = ipcCompData // C 第 2705 行：只有 IPC_COMP_DATA
	copy(second[3:], comp[cut:])

	go func() {
		_, _ = tryReadFrame(srv)
		writeAll(t, srv, ack)
		drainFrame(srv)
		time.Sleep(20 * time.Millisecond)
		writeAll(t, srv, first)
		writeAll(t, srv, second)
	}()
	c, err := New(cli, cfg)
	if err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	defer c.Close()
	for i, want := range [][]byte{m1, m2} {
		data, ping, err := waitRead(c, 2*time.Second)
		if err != nil || ping || !bytes.Equal(data, want) {
			t.Fatalf("COMP_FRAG+packing 第 %d 条 = %q (ping=%v err=%v)，期望 %q", i+1, data, ping, err, want)
		}
	}
}

// C rsslSocketTransportImpl.c:1183-1200,2195-2213：CONN_VERSION_12 及以下 fragId 为 1 字节。
func TestUpstreamV12OneByteFragID(t *testing.T) {
	cfg := testCfg()
	cfg.ConnVersion = connVer12
	ack := connAck(7 /* RIPC_VERSION_12 */, 6144, 60, false)
	c, srv := handshakeConn(t, cfg, ack)
	defer c.Close()
	defer srv.Close()

	payload := []byte("v12-fragmented-payload")
	cut := 7
	first := make([]byte, 9+cut)
	binary.BigEndian.PutUint16(first[:2], uint16(len(first)))
	first[2] = ipcExtendedFlags | ipcData
	first[3] = extFragHeader
	binary.BigEndian.PutUint32(first[4:8], uint32(len(payload)))
	first[8] = 0x42 // 1 字节 fragId
	copy(first[9:], payload[:cut])
	second := make([]byte, 5+len(payload)-cut)
	binary.BigEndian.PutUint16(second[:2], uint16(len(second)))
	second[2] = ipcExtendedFlags | ipcData
	second[3] = extFrag
	second[4] = 0x42
	copy(second[5:], payload[cut:])
	if err := c.dispatchFrame(first); err != nil {
		t.Fatalf("首片解码失败: %v", err)
	}
	if err := c.dispatchFrame(second); err != nil {
		t.Fatalf("后续片解码失败: %v", err)
	}
	got, ping, err := waitRead(c, time.Second)
	if err != nil || ping || string(got) != string(payload) {
		t.Fatalf("v12 分片装配 = %q (ping=%v err=%v)，期望 %q", got, ping, err, payload)
	}
}

func lz4LiteralBlock(p []byte) []byte {
	var out []byte
	if len(p) < 15 {
		out = append(out, byte(len(p)<<4))
		return append(out, p...)
	}
	// token 高 4 位 = 15，扩展字节 = len(p)-15（<255）
	out = append(out, 0xF0, byte(len(p)-15))
	return append(out, p...)
}
