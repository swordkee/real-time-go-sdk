package omm

import (
	"testing"

	"github.com/swordkee/real-time-go-sdk/rwf"
)

// C Ema/Src/Access/Impl/LoginCallbackClient.cpp:783,791,1037：
// 只有 streamState != RSSL_STREAM_OPEN 才关闭通道；OPEN/SUSPECT 是非终止告警，
// OPEN 的 login STATUS 也不是致命错误。
func TestUpstreamLoginStateSemantics(t *testing.T) {
	c := &Consumer{cfg: Config{}}

	// OPEN/OK refresh → 登录成功
	done, err := c.handleLogin(&rwf.Msg{
		Class: rwf.MsgClassRefresh,
		State: &rwf.State{StreamState: rwf.StreamOpen, DataState: rwf.DataOK},
	})
	if err != nil || !done {
		t.Errorf("OPEN/OK refresh = (%v,%v)，期望 (true,nil)", done, err)
	}

	// OPEN/SUSPECT refresh → 非终止告警，不返回错误、不视为已登录
	done, err = c.handleLogin(&rwf.Msg{
		Class: rwf.MsgClassRefresh,
		State: &rwf.State{StreamState: rwf.StreamOpen, DataState: 2 /* RSSL_DATA_SUSPECT */},
	})
	if err != nil || done {
		t.Errorf("OPEN/SUSPECT refresh = (%v,%v)，期望 (false,nil)", done, err)
	}

	// OPEN login STATUS → 非致命
	if _, err := c.handleLogin(&rwf.Msg{
		Class: rwf.MsgClassStatus,
		State: &rwf.State{StreamState: rwf.StreamOpen, DataState: rwf.DataOK},
	}); err != nil {
		t.Errorf("OPEN STATUS 应非致命，实际 err=%v", err)
	}

	// 无 state 的 login STATUS → 非致命（C: HAS_STATE 才判）
	if _, err := c.handleLogin(&rwf.Msg{Class: rwf.MsgClassStatus}); err != nil {
		t.Errorf("无 state 的 STATUS 应非致命，实际 err=%v", err)
	}

	// CLOSED(4) STATUS → 致命 fail-closed
	if _, err := c.handleLogin(&rwf.Msg{
		Class: rwf.MsgClassStatus,
		State: &rwf.State{StreamState: 4 /* RSSL_STREAM_CLOSED */, DataState: 2},
	}); err == nil {
		t.Error("CLOSED STATUS 必须返回错误（fail-closed）")
	}
}
