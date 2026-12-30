package approutecore

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

var (
	mu       sync.Mutex
	instance *box.Box
	cancelFn context.CancelFunc
)

// Start boots an embedded sing-box core with strict iOS NetworkExtension memory limits.
func Start(configJSON string) error {
	mu.Lock()
	defer mu.Unlock()

	// Enforce memory ceiling well below iOS 50MB NetworkExtension Jetsam limit.
	debug.SetMemoryLimit(30 * 1024 * 1024)
	debug.SetGCPercent(20)

	stopLocked()

	baseCtx, cancel := context.WithCancel(context.Background())
	ctx := box.Context(baseCtx, include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry())

	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(configJSON))
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box config failed: %w", err)
	}

	b, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("init sing-box failed: %w", err)
	}

	if err := b.Start(); err != nil {
		_ = b.Close()
		cancel()
		return fmt.Errorf("start sing-box failed: %w", err)
	}

	instance = b
	cancelFn = cancel
	return nil
}

// Stop shuts down the embedded sing-box instance and releases Go heap memory.
func Stop() error {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	return nil
}

func stopLocked() {
	if instance != nil {
		_ = instance.Close()
		instance = nil
	}
	if cancelFn != nil {
		cancelFn()
		cancelFn = nil
	}
	runtime.GC()
	debug.FreeOSMemory()
}

// IsRunning reports whether sing-box is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return instance != nil
}

// TestTCP measures TCP handshake latency in milliseconds (-1 on timeout/error).
func TestTCP(host string, port int, timeoutMs int) int {
	if host == "" || port <= 0 || port > 65535 {
		return -1
	}
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return -1
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}
