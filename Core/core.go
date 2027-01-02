package approutecore

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
)

var (
	mu       sync.Mutex
	instance *box.Box
	cancelFn context.CancelFunc
)

// Start boots an embedded sing-box core with strict iOS NetworkExtension memory limits.
func Start(configJSON string) error {
	return startWithConfigBytes([]byte(configJSON))
}

// StartFromFile reads a pre-built minimal sing-box JSON template directly from disk in Go,
// replaces secretPlaceholder with secretValue, and boots sing-box without copying the config
// string across the Swift/CGo bridge.
func StartFromFile(configPath string, secretPlaceholder string, secretValue string) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read sing-box config file failed: %w", err)
	}
	if secretPlaceholder != "" && secretValue != "" {
		raw = bytes.ReplaceAll(raw, []byte(secretPlaceholder), []byte(secretValue))
	}
	return startWithConfigBytes(raw)
}

func startWithConfigBytes(configBytes []byte) error {
	mu.Lock()
	defer mu.Unlock()

	// iOS NEPacketTunnelProvider (com.apple.networkextension.packet-tunnel) provides a 50.0 MB
	// Jetsam memory budget. Keep Go's soft heap/runtime ceiling at 30 MB with responsive GC so
	// total resident footprint (Go + gVisor + Swift) stays comfortably under 50 MB even under heavy bursts.
	debug.SetMemoryLimit(30 * 1024 * 1024)
	debug.SetGCPercent(20)

	stopLocked()

	baseCtx, cancel := context.WithCancel(context.Background())
	ctx := box.Context(baseCtx, include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry())

	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, configBytes)
	configBytes = nil
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box config failed: %w", err)
	}

	b, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	options = option.Options{}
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
	runtime.GC()
	debug.FreeOSMemory()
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
	ResetDNSTransports()
	runtime.GC()
	debug.FreeOSMemory()
}

// IsRunning reports whether sing-box is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return instance != nil
}

// lookupBoxOutbound returns a running sing-box outbound dialer by tag for in-process TUN forwarding.
func lookupBoxOutbound(tag string) (N.Dialer, bool) {
	mu.Lock()
	defer mu.Unlock()
	if instance == nil || tag == "" {
		return nil, false
	}
	out, ok := instance.Outbound().Outbound(tag)
	if !ok || out == nil {
		return nil, false
	}
	return out, true
}

// TrimMemory proactively releases Go DNS caches, idle DoH sockets, and unused heap pages
// when iOS NetworkExtension available memory headroom drops low.
func TrimMemory() {
	ClearDNSCaches()
	TrimRouteCaches()
	runtime.GC()
	debug.FreeOSMemory()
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
