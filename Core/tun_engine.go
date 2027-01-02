//go:build with_gvisor

package approutecore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	singbufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	tunDefaultMTU          = 1400
	tunOutboundQueueCap    = 512
	tunMaxBatchOutPackets  = 64
	tunMaxBatchOutBytes    = 64 * 1024
	tunMaxFlowOwners       = 4096
	tunFlowOwnerTTL        = 5 * time.Minute
	tunUDPIdleTimeout      = 60 * time.Second
	tunUDPCircuitTTL       = 10 * time.Minute
	tunMaxTelemetryLogs    = 160
	tunMaxTelemetryEvents  = 64
	tunMaxFlowLogThrottle  = 3 * time.Second
	tunRelayCopyBufferSize = 16 * 1024
	tunSingBoxPlaceholder  = "__APPROUTE_SESSION_SECRET__"
)

// MARK: - Runtime Config Schema (mirrors Shared/AppRouteConfig.swift ExtensionRuntimeConfig)

type tunRuntimeNode struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ProtocolType string `json:"protocolType"`
	Host         string `json:"host"`
	Port         uint16 `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	UDPDisabled  bool   `json:"udpDisabled"`
}

type tunRuntimeRule struct {
	BundleID     string `json:"bundleId"`
	TargetNodeID string `json:"targetNodeId"`
	RouteMode    string `json:"routeMode"` // "DIRECT", "GLOBAL", "RULE"
}

type tunRuntimeConfig struct {
	IsEnabled        bool             `json:"isEnabled"`
	RejectQUIC443    bool             `json:"rejectQUIC443"`
	DefaultNodeID    string           `json:"defaultNodeId"`
	DefaultRouteMode string           `json:"defaultRouteMode"`
	TotalNodeCount   int              `json:"totalNodeCount"`
	ActiveNodes      []tunRuntimeNode `json:"activeNodes"`
	ActiveRules      []tunRuntimeRule `json:"activeRules"`
	RulesSignature   string           `json:"rulesSignature"`
}

type tunEngineStatus struct {
	RunningSingBox      bool   `json:"runningSingBox"`
	IsEnabled           bool   `json:"isEnabled"`
	ActiveNodes         int    `json:"activeNodes"`
	TotalNodes          int    `json:"totalNodes"`
	RestartedCore       bool   `json:"restartedCore"`
	ShouldResetAllFlows bool   `json:"shouldResetAllFlows"`
	Reason              string `json:"reason"`
	RulesLoaded         bool   `json:"rulesLoaded"`
	RulesSource         string `json:"rulesSource,omitempty"`
	RulesError          string `json:"rulesError,omitempty"`
	CoreError           string `json:"coreError,omitempty"`
}

type tunResolvedRoute struct {
	mode string          // "DIRECT", "GLOBAL", "RULE"
	node *tunRuntimeNode // nil when DIRECT
}

func (r tunResolvedRoute) routeID() string {
	if r.node != nil && r.mode != "DIRECT" {
		return r.node.ID
	}
	return "DIRECT"
}

func (r tunResolvedRoute) logLabel() string {
	if r.node == nil || r.mode == "DIRECT" {
		return "DIRECT"
	}
	if r.mode == "RULE" {
		return r.node.Name + " [规则]"
	}
	return r.node.Name + " [全局]"
}

// MARK: - Telemetry Buffers (drained periodically by Swift)

type tunFlowLog struct {
	BundleID    string `json:"bundleId"`
	Destination string `json:"destination"`
	RoutedVia   string `json:"routedVia"`
	Status      string `json:"status"`
}

type tunDiagEvent struct {
	Level    string `json:"level"`
	Category string `json:"category"`
	Message  string `json:"message"`
}

type tunTrafficDelta struct {
	BundleID      string `json:"bundleId"`
	RouteID       string `json:"routeID"`
	RouteName     string `json:"routeName"`
	UploadBytes   int64  `json:"uploadBytes"`
	DownloadBytes int64  `json:"downloadBytes"`
}

type tunTelemetryPayload struct {
	ActiveTCP int               `json:"activeTCP"`
	ActiveUDP int               `json:"activeUDP"`
	Logs      []tunFlowLog      `json:"logs,omitempty"`
	Events    []tunDiagEvent    `json:"events,omitempty"`
	Traffic   []tunTrafficDelta `json:"traffic,omitempty"`
}

// MARK: - Flow Ownership Tracking (Packet Metadata -> gVisor 4-tuple)

type flowOwnerKey struct {
	proto   uint8 // 6 = TCP, 17 = UDP
	srcPort uint16
	dstAddr netip.Addr
	dstPort uint16
}

type flowFallbackKey struct {
	proto   uint8
	srcPort uint16
}

type flowOwnerEntry struct {
	bundleID  string
	updatedAt time.Time
}

type trackedFlow struct {
	id       uint64
	bundleID string
	isUDP    bool
	evicted  atomic.Bool
	closeFn  func()
}

// MARK: - Custom In-Memory gVisor LinkEndpoint (no LinkEndpointFilter echo loop)

var _ stack.LinkEndpoint = (*memoryLinkEndpoint)(nil)

type memoryLinkEndpoint struct {
	mu         sync.RWMutex
	mtu        uint32
	linkAddr   tcpip.LinkAddress
	dispatcher stack.NetworkDispatcher
	onClose    func()
	closed     bool
	outCh      chan []byte
	stopCh     chan struct{}
}

func newMemoryLinkEndpoint(mtu uint32) *memoryLinkEndpoint {
	if mtu == 0 {
		mtu = tunDefaultMTU
	}
	return &memoryLinkEndpoint{
		mtu:    mtu,
		outCh:  make(chan []byte, tunOutboundQueueCap),
		stopCh: make(chan struct{}),
	}
}

func (e *memoryLinkEndpoint) MTU() uint32 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.mtu
}

func (e *memoryLinkEndpoint) SetMTU(mtu uint32) {
	e.mu.Lock()
	e.mtu = mtu
	e.mu.Unlock()
}

func (e *memoryLinkEndpoint) MaxHeaderLength() uint16 {
	return 0
}

func (e *memoryLinkEndpoint) LinkAddress() tcpip.LinkAddress {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.linkAddr
}

func (e *memoryLinkEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mu.Lock()
	e.linkAddr = addr
	e.mu.Unlock()
}

func (e *memoryLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	// Tell gVisor RX checksums are offloaded (packets come from iOS kernel), while keeping
	// TX checksum calculation enabled so outbound packets written to NEPacketTunnelFlow have valid checksums.
	return stack.CapabilityRXChecksumOffload
}

func (e *memoryLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	e.dispatcher = dispatcher
	e.mu.Unlock()
}

func (e *memoryLinkEndpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

func (e *memoryLinkEndpoint) Wait() {}

func (e *memoryLinkEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (e *memoryLinkEndpoint) AddHeader(*stack.PacketBuffer) {}

func (e *memoryLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

func (e *memoryLinkEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	e.mu.RLock()
	closed := e.closed
	e.mu.RUnlock()
	if closed {
		return 0, &tcpip.ErrClosedForSend{}
	}

	written := 0
	for _, pkt := range list.AsSlice() {
		slices := pkt.AsSlices()
		totalLen := 0
		for _, s := range slices {
			totalLen += len(s)
		}
		if totalLen == 0 || totalLen > 65535 {
			written++
			continue
		}
		raw := make([]byte, totalLen)
		off := 0
		for _, s := range slices {
			off += copy(raw[off:], s)
		}
		select {
		case e.outCh <- raw:
		case <-e.stopCh:
			return written, &tcpip.ErrClosedForSend{}
		default:
			// Drop oldest or current packet rather than blocking gVisor goroutines.
		}
		written++
	}
	return written, nil
}

func (e *memoryLinkEndpoint) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.dispatcher = nil
	cb := e.onClose
	e.onClose = nil
	close(e.stopCh)
	e.mu.Unlock()

	if cb != nil {
		cb()
	}
}

func (e *memoryLinkEndpoint) SetOnCloseAction(fn func()) {
	e.mu.Lock()
	e.onClose = fn
	e.mu.Unlock()
}

func (e *memoryLinkEndpoint) injectInbound(raw []byte) bool {
	if len(raw) < 20 {
		return false
	}
	e.mu.RLock()
	dispatcher := e.dispatcher
	closed := e.closed
	e.mu.RUnlock()
	if closed || dispatcher == nil {
		return false
	}

	var proto tcpip.NetworkProtocolNumber
	switch header.IPVersion(raw) {
	case header.IPv4Version:
		proto = header.IPv4ProtocolNumber
	case header.IPv6Version:
		if len(raw) < 40 {
			return false
		}
		proto = header.IPv6ProtocolNumber
	default:
		return false
	}

	payloadCopy := append([]byte(nil), raw...)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload:           buffer.MakeWithData(payloadCopy),
		IsForwardedPacket: true,
	})
	pkt.NetworkProtocolNumber = proto
	dispatcher.DeliverNetworkPacket(proto, pkt)
	pkt.DecRef()
	return true
}

func (e *memoryLinkEndpoint) pullOutboundBatch(maxWaitMs int) []byte {
	if maxWaitMs <= 0 {
		maxWaitMs = 250
	}
	var first []byte
	select {
	case pkt := <-e.outCh:
		first = pkt
	case <-e.stopCh:
		return nil
	default:
		timer := time.NewTimer(time.Duration(maxWaitMs) * time.Millisecond)
		select {
		case pkt := <-e.outCh:
			timer.Stop()
			first = pkt
		case <-e.stopCh:
			timer.Stop()
			return nil
		case <-timer.C:
			return nil
		}
	}

	if len(first) == 0 {
		return nil
	}
	bufOut := make([]byte, 0, len(first)+2+4096)
	appendPkt := func(p []byte) bool {
		if len(p) == 0 || len(p) > 65535 {
			return true
		}
		if len(bufOut)+2+len(p) > tunMaxBatchOutBytes && len(bufOut) > 0 {
			// Put back or just return current batch; we can't safely put back without risking reorder,
			// so only check before dequeuing additional packets.
			return false
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
		bufOut = append(bufOut, hdr[:]...)
		bufOut = append(bufOut, p...)
		return true
	}

	appendPkt(first)
	for count := 1; count < tunMaxBatchOutPackets && len(bufOut) < tunMaxBatchOutBytes-tunDefaultMTU-16; count++ {
		select {
		case pkt := <-e.outCh:
			appendPkt(pkt)
		default:
			return bufOut
		}
	}
	return bufOut
}

// MARK: - TUN Engine Singleton

type tunEngine struct {
	mu               sync.Mutex
	running          bool
	ctx              context.Context
	cancel           context.CancelFunc
	endpoint         *memoryLinkEndpoint
	ipStack          *stack.Stack
	sessionSecret    string
	lastCoreSig      string
	lastRulesSig     string
	lastGlobalSig    string
	cfg              tunRuntimeConfig
	rulesByBundle    map[string]tunRuntimeRule
	nodesByID        map[string]tunRuntimeNode

	ownerMu       sync.Mutex
	owners        map[flowOwnerKey]flowOwnerEntry
	ownerFallback map[flowFallbackKey]flowOwnerEntry

	flowMu      sync.Mutex
	nextFlowID  uint64
	activeFlows map[uint64]*trackedFlow

	udpCircuitMu    sync.Mutex
	brokenUDPNodes  map[string]time.Time

	telemetryMu      sync.Mutex
	logs             []tunFlowLog
	events           []tunDiagEvent
	traffic          map[string]*tunTrafficDelta
	logThrottle      map[string]time.Time
	dnsFailThrottle  map[string]time.Time
	udpSilentLogged  map[string]time.Time
}

var globalTun = &tunEngine{
	rulesByBundle:   make(map[string]tunRuntimeRule),
	nodesByID:       make(map[string]tunRuntimeNode),
	owners:          make(map[flowOwnerKey]flowOwnerEntry),
	ownerFallback:   make(map[flowFallbackKey]flowOwnerEntry),
	activeFlows:     make(map[uint64]*trackedFlow),
	brokenUDPNodes:  make(map[string]time.Time),
	traffic:         make(map[string]*tunTrafficDelta),
	logThrottle:     make(map[string]time.Time),
	dnsFailThrottle: make(map[string]time.Time),
	udpSilentLogged: make(map[string]time.Time),
}

func randomHexSecret() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// MARK: - Exported gomobile TUN APIs

// StartTunEngine initializes or updates the in-process gVisor L3 stack, ruleset, and sing-box core.
// Returns JSON-encoded tunEngineStatus.
func StartTunEngine(runtimeConfigPath string, singBoxConfigPath string, compiledRulesPath string) (string, error) {
	return globalTun.startOrReload(runtimeConfigPath, singBoxConfigPath, compiledRulesPath, true)
}

// ReloadTunEngine performs a diff-based hot reload of runtime config, ruleset, and sing-box core
// without tearing down the live gVisor L3 stack.
func ReloadTunEngine(runtimeConfigPath string, singBoxConfigPath string, compiledRulesPath string) (string, error) {
	return globalTun.startOrReload(runtimeConfigPath, singBoxConfigPath, compiledRulesPath, false)
}

// StopTunEngine tears down all active flows, stops the gVisor stack, and stops sing-box.
func StopTunEngine() {
	globalTun.stop()
}

// IsTunEngineRunning reports whether the in-process gVisor TUN stack is currently active.
func IsTunEngineRunning() bool {
	globalTun.mu.Lock()
	defer globalTun.mu.Unlock()
	return globalTun.running
}

// CloseTunFlowsForApp immediately closes all active TCP/UDP flows owned by bundleId.
func CloseTunFlowsForApp(bundleId string) int {
	return globalTun.closeFlowsForApp(bundleId)
}

// CloseAllTunFlows immediately closes all active TCP/UDP flows across all apps.
func CloseAllTunFlows() int {
	return globalTun.closeAllFlows()
}

// PushTunPackets ingests a binary-framed batch of inbound L3 packets from NEPacketTunnelFlow:
// repeated [uint16 BE bundleLen][bundleId UTF-8][uint16 BE pktLen][raw IP packet].
func PushTunPackets(framedBatch []byte) bool {
	return globalTun.pushBatch(framedBatch)
}

// PullTunPackets blocks up to maxWaitMs for outbound L3 packets produced by gVisor and returns
// a binary-framed batch: repeated [uint16 BE pktLen][raw IP packet]. Returns nil on timeout/stop.
func PullTunPackets(maxWaitMs int) []byte {
	globalTun.mu.Lock()
	ep := globalTun.endpoint
	running := globalTun.running
	globalTun.mu.Unlock()
	if !running || ep == nil {
		return nil
	}
	return ep.pullOutboundBatch(maxWaitMs)
}

// DrainTunTelemetry atomically drains buffered flow logs, diagnostic events, traffic deltas,
// and active TCP/UDP counts as a JSON string for the Swift host extension.
func DrainTunTelemetry() string {
	return globalTun.drainTelemetryJSON()
}

// MARK: - Engine Lifecycle Implementation

func (e *tunEngine) startOrReload(runtimeConfigPath, singBoxConfigPath, compiledRulesPath string, forceStart bool) (string, error) {
	// Ensure 50 MB PacketTunnel memory limits are active even in standby mode.
	debug.SetMemoryLimit(30 * 1024 * 1024)
	debug.SetGCPercent(20)

	cfg, err := loadTunRuntimeConfig(runtimeConfigPath)
	if err != nil {
		return "", err
	}

	nodesBytes, _ := json.Marshal(cfg.ActiveNodes)
	coreSig := fmt.Sprintf("%v|%s", cfg.IsEnabled, string(nodesBytes))
	globalSig := fmt.Sprintf("%v|%s|%s|%v|%s", cfg.IsEnabled, cfg.DefaultRouteMode, cfg.DefaultNodeID, cfg.RejectQUIC443, cfg.RulesSignature)
	runningSingBoxBefore := IsRunning()

	e.mu.Lock()
	wasEnabled := e.cfg.IsEnabled
	prevCoreSig := e.lastCoreSig
	prevRulesSig := e.lastRulesSig
	prevGlobalSig := e.lastGlobalSig
	if e.sessionSecret == "" {
		e.sessionSecret = randomHexSecret()
	}
	secret := e.sessionSecret

	e.cfg = cfg
	e.rulesByBundle = make(map[string]tunRuntimeRule, len(cfg.ActiveRules))
	for _, r := range cfg.ActiveRules {
		key := strings.ToLower(strings.TrimSpace(r.BundleID))
		if key != "" {
			e.rulesByBundle[key] = r
		}
	}
	e.nodesByID = make(map[string]tunRuntimeNode, len(cfg.ActiveNodes))
	for _, n := range cfg.ActiveNodes {
		if n.ID != "" {
			e.nodesByID[n.ID] = n
		}
	}

	globalChanged := prevGlobalSig != "" && globalSig != prevGlobalSig
	e.lastGlobalSig = globalSig

	// Ensure gVisor L3 stack is running (even when IsEnabled == false, for Standby Direct passthrough!).
	if !e.running || e.ipStack == nil || e.endpoint == nil {
		if stackErr := e.startStackLocked(); stackErr != nil {
			e.mu.Unlock()
			return "", fmt.Errorf("start gvisor stack failed: %w", stackErr)
		}
	}

	status := tunEngineStatus{
		IsEnabled:   cfg.IsEnabled,
		ActiveNodes: len(cfg.ActiveNodes),
		TotalNodes:  cfg.TotalNodeCount,
	}

	if !cfg.IsEnabled {
		e.lastCoreSig = ""
		e.mu.Unlock()

		e.resetUDPCircuitBreaker()
		if runningSingBoxBefore {
			_ = Stop()
		}
		status.RunningSingBox = false
		status.ShouldResetAllFlows = wasEnabled || globalChanged
		status.Reason = "standby"
		b, _ := json.Marshal(status)
		return string(b), nil
	}

	needRulesReload := forceStart || cfg.RulesSignature != prevRulesSig || runtimeEngine == nil
	if needRulesReload {
		e.lastRulesSig = cfg.RulesSignature
	}
	sigChanged := coreSig != prevCoreSig
	needCoreRestart := forceStart || sigChanged || !runningSingBoxBefore

	var reason string
	switch {
	case forceStart:
		reason = "初始化启动"
	case !runningSingBoxBefore:
		reason = "核心未运行自动拉起"
	case sigChanged:
		reason = "活跃出站节点变更"
	case needRulesReload:
		reason = "分流规则集热更新"
	default:
		reason = "路由映射同步"
	}
	if needCoreRestart {
		e.lastCoreSig = coreSig
	}
	e.mu.Unlock()

	if needRulesReload {
		rulesPath := strings.TrimSpace(compiledRulesPath)
		if rulesPath != "" {
			if _, statErr := os.Stat(rulesPath); statErr != nil {
				rulesPath = ""
			}
		}
		if rErr := LoadRulesFromFile(rulesPath); rErr != nil {
			status.RulesError = rErr.Error()
		} else {
			status.RulesLoaded = true
			if rulesPath == "" {
				status.RulesSource = "内置默认"
			} else {
				status.RulesSource = "自定义编译文件"
			}
		}
	}

	if needCoreRestart {
		e.resetUDPCircuitBreaker()
		if strings.TrimSpace(singBoxConfigPath) != "" {
			if cErr := StartFromFile(singBoxConfigPath, tunSingBoxPlaceholder, secret); cErr != nil {
				status.CoreError = cErr.Error()
			} else {
				status.RestartedCore = true
			}
		}
	}

	status.RunningSingBox = IsRunning()
	status.ShouldResetAllFlows = status.RestartedCore || globalChanged
	status.Reason = reason
	b, _ := json.Marshal(status)
	return string(b), nil
}

func (e *tunEngine) startStackLocked() error {
	ep := newMemoryLinkEndpoint(tunDefaultMTU)
	ipStack, err := tun.NewGVisorStack(ep)
	if err != nil {
		ep.Close()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &tunHandler{engine: e}
	ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tun.NewTCPForwarder(ctx, ipStack, h).HandlePacket)
	ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, tun.NewUDPForwarder(ctx, ipStack, h, tunUDPIdleTimeout).HandlePacket)

	e.ctx = ctx
	e.cancel = cancel
	e.endpoint = ep
	e.ipStack = ipStack
	e.running = true
	return nil
}

func (e *tunEngine) stop() {
	e.closeAllFlows()

	e.mu.Lock()
	cancel := e.cancel
	ep := e.endpoint
	st := e.ipStack
	e.cancel = nil
	e.endpoint = nil
	e.ipStack = nil
	e.running = false
	e.lastCoreSig = ""
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ep != nil {
		ep.Attach(nil)
	}
	if st != nil {
		st.Close()
		for _, sEp := range st.CleanupEndpoints() {
			sEp.Abort()
		}
	}
	if ep != nil {
		ep.Close()
	}
	_ = Stop()

	e.ownerMu.Lock()
	e.owners = make(map[flowOwnerKey]flowOwnerEntry)
	e.ownerFallback = make(map[flowFallbackKey]flowOwnerEntry)
	e.ownerMu.Unlock()

	e.resetUDPCircuitBreaker()
	runtime.GC()
	debug.FreeOSMemory()
}

func loadTunRuntimeConfig(path string) (tunRuntimeConfig, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return tunRuntimeConfig{DefaultNodeID: "DIRECT", DefaultRouteMode: "DIRECT", RejectQUIC443: true}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return tunRuntimeConfig{}, fmt.Errorf("read runtime config failed: %w", err)
	}
	var cfg tunRuntimeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return tunRuntimeConfig{}, fmt.Errorf("parse runtime config failed: %w", err)
	}
	if cfg.DefaultNodeID == "" {
		cfg.DefaultNodeID = "DIRECT"
	}
	if cfg.DefaultRouteMode == "" {
		if cfg.DefaultNodeID == "DIRECT" {
			cfg.DefaultRouteMode = "DIRECT"
		} else {
			cfg.DefaultRouteMode = "GLOBAL"
		}
	}
	return cfg, nil
}

// MARK: - Inbound Batch Parsing & Owner Recording

func (e *tunEngine) pushBatch(framed []byte) bool {
	e.mu.Lock()
	ep := e.endpoint
	running := e.running
	e.mu.Unlock()
	if !running || ep == nil || len(framed) == 0 {
		return false
	}

	off := 0
	injectedAny := false
	for off+4 <= len(framed) {
		bundleLen := int(binary.BigEndian.Uint16(framed[off : off+2]))
		off += 2
		if off+bundleLen+2 > len(framed) {
			break
		}
		var bundleID string
		if bundleLen > 0 {
			bundleID = string(framed[off : off+bundleLen])
		}
		off += bundleLen

		pktLen := int(binary.BigEndian.Uint16(framed[off : off+2]))
		off += 2
		if pktLen == 0 || off+pktLen > len(framed) {
			break
		}
		rawPkt := framed[off : off+pktLen]
		off += pktLen

		if bundleID != "" {
			e.recordPacketOwner(rawPkt, bundleID)
		}
		if ep.injectInbound(rawPkt) {
			injectedAny = true
		}
	}
	return injectedAny
}

func (e *tunEngine) recordPacketOwner(pkt []byte, bundleID string) {
	if len(pkt) < 20 {
		return
	}
	var proto uint8
	var dstAddr netip.Addr
	var l4Off int

	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+4 {
			return
		}
		proto = pkt[9]
		dstAddr = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
		l4Off = ihl
	case 6:
		if len(pkt) < 44 {
			return
		}
		proto = pkt[6]
		var b16 [16]byte
		copy(b16[:], pkt[24:40])
		dstAddr = netip.AddrFrom16(b16).Unmap()
		l4Off = 40
	default:
		return
	}

	if proto != 6 && proto != 17 {
		return
	}
	srcPort := binary.BigEndian.Uint16(pkt[l4Off : l4Off+2])
	dstPort := binary.BigEndian.Uint16(pkt[l4Off+2 : l4Off+4])
	if srcPort == 0 {
		return
	}

	now := time.Now()
	e.ownerMu.Lock()
	if len(e.owners) >= tunMaxFlowOwners {
		cutoff := now.Add(-tunFlowOwnerTTL)
		for k, v := range e.owners {
			if v.updatedAt.Before(cutoff) {
				delete(e.owners, k)
			}
		}
		if len(e.owners) >= tunMaxFlowOwners {
			e.owners = make(map[flowOwnerKey]flowOwnerEntry)
		}
	}
	if len(e.ownerFallback) >= tunMaxFlowOwners {
		e.ownerFallback = make(map[flowFallbackKey]flowOwnerEntry)
	}
	entry := flowOwnerEntry{bundleID: bundleID, updatedAt: now}
	e.owners[flowOwnerKey{proto: proto, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort}] = entry
	e.ownerFallback[flowFallbackKey{proto: proto, srcPort: srcPort}] = entry
	e.ownerMu.Unlock()
}

func (e *tunEngine) lookupFlowOwner(proto uint8, source M.Socksaddr, dest M.Socksaddr) string {
	dstAddr := dest.Addr.Unmap()
	now := time.Now()
	e.ownerMu.Lock()
	defer e.ownerMu.Unlock()

	if item, ok := e.owners[flowOwnerKey{proto: proto, srcPort: source.Port, dstAddr: dstAddr, dstPort: dest.Port}]; ok {
		if now.Sub(item.updatedAt) <= tunFlowOwnerTTL {
			return item.bundleID
		}
	}
	if item, ok := e.ownerFallback[flowFallbackKey{proto: proto, srcPort: source.Port}]; ok {
		if now.Sub(item.updatedAt) <= tunFlowOwnerTTL {
			return item.bundleID
		}
	}
	return "UNKNOWN"
}

// MARK: - Route Resolution & Flow Tracking

func (e *tunEngine) resolveRouteForBundle(bundleID string) (tunResolvedRoute, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.IsEnabled {
		return tunResolvedRoute{mode: "DIRECT"}, false
	}
	rejectQUIC := e.cfg.RejectQUIC443
	mode := e.cfg.DefaultRouteMode
	targetID := e.cfg.DefaultNodeID
	if r, ok := e.rulesByBundle[strings.ToLower(strings.TrimSpace(bundleID))]; ok {
		mode = r.RouteMode
		targetID = r.TargetNodeID
	}
	if mode == "DIRECT" || targetID == "" || targetID == "DIRECT" {
		return tunResolvedRoute{mode: "DIRECT"}, rejectQUIC
	}
	node, ok := e.nodesByID[targetID]
	if !ok {
		return tunResolvedRoute{mode: "DIRECT"}, rejectQUIC
	}
	nodeCopy := node
	return tunResolvedRoute{mode: mode, node: &nodeCopy}, rejectQUIC
}

func (e *tunEngine) trackFlow(bundleID string, isUDP bool, closeFn func()) *trackedFlow {
	e.flowMu.Lock()
	e.nextFlowID++
	tf := &trackedFlow{
		id:       e.nextFlowID,
		bundleID: strings.ToLower(strings.TrimSpace(bundleID)),
		isUDP:    isUDP,
		closeFn:  closeFn,
	}
	e.activeFlows[tf.id] = tf
	e.flowMu.Unlock()
	return tf
}

func (e *tunEngine) untrackFlow(id uint64) {
	e.flowMu.Lock()
	delete(e.activeFlows, id)
	e.flowMu.Unlock()
}

func (e *tunEngine) closeFlowsForApp(bundleID string) int {
	key := strings.ToLower(strings.TrimSpace(bundleID))
	if key == "" {
		return 0
	}
	e.flowMu.Lock()
	var toClose []*trackedFlow
	for id, tf := range e.activeFlows {
		if tf.bundleID == key {
			toClose = append(toClose, tf)
			delete(e.activeFlows, id)
		}
	}
	e.flowMu.Unlock()

	for _, tf := range toClose {
		tf.evicted.Store(true)
		if tf.closeFn != nil {
			tf.closeFn()
		}
	}
	return len(toClose)
}

func (e *tunEngine) closeAllFlows() int {
	e.flowMu.Lock()
	toClose := make([]*trackedFlow, 0, len(e.activeFlows))
	for id, tf := range e.activeFlows {
		toClose = append(toClose, tf)
		delete(e.activeFlows, id)
	}
	e.flowMu.Unlock()

	for _, tf := range toClose {
		tf.evicted.Store(true)
		if tf.closeFn != nil {
			tf.closeFn()
		}
	}
	return len(toClose)
}

// MARK: - UDP Dead-Node Circuit Breaker

func (e *tunEngine) isNodeUDPCircuitBroken(nodeID string) bool {
	if nodeID == "" || nodeID == "DIRECT" {
		return false
	}
	e.udpCircuitMu.Lock()
	defer e.udpCircuitMu.Unlock()
	ts, ok := e.brokenUDPNodes[nodeID]
	if !ok {
		return false
	}
	if time.Since(ts) > tunUDPCircuitTTL {
		delete(e.brokenUDPNodes, nodeID)
		return false
	}
	return true
}

func (e *tunEngine) markNodeUDPCircuitBroken(nodeID string) {
	if nodeID == "" || nodeID == "DIRECT" {
		return
	}
	e.udpCircuitMu.Lock()
	e.brokenUDPNodes[nodeID] = time.Now()
	e.udpCircuitMu.Unlock()
}

func (e *tunEngine) clearNodeUDPCircuitBroken(nodeID string) {
	if nodeID == "" || nodeID == "DIRECT" {
		return
	}
	e.udpCircuitMu.Lock()
	delete(e.brokenUDPNodes, nodeID)
	e.udpCircuitMu.Unlock()
}

func (e *tunEngine) resetUDPCircuitBreaker() {
	e.udpCircuitMu.Lock()
	e.brokenUDPNodes = make(map[string]time.Time)
	e.udpCircuitMu.Unlock()
}

// MARK: - Telemetry Recording & Draining

func (e *tunEngine) addFlowLog(bundleID, destination, routedVia, status string, throttleKey string) {
	e.telemetryMu.Lock()
	defer e.telemetryMu.Unlock()

	if throttleKey != "" {
		now := time.Now()
		if prev, ok := e.logThrottle[throttleKey]; ok && now.Sub(prev) < tunMaxFlowLogThrottle {
			return
		}
		if len(e.logThrottle) > 512 {
			e.logThrottle = make(map[string]time.Time)
		}
		e.logThrottle[throttleKey] = now
	}
	if len(e.logs) >= tunMaxTelemetryLogs {
		e.logs = e.logs[1:]
	}
	e.logs = append(e.logs, tunFlowLog{
		BundleID:    bundleID,
		Destination: destination,
		RoutedVia:   routedVia,
		Status:      status,
	})
}

func (e *tunEngine) addDiagEvent(level, category, message string) {
	e.telemetryMu.Lock()
	defer e.telemetryMu.Unlock()
	if len(e.events) >= tunMaxTelemetryEvents {
		e.events = e.events[1:]
	}
	e.events = append(e.events, tunDiagEvent{
		Level:    level,
		Category: category,
		Message:  message,
	})
}

func (e *tunEngine) addTraffic(bundleID, routeID, routeName string, up, down int64) {
	if up <= 0 && down <= 0 {
		return
	}
	b := strings.ToLower(strings.TrimSpace(bundleID))
	if b == "" {
		b = "unknown"
	}
	key := b + "|" + routeID
	e.telemetryMu.Lock()
	d, ok := e.traffic[key]
	if !ok {
		d = &tunTrafficDelta{
			BundleID:  b,
			RouteID:   routeID,
			RouteName: routeName,
		}
		e.traffic[key] = d
	}
	d.UploadBytes += up
	d.DownloadBytes += down
	d.RouteName = routeName
	e.telemetryMu.Unlock()
}

func (e *tunEngine) drainTelemetryJSON() string {
	e.flowMu.Lock()
	tcpCount := 0
	udpCount := 0
	for _, tf := range e.activeFlows {
		if tf.isUDP {
			udpCount++
		} else {
			tcpCount++
		}
	}
	e.flowMu.Unlock()

	e.telemetryMu.Lock()
	logs := e.logs
	e.logs = nil
	events := e.events
	e.events = nil
	var traffic []tunTrafficDelta
	if len(e.traffic) > 0 {
		traffic = make([]tunTrafficDelta, 0, len(e.traffic))
		for _, d := range e.traffic {
			traffic = append(traffic, *d)
		}
		e.traffic = make(map[string]*tunTrafficDelta)
	}
	e.telemetryMu.Unlock()

	payload := tunTelemetryPayload{
		ActiveTCP: tcpCount,
		ActiveUDP: udpCount,
		Logs:      logs,
		Events:    events,
		Traffic:   traffic,
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// MARK: - sing-tun Handler (PrepareConnection, TCP, UDP)

var _ tun.Handler = (*tunHandler)(nil)

type tunHandler struct {
	engine *tunEngine
}

func isDropAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	return addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast()
}

func formatHostPort(host string, port uint16) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func (h *tunHandler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr) error {
	if isDropAddress(destination.Addr) {
		return tun.ErrDrop
	}
	// Always accept port 53 (handled in-process by split-DNS).
	if destination.Port == 53 {
		return nil
	}
	// Silently drop non-DNS link-local traffic (e.g. fe80::) so it doesn't error out on proxy nodes.
	if destination.Addr.Unmap().IsLinkLocalUnicast() {
		return tun.ErrDrop
	}

	if network != N.NetworkUDP {
		return nil
	}

	bundleID := h.engine.lookupFlowOwner(17, source, destination)
	route, rejectQUIC := h.engine.resolveRouteForBundle(bundleID)
	if route.mode == "DIRECT" || route.node == nil {
		return nil
	}

	// Evaluate destination policy for RULE mode.
	destAddr := destination.Addr.Unmap()
	host := lookupIPDomain(destAddr)
	if host == "" {
		host = destAddr.String()
	}
	if route.mode == "RULE" {
		if isLocalOrReservedAddr(destAddr) {
			return nil
		}
		decision := DecideRoute(host)
		if decision == "direct" {
			return nil
		}
		if decision == "reject" {
			// Returning non-ErrDrop emits ICMP Port Unreachable for fast fallback.
			return os.ErrPermission
		}
	}

	// Proxied UDP fast rejection -> gVisor sends ICMP Port Unreachable for <1ms QUIC -> TCP fallback.
	if rejectQUIC && destination.Port == 443 {
		return os.ErrPermission
	}
	if route.node.UDPDisabled || h.engine.isNodeUDPCircuitBroken(route.node.ID) {
		return os.ErrPermission
	}
	return nil
}

// MARK: - TCP Handling

func (h *tunHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var closeErr error
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(closeErr)
		}
	}()

	bundleID := h.engine.lookupFlowOwner(6, source, destination)
	route, _ := h.engine.resolveRouteForBundle(bundleID)

	// Handle TCP DNS (RFC 1035 2-byte length prefix) in-process.
	if destination.Port == 53 {
		h.handleTCPDNS(conn, bundleID, route)
		return
	}

	destAddr := destination.Addr.Unmap()
	destHost := lookupIPDomain(destAddr)
	workConn := conn

	// Non-blocking TLS SNI / HTTP Host sniffing fallback when DNS cache missed.
	if destHost == "" && shouldSniffTCPPort(destination.Port) {
		if sniffed, peeked := sniffTCPHost(conn, destination.Port); len(peeked) > 0 {
			workConn = &prefixedNetConn{Conn: conn, prefix: peeked}
			if sniffed != "" {
				destHost = sniffed
			}
		}
	}
	if destHost == "" {
		destHost = destAddr.String()
	}

	destLabel := formatHostPort(destHost, destination.Port)

	// Decide final egress policy (DIRECT / RULE / GLOBAL).
	useProxy := false
	routedVia := "DIRECT"
	routeID := "DIRECT"

	if route.mode != "DIRECT" && route.node != nil {
		if route.mode == "RULE" {
			if isLocalOrReservedAddr(destAddr) {
				routedVia = "DIRECT [本地]"
			} else {
				switch DecideRoute(destHost) {
				case "reject":
					h.engine.addFlowLog(bundleID, destLabel, "REJECT", "规则拦截", "rej|"+bundleID+"|"+destHost)
					return
				case "direct":
					routedVia = "DIRECT [规则]"
				default:
					useProxy = true
				}
			}
		} else {
			useProxy = true
		}
	}

	var remote net.Conn
	var dialErr error
	dialCtx, dialCancel := context.WithTimeout(ctx, 12*time.Second)

	if useProxy && route.node != nil {
		if dialer, ok := lookupBoxOutbound(route.node.ID); ok {
			routedVia = route.logLabel()
			routeID = route.node.ID
			target := M.ParseSocksaddrHostPort(destHost, destination.Port)
			remote, dialErr = dialer.DialContext(dialCtx, N.NetworkTCP, target)
		} else {
			// Core not running -> degrade to direct.
			routedVia = "DIRECT (降级)"
			routeID = "DIRECT"
			var d net.Dialer
			remote, dialErr = d.DialContext(dialCtx, "tcp", formatHostPort(destAddr.String(), destination.Port))
		}
	} else {
		var d net.Dialer
		remote, dialErr = d.DialContext(dialCtx, "tcp", formatHostPort(destAddr.String(), destination.Port))
	}
	dialCancel()

	if dialErr != nil {
		closeErr = dialErr
		h.engine.addFlowLog(bundleID, destLabel, routedVia, "未连通: "+shortTunError(dialErr), "err|"+bundleID+"|"+destLabel)
		return
	}

	tf := h.engine.trackFlow(bundleID, false, func() {
		_ = conn.Close()
		_ = remote.Close()
	})
	defer func() {
		h.engine.untrackFlow(tf.id)
		_ = remote.Close()
	}()

	h.engine.addFlowLog(bundleID, destLabel, routedVia, "已连通", "ok|"+bundleID+"|"+destHost+"|"+routedVia)

	var upBytes atomic.Int64
	var downBytes atomic.Int64
	var clientClosedFirst atomic.Bool

	doneCh := make(chan struct{}, 2)

	// App -> Remote
	go func() {
		bufCopy := make([]byte, tunRelayCopyBufferSize)
		for {
			n, rErr := workConn.Read(bufCopy)
			if n > 0 {
				upBytes.Add(int64(n))
				h.engine.addTraffic(bundleID, routeID, routedVia, int64(n), 0)
				if _, wErr := remote.Write(bufCopy[:n]); wErr != nil {
					_ = conn.Close()
					break
				}
			}
			if rErr != nil {
				if downBytes.Load() == 0 {
					clientClosedFirst.Store(true)
				}
				if cw, ok := remote.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				break
			}
		}
		doneCh <- struct{}{}
	}()

	// Remote -> App
	go func() {
		bufCopy := make([]byte, tunRelayCopyBufferSize)
		for {
			n, rErr := remote.Read(bufCopy)
			if n > 0 {
				downBytes.Add(int64(n))
				h.engine.addTraffic(bundleID, routeID, routedVia, 0, int64(n))
				if _, wErr := conn.Write(bufCopy[:n]); wErr != nil {
					_ = remote.Close()
					break
				}
			}
			if rErr != nil {
				if !tf.evicted.Load() && !clientClosedFirst.Load() && upBytes.Load() > 0 && downBytes.Load() == 0 {
					h.engine.addFlowLog(
						bundleID,
						destLabel,
						routedVia,
						fmt.Sprintf("异常断连: 远端建连后未返回数据即关闭 (上行%dB/下行0B)", upBytes.Load()),
						"empty|"+bundleID+"|"+destLabel,
					)
				}
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				break
			}
		}
		doneCh <- struct{}{}
	}()

	<-doneCh
	// Give the opposite half-close a brief grace window before closing both sides cleanly.
	select {
	case <-doneCh:
	case <-time.After(1500 * time.Millisecond):
		_ = remote.Close()
		_ = conn.Close()
		<-doneCh
	}
}

func (h *tunHandler) handleTCPDNS(conn net.Conn, bundleID string, route tunResolvedRoute) {
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen < 12 || qLen > 4096 {
		return
	}
	query := make([]byte, qLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	resp, err := h.resolveTunDNS(query, bundleID, route)
	if err != nil || len(resp) < 12 {
		return
	}
	var outHdr [2]byte
	binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
	_, _ = conn.Write(outHdr[:])
	_, _ = conn.Write(resp)
}

func (h *tunHandler) resolveTunDNS(query []byte, bundleID string, route tunResolvedRoute) ([]byte, error) {
	policyMode := "direct"
	nodeTag := ""
	if route.node != nil && route.mode != "DIRECT" && IsRunning() {
		if route.mode == "RULE" {
			policyMode = "rule"
		} else {
			policyMode = "global"
		}
		nodeTag = route.node.ID
	}

	resp, err := ResolveDNSPacketInProcess(query, policyMode, nodeTag)
	if err != nil {
		h.engine.telemetryMu.Lock()
		now := time.Now()
		prev := h.engine.dnsFailThrottle[bundleID]
		if now.Sub(prev) >= 10*time.Second {
			h.engine.dnsFailThrottle[bundleID] = now
			h.engine.telemetryMu.Unlock()
			h.engine.addDiagEvent("WARN", "DNS", fmt.Sprintf("TUN DNS 解析失败 (%s, mode=%s): %s", bundleID, policyMode, shortTunError(err)))
		} else {
			h.engine.telemetryMu.Unlock()
		}
		return nil, err
	}
	return resp, nil
}

// MARK: - UDP Handling

func (h *tunHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var closeErr error
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(closeErr)
		}
	}()

	bundleID := h.engine.lookupFlowOwner(17, source, destination)
	route, rejectQUIC := h.engine.resolveRouteForBundle(bundleID)

	// Intercept UDP port 53 in-process via split-DNS.
	if destination.Port == 53 {
		h.handleUDPDNS(ctx, conn, destination, bundleID, route)
		return
	}

	destAddr := destination.Addr.Unmap()
	destHost := lookupIPDomain(destAddr)
	if destHost == "" {
		destHost = destAddr.String()
	}
	destLabel := formatHostPort(destHost, destination.Port)

	useProxy := false
	routedVia := "DIRECT"
	routeID := "DIRECT"

	if route.mode != "DIRECT" && route.node != nil {
		if route.mode == "RULE" {
			if isLocalOrReservedAddr(destAddr) {
				routedVia = "DIRECT [本地]"
			} else {
				switch DecideRoute(destHost) {
				case "reject":
					_ = N.ReportHandshakeFailure(conn, os.ErrPermission)
					return
				case "direct":
					routedVia = "DIRECT [规则]"
				default:
					useProxy = true
				}
			}
		} else {
			useProxy = true
		}
	}

	if useProxy && route.node != nil {
		if (rejectQUIC && destination.Port == 443) || route.node.UDPDisabled || h.engine.isNodeUDPCircuitBroken(route.node.ID) {
			_ = N.ReportHandshakeFailure(conn, os.ErrPermission)
			return
		}
	}

	var remotePC N.PacketConn
	var dialErr error
	dialCtx, dialCancel := context.WithTimeout(ctx, 8*time.Second)

	if useProxy && route.node != nil {
		if dialer, ok := lookupBoxOutbound(route.node.ID); ok {
			routedVia = route.logLabel()
			routeID = route.node.ID
			target := M.ParseSocksaddrHostPort(destHost, destination.Port)
			rawPC, err := dialer.ListenPacket(dialCtx, target)
			if err == nil {
				remotePC = singbufio.NewPacketConn(rawPC)
			} else {
				dialErr = err
			}
		} else {
			routedVia = "DIRECT (UDP降级)"
			routeID = "DIRECT"
			var lc net.ListenConfig
			rawPC, err := lc.ListenPacket(dialCtx, "udp", "")
			if err == nil {
				remotePC = singbufio.NewPacketConn(rawPC)
			} else {
				dialErr = err
			}
		}
	} else {
		var lc net.ListenConfig
		rawPC, err := lc.ListenPacket(dialCtx, "udp", "")
		if err == nil {
			remotePC = singbufio.NewPacketConn(rawPC)
		} else {
			dialErr = err
		}
	}
	dialCancel()

	if dialErr != nil {
		closeErr = dialErr
		_ = N.ReportHandshakeFailure(conn, dialErr)
		h.engine.addFlowLog(bundleID, destLabel, routedVia, "UDP建连失败: "+shortTunError(dialErr), "udperr|"+bundleID+"|"+destLabel)
		return
	}
	_ = N.ReportHandshakeSuccess(conn)

	tf := h.engine.trackFlow(bundleID, true, func() {
		_ = conn.Close()
		_ = remotePC.Close()
	})
	defer func() {
		h.engine.untrackFlow(tf.id)
		_ = remotePC.Close()
	}()

	h.engine.addFlowLog(bundleID, destLabel, routedVia, "UDP", "udp|"+bundleID+"|"+destHost+"|"+routedVia)

	var sentCount atomic.Int64
	var recvCount atomic.Int64
	var firstSentUnixNano atomic.Int64
	var silentReported atomic.Bool

	doneCh := make(chan struct{}, 2)

	// App -> Remote UDP
	go func() {
		for {
			_ = conn.SetReadDeadline(time.Now().Add(tunUDPIdleTimeout))
			inBuf := buf.NewSize(4096)
			pktDst, rErr := conn.ReadPacket(inBuf)
			if rErr != nil {
				inBuf.Release()
				break
			}
			n := inBuf.Len()
			if n == 0 {
				inBuf.Release()
				continue
			}

			target := pktDst
			if !target.IsValid() {
				target = destination
			}
			// For proxied UDP, prefer domain name if known for this destination IP.
			if useProxy && target.IsIP() {
				if dom := lookupIPDomain(target.Addr.Unmap()); dom != "" {
					target = M.ParseSocksaddrHostPort(dom, target.Port)
				}
			}

			// Note: WritePacket takes ownership of inBuf and releases it.
			if wErr := remotePC.WritePacket(inBuf, target); wErr != nil {
				break
			}

			h.engine.addTraffic(bundleID, routeID, routedVia, int64(n), 0)
			sc := sentCount.Add(1)
			if sc == 1 {
				firstSentUnixNano.Store(time.Now().UnixNano())
			}

			// Dead-UDP circuit breaker: if a proxied node receives 0 replies after >= 4 packets & >= 3s.
			if useProxy && route.node != nil && sc >= 4 && recvCount.Load() == 0 {
				first := firstSentUnixNano.Load()
				if first > 0 && time.Since(time.Unix(0, first)) >= 3*time.Second && silentReported.CompareAndSwap(false, true) {
					h.engine.markNodeUDPCircuitBroken(route.node.ID)
					h.engine.addFlowLog(
						bundleID,
						destLabel,
						routedVia,
						fmt.Sprintf("UDP无回包 (发%d收0，已熔断该节点UDP 10分钟)", sc),
						"udpsilent|"+route.node.ID,
					)
					h.engine.addDiagEvent("WARN", "NETWORK", fmt.Sprintf("节点 %s UDP 无回包 (发%d收0, 目标=%s)，已临时熔断 10 分钟以快速回退 TCP", route.node.Name, sc, destLabel))
					_ = conn.Close()
					_ = remotePC.Close()
					break
				}
			}
		}
		doneCh <- struct{}{}
	}()

	// Remote -> App UDP
	go func() {
		fallbackIP := destination
		if !fallbackIP.IsIP() {
			fallbackIP = M.SocksaddrFrom(destAddr, destination.Port)
		}
		for {
			_ = remotePC.SetReadDeadline(time.Now().Add(tunUDPIdleTimeout))
			readBuf := buf.NewSize(4096)
			remoteSrc, rErr := remotePC.ReadPacket(readBuf)
			if rErr != nil {
				readBuf.Release()
				break
			}
			n := readBuf.Len()
			if n == 0 {
				readBuf.Release()
				continue
			}

			// UDPBackWriter.WritePacket REQUIRES destination.IsIP() == true and matching address family.
			replySrc := remoteSrc
			if !replySrc.IsIP() || replySrc.Addr.Is4() != source.Addr.Unmap().Is4() {
				replySrc = fallbackIP
			} else {
				replySrc = M.SocksaddrFrom(replySrc.Addr.Unmap(), replySrc.Port)
			}

			outBuf := buf.NewSize(n)
			_, _ = outBuf.Write(readBuf.Bytes())
			readBuf.Release()

			// Do NOT release outBuf after WritePacket: sing-tun's UDPBackWriter calls defer packetBuffer.Release().
			if wErr := conn.WritePacket(outBuf, replySrc); wErr != nil {
				break
			}

			if recvCount.Add(1) == 1 && useProxy && route.node != nil {
				h.engine.clearNodeUDPCircuitBroken(route.node.ID)
			}
			h.engine.addTraffic(bundleID, routeID, routedVia, 0, int64(n))
		}
		doneCh <- struct{}{}
	}()

	<-doneCh
	_ = remotePC.Close()
	_ = conn.Close()
	<-doneCh
}

func (h *tunHandler) handleUDPDNS(ctx context.Context, conn N.PacketConn, destination M.Socksaddr, bundleID string, route tunResolvedRoute) {
	_ = N.ReportHandshakeSuccess(conn)
	replyFrom := M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		inBuf := buf.NewSize(2048)
		pktDst, err := conn.ReadPacket(inBuf)
		if err != nil {
			inBuf.Release()
			return
		}
		query := append([]byte(nil), inBuf.Bytes()...)
		inBuf.Release()

		srcAddr := replyFrom
		if pktDst.IsIP() {
			srcAddr = M.SocksaddrFrom(pktDst.Addr.Unmap(), pktDst.Port)
		}

		// Resolve asynchronously so pipelined DNS queries on the same UDP socket don't head-of-line block.
		go func(q []byte, from M.Socksaddr) {
			resp, rErr := h.resolveTunDNS(q, bundleID, route)
			if rErr != nil || len(resp) < 12 {
				return
			}
			outBuf := buf.NewSize(len(resp))
			_, _ = outBuf.Write(resp)
			// UDPBackWriter.WritePacket owns and releases outBuf.
			_ = conn.WritePacket(outBuf, from)
		}(query, srcAddr)
	}
}

// MARK: - TLS ClientHello SNI & HTTP Host Sniffing

func shouldSniffTCPPort(port uint16) bool {
	return port == 443 || port == 80 || port == 8443 || port == 8080
}

type prefixedNetConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedNetConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func sniffTCPHost(conn net.Conn, port uint16) (string, []byte) {
	_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	bufPeek := make([]byte, 2048)
	n, _ := conn.Read(bufPeek)
	_ = conn.SetReadDeadline(time.Time{})
	if n <= 0 {
		return "", nil
	}
	peeked := bufPeek[:n]
	if sni := extractTLSSNI(peeked); sni != "" {
		return sni, peeked
	}
	if port == 80 || port == 8080 {
		if host := extractHTTPHost(peeked); host != "" {
			return host, peeked
		}
	}
	return "", peeked
}

func extractTLSSNI(data []byte) string {
	// TLS record header (5 bytes) + Handshake header (4 bytes) + ClientHello version (2) + Random (32)
	if len(data) < 44 {
		return ""
	}
	if data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	if end < 44 || data[5] != 0x01 {
		return ""
	}
	off := 5 + 4 + 2 + 32 // skip handshake hdr, client version, random
	if off >= end {
		return ""
	}
	// Session ID
	sidLen := int(data[off])
	off += 1 + sidLen
	if off+2 > end {
		return ""
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2 + csLen
	if off+1 > end {
		return ""
	}
	// Compression methods
	compLen := int(data[off])
	off += 1 + compLen
	if off+2 > end {
		return ""
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	extEnd := off + extTotalLen
	if extEnd > end {
		extEnd = end
	}
	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[off : off+2])
		extLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name
			if extLen < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(data[off : off+2]))
			sOff := off + 2
			sEnd := sOff + listLen
			if sEnd > off+extLen {
				sEnd = off + extLen
			}
			for sOff+3 <= sEnd {
				nameType := data[sOff]
				nameLen := int(binary.BigEndian.Uint16(data[sOff+1 : sOff+3]))
				sOff += 3
				if sOff+nameLen > sEnd {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 {
					host := strings.ToLower(strings.TrimSpace(string(data[sOff : sOff+nameLen])))
					if isValidSniffedHost(host) {
						return host
					}
					return ""
				}
				sOff += nameLen
			}
			return ""
		}
		off += extLen
	}
	return ""
}

func extractHTTPHost(data []byte) string {
	if len(data) < 16 {
		return ""
	}
	validPrefix := false
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if bytes.HasPrefix(data, []byte(m)) {
			validPrefix = true
			break
		}
	}
	if !validPrefix {
		return ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	// Skip request line
	if !scanner.Scan() {
		return ""
	}
	for i := 0; i < 32 && scanner.Scan(); i++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "Host:") {
			raw := strings.TrimSpace(line[5:])
			if raw == "" {
				return ""
			}
			if h, _, err := net.SplitHostPort(raw); err == nil {
				raw = h
			}
			raw = strings.ToLower(strings.Trim(raw, "[]"))
			if isValidSniffedHost(raw) {
				return raw
			}
			return ""
		}
	}
	return ""
}

func isValidSniffedHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return strings.Contains(host, ".")
}

func shortTunError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接超时"
	}
	s := err.Error()
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}
