package trafficcontrol

import (
	"context"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

type TrackerMetadata struct {
	ID           uuid.UUID
	Metadata     adapter.InboundContext
	CreatedAt    time.Time
	ClosedAt     time.Time
	Upload       *atomic.Int64
	Download     *atomic.Int64
	Chain        []string
	Rule         adapter.Rule
	Outbound     string
	OutboundType string
}

type Tracker interface {
	Metadata() *TrackerMetadata
	Close() error
}

func (m *Manager) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	upload := new(atomic.Int64)
	download := new(atomic.Int64)
	trackerMetadata := m.newTrackerMetadata(metadata, matchedRule, matchOutbound, upload, download)
	// 🔥 P-Box: 按节点 + 直连/代理分类统计与连接计数器一同累加
	pboxUploads, pboxDownloads := m.pboxCounters(&trackerMetadata)
	tracker := &connTracker{
		ExtendedConn: bufio.NewInt64CounterConn(conn, append([]*atomic.Int64{upload}, pboxUploads...), append([]*atomic.Int64{download}, pboxDownloads...)),
		metadata:     trackerMetadata,
		manager:      m,
	}
	m.join(tracker)
	return tracker
}

func (m *Manager) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	upload := new(atomic.Int64)
	download := new(atomic.Int64)
	trackerMetadata := m.newTrackerMetadata(metadata, matchedRule, matchOutbound, upload, download)
	// 🔥 P-Box: 按节点 + 直连/代理分类统计与连接计数器一同累加
	pboxUploads, pboxDownloads := m.pboxCounters(&trackerMetadata)
	tracker := &packetConnTracker{
		PacketConn: bufio.NewInt64CounterPacketConn(conn, append([]*atomic.Int64{upload}, pboxUploads...), nil, append([]*atomic.Int64{download}, pboxDownloads...), nil),
		metadata:   trackerMetadata,
		manager:    m,
	}
	m.join(tracker)
	return tracker
}

func (m *Manager) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	trackerMetadata := m.newTrackerMetadata(metadata, matchedRule, matchOutbound, new(atomic.Int64), new(atomic.Int64))
	pboxUploads, pboxDownloads := m.pboxCounters(&trackerMetadata)
	return &flowTracker{
		metadata:      trackerMetadata,
		manager:       m,
		pboxUploads:   pboxUploads,
		pboxDownloads: pboxDownloads,
	}
}

func (m *Manager) newTrackerMetadata(metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound, upload *atomic.Int64, download *atomic.Int64) TrackerMetadata {
	id, _ := uuid.NewV4()
	chain := common.Map(metadata.OutboundChain, adapter.Outbound.Tag)
	slices.Reverse(chain)
	outbound := metadata.OutboundChain[len(metadata.OutboundChain)-1]
	return TrackerMetadata{
		ID:           id,
		Metadata:     metadata,
		CreatedAt:    time.Now(),
		Upload:       upload,
		Download:     download,
		Chain:        chain,
		Rule:         matchedRule,
		Outbound:     outbound.Tag(),
		OutboundType: outbound.Type(),
	}
}

type connTracker struct {
	N.ExtendedConn
	metadata TrackerMetadata
	manager  *Manager
}

func (t *connTracker) Metadata() *TrackerMetadata {
	return &t.metadata
}

func (t *connTracker) Close() error {
	t.manager.leave(t)
	return t.ExtendedConn.Close()
}

func (t *connTracker) Upstream() any {
	return t.ExtendedConn
}

func (t *connTracker) ReaderReplaceable() bool {
	return true
}

func (t *connTracker) WriterReplaceable() bool {
	return true
}

var (
	_ Tracker         = (*flowTracker)(nil)
	_ tun.FlowTracker = (*flowTracker)(nil)
)

type flowTracker struct {
	metadata TrackerMetadata
	manager  *Manager
	handle   tun.FlowHandle
	// 🔥 P-Box: L3 转发流的分类计数器
	pboxUploads   []*atomic.Int64
	pboxDownloads []*atomic.Int64
}

func (t *flowTracker) Metadata() *TrackerMetadata {
	return &t.metadata
}

func (t *flowTracker) AttachFlow(handle tun.FlowHandle) {
	t.handle = handle
	t.manager.join(t)
}

func (t *flowTracker) CountForward(n int) {
	t.metadata.Upload.Add(int64(n))
	for _, counter := range t.pboxUploads {
		counter.Add(int64(n))
	}
}

func (t *flowTracker) CountReverse(n int) {
	t.metadata.Download.Add(int64(n))
	for _, counter := range t.pboxDownloads {
		counter.Add(int64(n))
	}
}

func (t *flowTracker) FlowEstablished() {
}

func (t *flowTracker) CloseFlow(reason tun.FlowCloseReason) {
	t.manager.leave(t)
}

func (t *flowTracker) Close() error {
	handle := t.handle
	if handle != nil {
		handle.CloseFlow()
	} else {
		t.manager.leave(t)
	}
	return nil
}

type packetConnTracker struct {
	N.PacketConn
	metadata TrackerMetadata
	manager  *Manager
}

func (t *packetConnTracker) Metadata() *TrackerMetadata {
	return &t.metadata
}

func (t *packetConnTracker) Close() error {
	t.manager.leave(t)
	return t.PacketConn.Close()
}

func (t *packetConnTracker) Upstream() any {
	return t.PacketConn
}

func (t *packetConnTracker) ReaderReplaceable() bool {
	return true
}

func (t *packetConnTracker) WriterReplaceable() bool {
	return true
}
