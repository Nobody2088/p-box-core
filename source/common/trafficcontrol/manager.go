package trafficcontrol

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/compatible"
	"github.com/sagernet/sing/common/cleanup"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/common/x/list"

	"github.com/gofrs/uuid/v5"
)

type ConnectionEventType int

const (
	ConnectionEventNew ConnectionEventType = iota
	ConnectionEventClosed
)

type ConnectionEvent struct {
	Type     ConnectionEventType
	ID       uuid.UUID
	Metadata *TrackerMetadata
	ClosedAt time.Time
}

const closedConnectionsLimit = 1000

var (
	_ adapter.ConnectionTracker = (*Manager)(nil)
	_ adapter.LifecycleService  = (*Manager)(nil)
)

type Manager struct {
	connections             compatible.Map[uuid.UUID, Tracker]
	closedConnectionsAccess sync.Mutex
	closedConnections       list.List[TrackerMetadata]
	closedUploadTotal       int64
	closedDownloadTotal     int64

	eventSubscriber *observable.Subscriber[ConnectionEvent]
	eventObserver   *observable.Observer[ConnectionEvent]

	// 🔥 P-Box: 直连 / 代理流量分类统计（/traffic-classification）
	directUploadTotal   atomic.Int64
	directDownloadTotal atomic.Int64
	proxyUploadTotal    atomic.Int64
	proxyDownloadTotal  atomic.Int64

	// 🔥 P-Box: 按节点统计流量 (outbound tag -> OutboundTraffic)
	outboundTrafficAccess sync.RWMutex
	outboundTraffic       map[string]*OutboundTraffic
}

// 🔥 P-Box: OutboundTraffic 按节点统计的流量数据
type OutboundTraffic struct {
	Upload   atomic.Int64 `json:"upload"`
	Download atomic.Int64 `json:"download"`
}

func NewManager() *Manager {
	return &Manager{
		eventSubscriber: observable.NewSubscriber[ConnectionEvent](256),
		outboundTraffic: make(map[string]*OutboundTraffic),
	}
}

// pboxCounters 返回应随连接字节计数一起累加的分类计数器：按节点 + 直连/代理。
// 1.14 起字节计数改为 bufio.NewInt64CounterConn 直接累加 atomic 计数器（不再有 Push 回调），
// 这里把分类计数器挂进同一组计数器，热路径零额外分支。
func (m *Manager) pboxCounters(metadata *TrackerMetadata) (uploads []*atomic.Int64, downloads []*atomic.Int64) {
	if metadata.Outbound != "" {
		traffic := m.outboundCounters(metadata.Outbound)
		uploads = append(uploads, &traffic.Upload)
		downloads = append(downloads, &traffic.Download)
	}
	switch {
	case metadata.OutboundType == "direct":
		uploads = append(uploads, &m.directUploadTotal)
		downloads = append(downloads, &m.directDownloadTotal)
	case metadata.OutboundType != "":
		uploads = append(uploads, &m.proxyUploadTotal)
		downloads = append(downloads, &m.proxyDownloadTotal)
	}
	return
}

func (m *Manager) outboundCounters(outbound string) *OutboundTraffic {
	m.outboundTrafficAccess.RLock()
	traffic, exists := m.outboundTraffic[outbound]
	m.outboundTrafficAccess.RUnlock()
	if exists {
		return traffic
	}
	m.outboundTrafficAccess.Lock()
	defer m.outboundTrafficAccess.Unlock()
	if traffic, exists = m.outboundTraffic[outbound]; exists {
		return traffic
	}
	traffic = &OutboundTraffic{}
	m.outboundTraffic[outbound] = traffic
	return traffic
}

// 🔥 P-Box: DirectTotal 直连流量汇总
func (m *Manager) DirectTotal() (up int64, down int64) {
	return m.directUploadTotal.Load(), m.directDownloadTotal.Load()
}

// 🔥 P-Box: ProxyTotal 代理流量汇总
func (m *Manager) ProxyTotal() (up int64, down int64) {
	return m.proxyUploadTotal.Load(), m.proxyDownloadTotal.Load()
}

// 🔥 P-Box: OutboundTotal 获取指定节点的流量
func (m *Manager) OutboundTotal(outbound string) (up int64, down int64) {
	m.outboundTrafficAccess.RLock()
	traffic, exists := m.outboundTraffic[outbound]
	m.outboundTrafficAccess.RUnlock()
	if !exists {
		return 0, 0
	}
	return traffic.Upload.Load(), traffic.Download.Load()
}

// 🔥 P-Box: AllOutboundTraffic 获取所有节点的流量统计
func (m *Manager) AllOutboundTraffic() map[string]map[string]int64 {
	m.outboundTrafficAccess.RLock()
	defer m.outboundTrafficAccess.RUnlock()
	result := make(map[string]map[string]int64, len(m.outboundTraffic))
	for tag, traffic := range m.outboundTraffic {
		result[tag] = map[string]int64{
			"upload":   traffic.Upload.Load(),
			"download": traffic.Download.Load(),
		}
	}
	return result
}

func (m *Manager) Name() string {
	return "traffic manager"
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		m.eventObserver = observable.NewObserver(m.eventSubscriber, 64)
		scope.Add(m.eventObserver.Close)
		cleaner := cleanup.Add(m.Clear)
		scope.Add(func() error {
			cleaner.Close()
			return nil
		})
	}
	return nil
}

func (m *Manager) SubscribeEvents() (observable.Subscription[ConnectionEvent], <-chan struct{}, error) {
	return m.eventObserver.Subscribe()
}

func (m *Manager) UnSubscribeEvents(subscription observable.Subscription[ConnectionEvent]) {
	m.eventObserver.UnSubscribe(subscription)
}

func (m *Manager) join(tracker Tracker) {
	metadata := tracker.Metadata()
	m.connections.Store(metadata.ID, tracker)
	m.eventSubscriber.Emit(ConnectionEvent{
		Type:     ConnectionEventNew,
		ID:       metadata.ID,
		Metadata: metadata,
	})
}

func (m *Manager) leave(tracker Tracker) {
	metadata := tracker.Metadata()
	closedAt := time.Now()
	m.closedConnectionsAccess.Lock()
	_, loaded := m.connections.LoadAndDelete(metadata.ID)
	if !loaded {
		m.closedConnectionsAccess.Unlock()
		return
	}
	metadata.ClosedAt = closedAt
	metadataCopy := *metadata
	if m.closedConnections.Len() >= closedConnectionsLimit {
		evicted := m.closedConnections.PopFront()
		m.closedUploadTotal += evicted.Upload.Load()
		m.closedDownloadTotal += evicted.Download.Load()
	}
	m.closedConnections.PushBack(metadataCopy)
	m.closedConnectionsAccess.Unlock()
	m.eventSubscriber.Emit(ConnectionEvent{
		Type:     ConnectionEventClosed,
		ID:       metadata.ID,
		Metadata: &metadataCopy,
		ClosedAt: closedAt,
	})
}

func (m *Manager) Total() (uplinkTotal int64, downlinkTotal int64) {
	m.closedConnectionsAccess.Lock()
	defer m.closedConnectionsAccess.Unlock()
	uplinkTotal = m.closedUploadTotal
	downlinkTotal = m.closedDownloadTotal
	for element := m.closedConnections.Front(); element != nil; element = element.Next() {
		uplinkTotal += element.Value.Upload.Load()
		downlinkTotal += element.Value.Download.Load()
	}
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		metadata := tracker.Metadata()
		uplinkTotal += metadata.Upload.Load()
		downlinkTotal += metadata.Download.Load()
		return true
	})
	return
}

func (m *Manager) ConnectionsLen() int {
	return m.connections.Len()
}

func (m *Manager) Connections() []*TrackerMetadata {
	var connections []*TrackerMetadata
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		connections = append(connections, tracker.Metadata())
		return true
	})
	return connections
}

func (m *Manager) ClosedConnections() []*TrackerMetadata {
	m.closedConnectionsAccess.Lock()
	values := m.closedConnections.Array()
	m.closedConnectionsAccess.Unlock()
	if len(values) == 0 {
		return nil
	}
	connections := make([]*TrackerMetadata, len(values))
	for i := range values {
		connections[i] = &values[i]
	}
	return connections
}

func (m *Manager) Connection(id uuid.UUID) Tracker {
	connection, loaded := m.connections.Load(id)
	if !loaded {
		return nil
	}
	return connection
}

func (m *Manager) CloseAllConnections() {
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		tracker.Close()
		return true
	})
}

func (m *Manager) Clear() {
	m.closedConnectionsAccess.Lock()
	defer m.closedConnectionsAccess.Unlock()
	for element := m.closedConnections.Front(); element != nil; element = element.Next() {
		m.closedUploadTotal += element.Value.Upload.Load()
		m.closedDownloadTotal += element.Value.Download.Load()
	}
	m.closedConnections.Init()
}
