package clashapi

// [P-Box] WebSocket 事件流
// GET /ws/events - 实时推送节点切换、健康变化等事件

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

const eventWriteTimeout = 5 * time.Second

type eventClient struct {
	conn    net.Conn
	writeMu sync.Mutex
}

// EventBus 全局事件总线
type EventBus struct {
	mu      sync.RWMutex
	clients map[net.Conn]*eventClient
}

var globalEventBus = &EventBus{
	clients: make(map[net.Conn]*eventClient),
}

func GetEventBus() *EventBus {
	return globalEventBus
}

func (eb *EventBus) subscribe(conn net.Conn) *eventClient {
	ec := &eventClient{conn: conn}
	eb.mu.Lock()
	eb.clients[conn] = ec
	eb.mu.Unlock()
	return ec
}

func (eb *EventBus) Unsubscribe(conn net.Conn) {
	eb.mu.Lock()
	delete(eb.clients, conn)
	eb.mu.Unlock()
}

// writeText sends a message to a single client with a write deadline.
// Returns an error if the write fails or times out.
func (ec *eventClient) writeText(data []byte) error {
	ec.writeMu.Lock()
	defer ec.writeMu.Unlock()
	ec.conn.SetWriteDeadline(time.Now().Add(eventWriteTimeout))
	return wsutil.WriteServerText(ec.conn, data)
}

// Publish 向所有客户端广播事件（per-connection lock, no head-of-line blocking）
func (eb *EventBus) Publish(event map[string]interface{}) {
	event["timestamp"] = time.Now().Format(time.RFC3339)
	data, err := json.Marshal(event)
	if err != nil {
		return
	}

	eb.mu.RLock()
	snapshot := make([]*eventClient, 0, len(eb.clients))
	for _, ec := range eb.clients {
		snapshot = append(snapshot, ec)
	}
	eb.mu.RUnlock()

	var failedConns []net.Conn
	for _, ec := range snapshot {
		if err := ec.writeText(data); err != nil {
			failedConns = append(failedConns, ec.conn)
		}
	}

	for _, conn := range failedConns {
		eb.Unsubscribe(conn)
		conn.Close()
	}
}

func (eb *EventBus) ClientCount() int {
	eb.mu.RLock()
	defer eb.mu.RUnlock()
	return len(eb.clients)
}

func eventsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", eventsHandler)
	return r
}

// GET /ws/events - WebSocket 事件流端点
func eventsHandler(w http.ResponseWriter, r *http.Request) {
	conn, _, _, err := ws.UpgradeHTTP(r, w)
	if err != nil {
		return
	}

	eb := GetEventBus()

	// [P-Box fix] Send welcome BEFORE subscribing so Publish cannot race with
	// the welcome write on the same conn (conn is not in eb.clients yet).
	welcome, _ := json.Marshal(map[string]interface{}{
		"event":   "connected",
		"clients": eb.ClientCount() + 1,
	})
	conn.SetWriteDeadline(time.Now().Add(eventWriteTimeout))
	wsutil.WriteServerText(conn, welcome)

	ec := eb.subscribe(conn)
	_ = ec // ec held by eb; cleanup via Unsubscribe

	defer func() {
		eb.Unsubscribe(conn)
		conn.Close()
	}()

	for {
		_, err := wsutil.ReadClientText(conn)
		if err != nil {
			return
		}
	}
}
