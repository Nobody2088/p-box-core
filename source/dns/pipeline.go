package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	mDNS "github.com/miekg/dns"
)

// P-Box 魔改: Pipeline 传输层 (参考 MosDNS)
// 实现 RFC 7766 6.2.1.1 Pipeline 查询，支持连接复用

var (
	ErrPipelineClosed   = errors.New("pipeline transport closed")
	ErrTooManyQueries   = errors.New("too many concurrent queries")
	ErrConnectionClosed = errors.New("connection closed")
	ErrDialTimeout      = errors.New("dial timeout")
)

const (
	defaultPipelineIdleTimeout  = 10 * time.Second
	defaultPipelineDialTimeout  = 5 * time.Second
	defaultMaxConcurrentQueries = 64 // RFC 7766 建议
	defaultMaxConnections       = 4
)

// PipelineConfig Pipeline 配置
type PipelineConfig struct {
	// MaxConcurrentQueries 单连接最大并发查询数
	MaxConcurrentQueries int
	// MaxConnections 最大连接数
	MaxConnections int
	// IdleTimeout 连接空闲超时
	IdleTimeout time.Duration
	// DialTimeout 连接建立超时
	DialTimeout time.Duration
}

// PipelineTransport Pipeline 传输层
// 管理多个到同一 DNS 服务器的连接，实现查询复用
type PipelineTransport struct {
	config   PipelineConfig
	dialFunc func(ctx context.Context) (net.Conn, error)

	mu     sync.Mutex
	closed bool
	conns  map[*pipelineConn]struct{}
}

// NewPipelineTransport 创建 Pipeline 传输层
func NewPipelineTransport(dialFunc func(ctx context.Context) (net.Conn, error), config PipelineConfig) *PipelineTransport {
	if config.MaxConcurrentQueries <= 0 {
		config.MaxConcurrentQueries = defaultMaxConcurrentQueries
	}
	if config.MaxConnections <= 0 {
		config.MaxConnections = defaultMaxConnections
	}
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = defaultPipelineIdleTimeout
	}
	if config.DialTimeout <= 0 {
		config.DialTimeout = defaultPipelineDialTimeout
	}

	return &PipelineTransport{
		config:   config,
		dialFunc: dialFunc,
		conns:    make(map[*pipelineConn]struct{}),
	}
}

// Exchange 发送 DNS 查询并获取响应
func (t *PipelineTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	const maxRetry = 2
	for retry := 0; retry <= maxRetry; retry++ {
		conn, isNew, err := t.getConnection(ctx)
		if err != nil {
			return nil, err
		}

		resp, err := conn.Exchange(ctx, message)
		if err != nil {
			// 复用连接可能不稳定，重试
			if !isNew && retry < maxRetry && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		return resp, nil
	}
	return nil, errors.New("max retry exceeded")
}

// Close 关闭传输层和所有连接
func (t *PipelineTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return nil
	}
	t.closed = true

	for conn := range t.conns {
		conn.Close()
	}
	t.conns = nil
	return nil
}

// getConnection 获取一个可用的连接
func (t *PipelineTransport) getConnection(ctx context.Context) (*pipelineConn, bool, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, false, ErrPipelineClosed
	}

	// 尝试找一个有空闲槽位的连接
	for conn := range t.conns {
		if conn.IsClosed() {
			delete(t.conns, conn)
			continue
		}
		if conn.HasCapacity() {
			t.mu.Unlock()
			return conn, false, nil
		}
	}

	// 如果连接数未达上限，创建新连接
	if len(t.conns) < t.config.MaxConnections {
		conn := newPipelineConn(t.dialFunc, t.config, func(c *pipelineConn) {
			t.mu.Lock()
			delete(t.conns, c)
			t.mu.Unlock()
		})
		t.conns[conn] = struct{}{}
		t.mu.Unlock()
		return conn, true, nil
	}

	t.mu.Unlock()
	return nil, false, ErrTooManyQueries
}

// pipelineConn 单个 Pipeline 连接
type pipelineConn struct {
	config   PipelineConfig
	dialFunc func(ctx context.Context) (net.Conn, error)
	onClose  func(*pipelineConn)

	mu            sync.Mutex
	conn          net.Conn
	dialErr       error
	dialDone      chan struct{}
	closed        atomic.Bool
	closeOnce     sync.Once
	activeQueries int32

	// 查询响应队列
	queueMu sync.RWMutex
	nextQid uint16
	queue   map[uint16]chan *mDNS.Msg
}

// newPipelineConn 创建新的 Pipeline 连接 (惰性连接)
// [P0-3 修复] 使用 dialDoneOnce 确保 dialDone 在 panic/提前关闭/正常完成时都能被关闭
func newPipelineConn(dialFunc func(ctx context.Context) (net.Conn, error), config PipelineConfig, onClose func(*pipelineConn)) *pipelineConn {
	pc := &pipelineConn{
		config:   config,
		dialFunc: dialFunc,
		onClose:  onClose,
		dialDone: make(chan struct{}),
		queue:    make(map[uint16]chan *mDNS.Msg),
	}

	// 异步建立连接
	// [P-Box fix] dialErr must be written under pc.mu (or before closeDial signal)
	// to avoid a data race with Exchange reading it after <-pc.dialDone.
	go func() {
		var dialDoneOnce sync.Once
		closeDial := func() { dialDoneOnce.Do(func() { close(pc.dialDone) }) }

		defer func() {
			if r := recover(); r != nil {
				pc.mu.Lock()
				if pc.dialErr == nil {
					pc.dialErr = ErrDialTimeout
				}
				pc.mu.Unlock()
			}
			closeDial()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), config.DialTimeout)
		defer cancel()

		conn, err := dialFunc(ctx)
		pc.mu.Lock()
		if pc.closed.Load() {
			pc.dialErr = ErrConnectionClosed
			pc.mu.Unlock()
			if conn != nil {
				conn.Close()
			}
			closeDial()
			return
		}
		pc.conn = conn
		pc.dialErr = err
		pc.mu.Unlock()
		closeDial()

		if conn != nil && err == nil {
			go pc.readLoop()
		}
	}()

	return pc
}

// Exchange 在此连接上执行 DNS 查询
func (pc *pipelineConn) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	// 等待连接建立
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-pc.dialDone:
		if pc.dialErr != nil {
			return nil, pc.dialErr
		}
	}

	if pc.closed.Load() {
		return nil, ErrConnectionClosed
	}

	// 分配 QID 和响应通道
	qid, respChan := pc.reserveQuery()
	if respChan == nil {
		return nil, ErrTooManyQueries
	}
	defer pc.releaseQuery(qid)

	atomic.AddInt32(&pc.activeQueries, 1)
	defer atomic.AddInt32(&pc.activeQueries, -1)

	// 修改消息 ID
	origId := message.Id
	msgCopy := message.Copy()
	msgCopy.Id = qid

	// 发送查询
	if err := pc.writeMessage(msgCopy); err != nil {
		pc.Close()
		return nil, err
	}

	// 等待响应
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case resp := <-respChan:
		if resp != nil {
			resp.Id = origId
		}
		return resp, nil
	}
}

// writeMessage 写入 DNS 消息 (带长度头)
func (pc *pipelineConn) writeMessage(msg *mDNS.Msg) error {
	data, err := msg.Pack()
	if err != nil {
		return err
	}

	// TCP DNS 格式: 2 字节长度 + 消息
	buf := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(data)))
	copy(buf[2:], data)

	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.conn == nil {
		return ErrConnectionClosed
	}
	pc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = pc.conn.Write(buf)
	return err
}

// readLoop 读取响应循环
func (pc *pipelineConn) readLoop() {
	defer pc.Close()

	for {
		pc.conn.SetReadDeadline(time.Now().Add(pc.config.IdleTimeout))

		// 读取长度头
		lenBuf := make([]byte, 2)
		if _, err := io.ReadFull(pc.conn, lenBuf); err != nil {
			return
		}

		msgLen := binary.BigEndian.Uint16(lenBuf)
		if msgLen == 0 {
			return
		}

		// 读取消息体
		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(pc.conn, msgBuf); err != nil {
			return
		}

		// 解析响应
		resp := new(mDNS.Msg)
		if err := resp.Unpack(msgBuf); err != nil {
			continue
		}

		// 分发到对应的查询
		pc.queueMu.RLock()
		ch, ok := pc.queue[resp.Id]
		pc.queueMu.RUnlock()

		if ok {
			select {
			case ch <- resp:
			default:
			}
		}
	}
}

// reserveQuery 分配查询 ID 和响应通道
func (pc *pipelineConn) reserveQuery() (uint16, chan *mDNS.Msg) {
	pc.queueMu.Lock()
	defer pc.queueMu.Unlock()

	if len(pc.queue) >= pc.config.MaxConcurrentQueries {
		return 0, nil
	}

	// 🔥 P-Box 修复: 遍历完整 QID 空间 (65535)，避免高并发下分配失败
	for i := 0; i < 65535; i++ {
		qid := pc.nextQid
		pc.nextQid++
		if qid == 0 {
			// 跳过 QID 0，避免与默认值冲突
			continue
		}
		if _, exists := pc.queue[qid]; !exists {
			ch := make(chan *mDNS.Msg, 1)
			pc.queue[qid] = ch
			return qid, ch
		}
	}
	return 0, nil
}

// releaseQuery 释放查询 ID
func (pc *pipelineConn) releaseQuery(qid uint16) {
	pc.queueMu.Lock()
	delete(pc.queue, qid)
	pc.queueMu.Unlock()
}

// HasCapacity 检查是否有空闲槽位
func (pc *pipelineConn) HasCapacity() bool {
	pc.queueMu.RLock()
	defer pc.queueMu.RUnlock()
	return len(pc.queue) < pc.config.MaxConcurrentQueries
}

// IsClosed 检查连接是否已关闭
func (pc *pipelineConn) IsClosed() bool {
	return pc.closed.Load()
}

// Close 关闭连接
func (pc *pipelineConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.closed.Store(true)
		pc.mu.Lock()
		if pc.conn != nil {
			pc.conn.Close()
		}
		pc.mu.Unlock()
		if pc.onClose != nil {
			pc.onClose(pc)
		}
	})
	return nil
}
