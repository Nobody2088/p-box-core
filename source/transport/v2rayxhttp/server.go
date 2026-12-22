package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	sHttp "github.com/sagernet/sing/protocol/http"

	"golang.org/x/net/http2"
)

var _ adapter.V2RayServerTransport = (*Server)(nil)

// Server XHTTP/SplitHTTP 服务端
type Server struct {
	ctx       context.Context
	logger    logger.ContextLogger
	options   option.V2RayXHTTPOptions
	tlsConfig tls.ServerConfig
	handler   adapter.V2RayServerTransportHandler
	path      string

	// 会话管理
	sessions     sync.Map // sessionID -> *serverSession
	sessionCount atomic.Int64
	sweeperOnce  sync.Once

	httpServer *http.Server
}

// serverSession 服务端会话
type serverSession struct {
	id         string
	downWriter *io.PipeWriter
	downReader *io.PipeReader
	upWriter   *io.PipeWriter
	upReader   *io.PipeReader
	conn       net.Conn
	created    time.Time
	// lastActive 是最后一次收到该会话请求的时间（UnixNano），空闲回收依据。
	lastActive atomic.Int64
	access     sync.Mutex

	// packet-up 模式的上传队列
	uploadQueue *uploadQueue
}

// 🔥 P-Box 修复(未认证内存 DoS): packet-up 上传路径此前完全没有上限 ——
// 单个请求体 io.ReadAll 无限读、任意 seq 都直接进 map 且只有连续 seq 才会被消费、
// 会话数量不设限且每个会话都起一个 5 分钟的 goroutine。这一切都发生在
// VLESS/VMess 等内层协议认证【之前】，任意匿名客户端都能把内存打满。
const (
	// maxUploadChunkSize 单个 packet-up 请求体上限（与 Xray 的 1MiB 对齐）。
	maxUploadChunkSize = 1 << 20
	// maxUploadQueueSize 乱序窗口：等待补齐的乱序分片最多缓存这么多个。
	// 超出说明对端在乱发 seq（或丢包严重到无法恢复），直接关掉该会话。
	maxUploadQueueSize = 64
	// maxSessions 并发会话上限。
	maxSessions = 1024
	// sessionIdleTimeout 会话空闲多久后回收。按【最后活动时间】而不是创建时间，
	// 原实现是固定 5 分钟后无条件强杀，活跃连接也会被切断。
	sessionIdleTimeout = 5 * time.Minute
	// sessionSweepInterval 空闲会话清理周期。
	sessionSweepInterval = 30 * time.Second
)

// uploadQueue 上传队列 (用于 packet-up 模式)
type uploadQueue struct {
	chunks map[int64][]byte
	next   int64
	access sync.Mutex
	cond   *sync.Cond
	closed bool
}

func newUploadQueue() *uploadQueue {
	q := &uploadQueue{
		chunks: make(map[int64][]byte),
		next:   0,
	}
	q.cond = sync.NewCond(&q.access)
	return q
}

// Push 入队一个分片。返回 false 表示队列已关闭或乱序窗口已满（调用方应终止该会话）。
func (q *uploadQueue) Push(seq int64, data []byte) bool {
	q.access.Lock()
	defer q.access.Unlock()
	if q.closed {
		return false
	}
	if seq < q.next {
		// 重复/过期分片，丢弃即可，不算错误。
		return true
	}
	if _, exists := q.chunks[seq]; !exists && len(q.chunks) >= maxUploadQueueSize {
		return false
	}
	q.chunks[seq] = data
	q.cond.Signal()
	return true
}

func (q *uploadQueue) Pop() ([]byte, bool) {
	q.access.Lock()
	defer q.access.Unlock()
	for {
		if q.closed {
			return nil, false
		}
		if data, ok := q.chunks[q.next]; ok {
			delete(q.chunks, q.next)
			q.next++
			return data, true
		}
		q.cond.Wait()
	}
}

func (q *uploadQueue) Close() {
	q.access.Lock()
	defer q.access.Unlock()
	q.closed = true
	q.cond.Broadcast()
}

// NewServer 创建 XHTTP 服务端
func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayXHTTPOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (*Server, error) {
	// 规范化 path
	path := options.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	server := &Server{
		ctx:       ctx,
		logger:    logger,
		options:   options,
		tlsConfig: tlsConfig,
		handler:   handler,
		path:      path,
	}

	return server, nil
}

// ServeHTTP 处理 HTTP 请求
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 检查路径前缀
	if !strings.HasPrefix(r.URL.Path, s.path) {
		// 回退到默认处理
		http.NotFound(w, r)
		return
	}

	// 提取会话 ID
	pathSuffix := strings.TrimPrefix(r.URL.Path, s.path)
	pathSuffix = strings.TrimPrefix(pathSuffix, "/")

	// 解析路径: sessionID 或 sessionID/seq
	parts := strings.SplitN(pathSuffix, "/", 2)
	sessionID := parts[0]
	var seq int64 = -1
	if len(parts) > 1 {
		// packet-up 模式的序列号
		if n, err := parseInt64(parts[1]); err == nil {
			seq = n
		}
	}

	if sessionID == "" {
		// stream-one 模式 (无会话 ID)
		if r.Method == http.MethodPost {
			s.handleStreamOne(w, r)
			return
		}
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		// 下行请求
		s.handleDownload(w, r, sessionID)
	case http.MethodPost:
		if seq >= 0 {
			// packet-up 模式的上传
			s.handlePacketUpload(w, r, sessionID, seq)
		} else {
			// stream-up 模式的上传
			s.handleStreamUpload(w, r, sessionID)
		}
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// handleStreamOne 处理 stream-one 模式
func (s *Server) handleStreamOne(w http.ResponseWriter, r *http.Request) {
	// 添加响应头
	s.addResponseHeaders(w)

	flusher, isFlusher := w.(http.Flusher)
	if !isFlusher {
		http.Error(w, "Streaming Unsupported", http.StatusInternalServerError)
		return
	}

	// 创建双向连接
	conn := &streamOneServerConn{
		reader:     r.Body,
		writer:     &flushWriter{w: w, flusher: flusher},
		remoteAddr: parseRemoteAddr(r),
		localAddr:  &net.TCPAddr{},
		done:       make(chan struct{}),
	}

	// 🔥 P-Box 修复(Handler 返回后继续写): NewConnectionEx 是异步的（路由完成即返回）。
	// 原实现调用完就让 ServeHTTP 返回，而 net/http 在 handler 返回后会关闭 Body 并禁止
	// 再写 ResponseWriter —— 后续 flushWriter.Write 会触发 http2 panic。
	// 与上游 v2rayhttp/server.go 一致：等连接真正结束再返回。
	done := make(chan struct{})
	source := sHttp.SourceAddress(r)
	s.handler.NewConnectionEx(v2rayhttp.DupContext(r.Context()), conn, source, M.Socksaddr{}, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-r.Context().Done():
	}
	conn.Close()
}

// handleDownload 处理下行请求
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, sessionID string) {
	// 获取或创建会话
	session := s.getOrCreateSession(sessionID)
	if session == nil {
		http.Error(w, "Too Many Sessions", http.StatusServiceUnavailable)
		return
	}

	// 添加响应头
	s.addResponseHeaders(w)

	// 设置 SSE 头部 (如果未禁用)
	if s.options.Extra == nil || !s.options.Extra.NoSSEHeader {
		w.Header().Set("Content-Type", "text/event-stream")
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	// 创建下行连接
	session.access.Lock()
	if session.downWriter == nil {
		session.downReader, session.downWriter = io.Pipe()
	}
	downReader := session.downReader
	session.access.Unlock()

	// 检查是否需要创建完整连接
	s.maybeCreateConnection(r.Context(), session, r)

	// 流式发送数据
	buf := make([]byte, 32*1024)
	for {
		n, err := downReader.Read(buf)
		if err != nil {
			break
		}
		if n > 0 {
			_, err = w.Write(buf[:n])
			if err != nil {
				break
			}
			flusher.Flush()
		}
	}
}

// handleStreamUpload 处理 stream-up 模式的上传
func (s *Server) handleStreamUpload(w http.ResponseWriter, r *http.Request, sessionID string) {
	session := s.getOrCreateSession(sessionID)
	if session == nil {
		http.Error(w, "Too Many Sessions", http.StatusServiceUnavailable)
		return
	}

	session.access.Lock()
	if session.upWriter == nil {
		session.upReader, session.upWriter = io.Pipe()
	}
	upWriter := session.upWriter
	session.access.Unlock()

	// 检查是否需要创建完整连接
	s.maybeCreateConnection(r.Context(), session, r)

	// 复制上传数据
	io.Copy(upWriter, r.Body)

	s.addResponseHeaders(w)
	w.WriteHeader(http.StatusOK)
}

// handlePacketUpload 处理 packet-up 模式的上传
func (s *Server) handlePacketUpload(w http.ResponseWriter, r *http.Request, sessionID string, seq int64) {
	session := s.getOrCreateSession(sessionID)
	if session == nil {
		http.Error(w, "Too Many Sessions", http.StatusServiceUnavailable)
		return
	}

	// 初始化上传队列
	session.access.Lock()
	if session.uploadQueue == nil {
		session.uploadQueue = newUploadQueue()
		session.upReader, session.upWriter = io.Pipe()

		// 启动队列处理协程
		go func() {
			for {
				data, ok := session.uploadQueue.Pop()
				if !ok {
					session.upWriter.Close()
					return
				}
				session.upWriter.Write(data)
			}
		}()
	}
	uploadQueue := session.uploadQueue
	session.access.Unlock()

	// 检查是否需要创建完整连接
	s.maybeCreateConnection(r.Context(), session, r)

	// 读取上传数据（限长，超过即拒绝，避免单个请求把内存读爆）
	data, err := io.ReadAll(io.LimitReader(r.Body, maxUploadChunkSize+1))
	if err != nil {
		http.Error(w, "Read Error", http.StatusInternalServerError)
		return
	}
	if len(data) > maxUploadChunkSize {
		s.closeSession(sessionID)
		http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
		return
	}

	// 加入队列；乱序窗口溢出说明对端在乱发 seq，终止该会话而不是无限缓存
	if !uploadQueue.Push(seq, data) {
		s.closeSession(sessionID)
		http.Error(w, "Too Many Pending Chunks", http.StatusTooManyRequests)
		return
	}
	session.touch()

	s.addResponseHeaders(w)
	w.WriteHeader(http.StatusOK)
}

// getOrCreateSession 获取或创建会话。达到会话上限时返回 nil。
func (s *Server) getOrCreateSession(sessionID string) *serverSession {
	if session, ok := s.sessions.Load(sessionID); ok {
		sess := session.(*serverSession)
		sess.touch()
		return sess
	}

	// 🔥 P-Box 修复: 会话数量必须有上限，否则任意匿名客户端用随机 sessionID
	// 就能无限创建会话（每个都带 pipe 与队列）。
	if s.sessionCount.Load() >= maxSessions {
		return nil
	}

	now := time.Now()
	session := &serverSession{
		id:      sessionID,
		created: now,
	}
	session.lastActive.Store(now.UnixNano())

	actual, loaded := s.sessions.LoadOrStore(sessionID, session)
	if loaded {
		sess := actual.(*serverSession)
		sess.touch()
		return sess
	}
	s.sessionCount.Add(1)

	// 🔥 P-Box 修复: 原实现给每个会话起一个 goroutine 睡 5 分钟然后【无条件】强杀，
	// 正在传输的活跃连接也会被切断；正常结束的会话也只能靠这个定时器回收。
	// 改为统一的空闲清理器（见 startSessionSweeper），按最后活动时间回收。
	s.sweeperOnce.Do(s.startSessionSweeper)

	return session
}

// touch 刷新会话的最后活动时间。
func (sess *serverSession) touch() {
	sess.lastActive.Store(time.Now().UnixNano())
}

// closeSession 立即关闭并注销一个会话。
func (s *Server) closeSession(sessionID string) {
	value, loaded := s.sessions.LoadAndDelete(sessionID)
	if !loaded {
		return
	}
	s.sessionCount.Add(-1)
	s.releaseSession(value.(*serverSession))
}

func (s *Server) releaseSession(session *serverSession) {
	if session.uploadQueue != nil {
		session.uploadQueue.Close()
	}
	if session.downWriter != nil {
		session.downWriter.Close()
	}
	if session.upWriter != nil {
		session.upWriter.Close()
	}
}

// startSessionSweeper 周期性回收空闲会话，随服务 ctx 一起结束。
func (s *Server) startSessionSweeper() {
	go func() {
		ticker := time.NewTicker(sessionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				deadline := time.Now().Add(-sessionIdleTimeout).UnixNano()
				s.sessions.Range(func(key, value any) bool {
					session := value.(*serverSession)
					if session.lastActive.Load() > deadline {
						return true
					}
					if _, loaded := s.sessions.LoadAndDelete(key); loaded {
						s.sessionCount.Add(-1)
						s.releaseSession(session)
					}
					return true
				})
			}
		}
	}()
}

// maybeCreateConnection 如果上下行都准备好，创建完整连接
func (s *Server) maybeCreateConnection(ctx context.Context, session *serverSession, r *http.Request) {
	session.access.Lock()
	defer session.access.Unlock()

	if session.conn != nil {
		return
	}

	if session.downWriter != nil && session.upReader != nil {
		// 创建完整连接
		session.conn = &splitServerConn{
			reader:     session.upReader,
			writer:     session.downWriter,
			remoteAddr: &net.TCPAddr{},
			localAddr:  &net.TCPAddr{},
		}

		// 处理连接
		source := sHttp.SourceAddress(r)
		go s.handler.NewConnectionEx(v2rayhttp.DupContext(ctx), session.conn, source, M.Socksaddr{}, nil)
	}
}

// addResponseHeaders 添加响应头
func (s *Server) addResponseHeaders(w http.ResponseWriter) {
	// CORS 头部
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST")

	// 填充头部
	paddingLen := randRange(100, 1000)
	if s.options.Extra != nil && s.options.Extra.XPaddingBytes != nil {
		paddingLen = randRange(int(s.options.Extra.XPaddingBytes.From), int(s.options.Extra.XPaddingBytes.To))
	}
	w.Header().Set("X-Padding", strings.Repeat("X", paddingLen))
}

func (s *Server) Network() []string {
	return []string{N.NetworkTCP}
}

func (s *Server) Serve(listener net.Listener) error {
	s.httpServer = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}

	if s.tlsConfig != nil {
		if len(s.tlsConfig.NextProtos()) == 0 {
			s.tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
		} else if !common.Contains(s.tlsConfig.NextProtos(), http2.NextProtoTLS) {
			s.tlsConfig.SetNextProtos(append([]string{http2.NextProtoTLS}, s.tlsConfig.NextProtos()...))
		}
		listener = aTLS.NewListener(listener, s.tlsConfig)
	}

	return s.httpServer.Serve(listener)
}

func (s *Server) ServePacket(listener net.PacketConn) error {
	return E.New("xhttp: packet connection not supported")
}

func (s *Server) Close() error {
	// 关闭所有会话
	s.sessions.Range(func(key, value any) bool {
		session := value.(*serverSession)
		if session.uploadQueue != nil {
			session.uploadQueue.Close()
		}
		if session.downWriter != nil {
			session.downWriter.Close()
		}
		if session.upWriter != nil {
			session.upWriter.Close()
		}
		return true
	})

	if s.httpServer != nil {
		return s.httpServer.Close()
	}
	return nil
}

// ========== 服务端连接实现 ==========

// streamOneServerConn stream-one 模式服务端连接
type streamOneServerConn struct {
	reader     io.ReadCloser
	writer     io.Writer
	remoteAddr net.Addr
	localAddr  net.Addr
	done       chan struct{}
	closeOnce  sync.Once
}

func (c *streamOneServerConn) Read(b []byte) (int, error)  { return c.reader.Read(b) }
func (c *streamOneServerConn) Write(b []byte) (int, error) { return c.writer.Write(b) }

// 🔥 P-Box 修复(二次 Close panic): net.Conn 的 Close 允许被多次调用（路由层收尾、
// 上层 handler、defer 都可能各调一次），而原实现无保护地 close(c.done)，第二次直接
// panic: close of closed channel。
func (c *streamOneServerConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
	})
	return c.reader.Close()
}

func (c *streamOneServerConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *streamOneServerConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *streamOneServerConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamOneServerConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamOneServerConn) SetWriteDeadline(t time.Time) error { return nil }

// splitServerConn 分离式服务端连接
type splitServerConn struct {
	reader     io.Reader
	writer     io.WriteCloser
	remoteAddr net.Addr
	localAddr  net.Addr
}

func (c *splitServerConn) Read(b []byte) (int, error)  { return c.reader.Read(b) }
func (c *splitServerConn) Write(b []byte) (int, error) { return c.writer.Write(b) }

func (c *splitServerConn) Close() error {
	return c.writer.Close()
}

func (c *splitServerConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *splitServerConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *splitServerConn) SetDeadline(t time.Time) error      { return nil }
func (c *splitServerConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *splitServerConn) SetWriteDeadline(t time.Time) error { return nil }

// flushWriter 带 flush 的 writer
type flushWriter struct {
	w       io.Writer
	flusher http.Flusher
}

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		f.flusher.Flush()
	}
	return n, err
}

// serverFallbackConn 回退连接
type serverFallbackConn struct {
	http.ResponseWriter
	*http.Request
}

func (c *serverFallbackConn) Read(b []byte) (int, error)         { return c.Request.Body.Read(b) }
func (c *serverFallbackConn) Write(b []byte) (int, error)        { return c.ResponseWriter.Write(b) }
func (c *serverFallbackConn) Close() error                       { return c.Request.Body.Close() }
func (c *serverFallbackConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *serverFallbackConn) RemoteAddr() net.Addr               { return parseRemoteAddr(c.Request) }
func (c *serverFallbackConn) SetDeadline(t time.Time) error      { return nil }
func (c *serverFallbackConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *serverFallbackConn) SetWriteDeadline(t time.Time) error { return nil }

// ========== 工具函数 ==========

func parseRemoteAddr(r *http.Request) net.Addr {
	host, port, _ := net.SplitHostPort(r.RemoteAddr)
	if host == "" {
		return &net.TCPAddr{}
	}
	p, _ := parseInt64(port)
	return &net.TCPAddr{
		IP:   net.ParseIP(host),
		Port: int(p),
	}
}

func parseInt64(s string) (int64, error) {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, E.New("invalid number")
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}
