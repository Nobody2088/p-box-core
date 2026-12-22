// Package v2rayxhttp implements XHTTP/SplitHTTP transport for sing-box
// Compatible with Xray-core's xhttp/splithttp transport
package v2rayxhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	stdtls "crypto/tls"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/google/uuid"
	mhttp "github.com/metacubex/http"
	"golang.org/x/net/http2"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

// Client XHTTP/SplitHTTP 客户端
type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	tlsConfig  tls.Config
	options    option.V2RayXHTTPOptions
	httpClient *http.Client
	transport  http.RoundTripper
	host       string
	path       string
	mode       string
	headers    http.Header

	// Xmux 管理
	xmuxManager *XmuxManager
	xmuxAccess  sync.Mutex
}

// NewClient 创建 XHTTP 客户端
func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	// 确定 host
	host := options.Host
	if host == "" && tlsConfig != nil {
		host = tlsConfig.ServerName()
	}
	if host == "" {
		host = serverAddr.AddrString()
	}

	// 规范化 path
	path := options.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !strings.HasSuffix(path, "/") {
		path = path + "/"
	}

	// 确定模式
	mode := options.Mode
	if mode == "" {
		mode = "auto"
	}

	// 构建 headers
	headers := make(http.Header)
	for key, values := range options.Headers.Build() {
		for _, value := range values {
			headers.Add(key, value)
		}
	}

	client := &Client{
		ctx:        ctx,
		dialer:     dialer,
		serverAddr: serverAddr,
		tlsConfig:  tlsConfig,
		options:    options,
		host:       host,
		path:       path,
		mode:       mode,
		headers:    headers,
	}

	// 创建 HTTP 传输
	if err := client.initTransport(); err != nil {
		return nil, err
	}

	// 初始化 Xmux 管理器
	if options.Extra != nil && options.Extra.Xmux != nil {
		client.xmuxManager = NewXmuxManager(options.Extra.Xmux, func() *http.Client {
			return client.httpClient
		})
	}

	return client, nil
}

func (c *Client) initTransport() error {
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.serverAddr)
		if err != nil {
			return nil, err
		}
		if c.tlsConfig != nil {
			// 🔥 P-Box 修复(fd 泄漏): ClientHandshake 失败时返回 (nil, err)，不会关闭传入的
			// 底层连接。直接覆写 conn 会丢掉它的引用，证书错误/REALITY 校验失败时每次拨号
			// 泄漏一个 fd —— failover 反复探测会持续累积直到耗尽。
			tlsConn, tlsErr := tls.ClientHandshake(ctx, conn, c.tlsConfig)
			if tlsErr != nil {
				conn.Close()
				return nil, tlsErr
			}
			conn = tlsConn
		}
		return conn, nil
	}

	if c.tlsConfig != nil {
		// HTTP/2 传输
		c.transport = &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.STDConfig) (net.Conn, error) {
				return dialContext(ctx, network, addr)
			},
			ReadIdleTimeout: 30 * time.Second,
		}
	} else {
		// HTTP/1.1 传输
		c.transport = &http.Transport{
			DialContext:       dialContext,
			IdleConnTimeout:   90 * time.Second,
			DisableKeepAlives: true, // splithttp 需要禁用 keep-alive
		}
	}

	c.httpClient = &http.Client{
		Transport: c.transport,
	}

	return nil
}

// DialContext 建立连接
func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	// 确定实际模式
	// 与 xray-core 保持一致：
	// - auto 模式: 普通 TLS 使用 packet-up，Reality 使用 stream-one
	// - xray-core 在 Reality 配置时自动切换到 stream-one 模式
	// - 用户可以手动指定模式覆盖自动选择
	mode := c.mode
	if mode == "auto" || mode == "" {
		if tls.IsRealityConfig(c.tlsConfig) {
			// Reality 协议使用 stream-one 模式 (与 xray-core 行为一致)
			mode = "stream-one"
		} else {
			// 普通 TLS 或无 TLS 使用 packet-up 模式
			mode = "packet-up"
		}
	}

	// 构建请求 URL
	var requestURL url.URL
	if c.tlsConfig != nil {
		requestURL.Scheme = "https"
	} else {
		requestURL.Scheme = "http"
	}
	// 与 xray-core 保持一致：URL 的 Host 应该是 SNI/Host，而不是真实 IP 地址
	// 这确保 HTTP/2 的 :authority 伪头正确设置
	requestURL.Host = c.host

	// 规范化路径
	path := c.path
	if path == "" || path[0] != '/' {
		path = "/" + path
	}

	// 与 xray-core 保持一致：
	// - stream-one 模式: 路径不包含 sessionID，直接使用配置的 path（保留尾部斜杠）
	// - 其他模式: 路径包含 sessionID，格式为 path/sessionID
	if mode == "stream-one" {
		// stream-one 模式：不添加 sessionID，保留尾部斜杠（与 xray-core GetNormalizedPath 一致）
		if path[len(path)-1] != '/' {
			path = path + "/"
		}
		requestURL.Path = path
		return c.dialStreamOne(ctx, requestURL)
	}

	// 其他模式需要 sessionID
	sessionID := uuid.New().String()

	// 确保路径以 / 结尾
	if path[len(path)-1] != '/' {
		path = path + "/"
	}
	requestURL.Path = path + sessionID

	// 根据模式创建连接
	switch mode {
	case "stream-up":
		return c.dialStreamUp(ctx, requestURL, sessionID)
	case "packet-up":
		return c.dialPacketUp(ctx, requestURL, sessionID)
	default:
		return c.dialPacketUp(ctx, requestURL, sessionID)
	}
}

// dialStreamOne stream-one 模式: 单个双向流
// 使用标准 http2 库实现，与 xray-core 保持一致
func (c *Client) dialStreamOne(ctx context.Context, requestURL url.URL) (net.Conn, error) {
	// 路径已在 DialContext 中正确设置（保留尾部斜杠，与 xray-core GetNormalizedPath 一致）

	// 建立底层连接
	underlay, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.serverAddr)
	if err != nil {
		return nil, err
	}

	// TLS/Reality 握手
	if c.tlsConfig != nil {
		// 🔥 P-Box 修复(fd 泄漏): 握手失败时底层连接不会被 ClientHandshake 关闭，必须自己关。
		tlsConn, tlsErr := tls.ClientHandshake(ctx, underlay, c.tlsConfig)
		if tlsErr != nil {
			underlay.Close()
			return nil, tlsErr
		}
		underlay = tlsConn
	}

	// 使用标准 http2 库创建 HTTP/2 客户端连接（与 xray-core 一致）
	h2Transport := &http2.Transport{
		DialTLSContext: func(ctxInner context.Context, network, addr string, cfg *stdtls.Config) (net.Conn, error) {
			// 直接返回已建立的连接（已完成 TLS/Reality 握手）
			return underlay, nil
		},
		DisableCompression: true,
		AllowHTTP:          true, // 允许在已有连接上发送
	}

	// 创建 HTTP 客户端
	httpClient := &http.Client{
		Transport: h2Transport,
	}

	pipeReader, pipeWriter := io.Pipe()

	// 使用标准 http.NewRequestWithContext 创建请求（与 xray-core 一致）
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), "POST", requestURL.String(), pipeReader)
	if err != nil {
		underlay.Close()
		return nil, fmt.Errorf("xhttp: create request: %w", err)
	}

	// 复制 headers
	for k, v := range c.headers {
		req.Header[k] = v
	}
	c.addPaddingHeader(req)

	// 添加 gRPC header（与 xray-core 一致）
	if c.options.Extra == nil || !c.options.Extra.NoGRPCHeader {
		req.Header.Set("Content-Type", "application/grpc")
	}

	// 使用 channel 同步等待响应，避免竞争条件
	type result struct {
		reader io.ReadCloser
		err    error
	}
	respCh := make(chan result, 1)

	go func() {
		resp, err := httpClient.Do(req)
		if err != nil {
			respCh <- result{nil, err}
			return
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			respCh <- result{nil, fmt.Errorf("xhttp: unexpected status %d", resp.StatusCode)}
			return
		}
		respCh <- result{resp.Body, nil}
	}()

	// 等待响应或超时 (最多 30 秒)
	select {
	case res := <-respCh:
		if res.err != nil {
			pipeWriter.Close()
			underlay.Close()
			return nil, res.err
		}
		return &streamOneConnH2{
			Conn:       underlay,
			reader:     res.reader,
			pipeWriter: pipeWriter,
			remoteAddr: underlay.RemoteAddr(),
			localAddr:  underlay.LocalAddr(),
		}, nil
	case <-time.After(30 * time.Second):
		pipeWriter.Close()
		underlay.Close()
		return nil, fmt.Errorf("xhttp: connection timeout")
	case <-ctx.Done():
		pipeWriter.Close()
		underlay.Close()
		return nil, ctx.Err()
	}
}

// addPaddingHeaderMhttp 添加填充头 (mhttp 版本)
func (c *Client) addPaddingHeaderMhttp(req *mhttp.Request) {
	if c.options.Extra == nil || c.options.Extra.XPaddingBytes == nil {
		return
	}
	paddingLen := randRange32(c.options.Extra.XPaddingBytes.From, c.options.Extra.XPaddingBytes.To)
	if paddingLen > 0 {
		padding := make([]byte, paddingLen)
		for i := range padding {
			padding[i] = 'X'
		}
		req.Header.Set("X-Padding", string(padding))
	}
}

// dialStreamUp stream-up 模式: 上行流 + 下行流分离
func (c *Client) dialStreamUp(ctx context.Context, requestURL url.URL, sessionID string) (net.Conn, error) {
	// 下行连接 (GET)
	downURL := requestURL
	downReq, err := http.NewRequestWithContext(ctx, http.MethodGet, downURL.String(), nil)
	if err != nil {
		return nil, err
	}
	downReq.Host = c.host
	downReq.Header = c.headers.Clone()
	c.addPaddingHeader(downReq)

	downResp, err := c.httpClient.Do(downReq)
	if err != nil {
		return nil, E.Cause(err, "xhttp: download request failed")
	}
	if downResp.StatusCode != http.StatusOK {
		downResp.Body.Close()
		return nil, E.New("xhttp: download unexpected status: ", downResp.Status)
	}

	// 上行连接 (POST stream)
	upReader, upWriter := io.Pipe()
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL.String(), upReader)
	if err != nil {
		downResp.Body.Close()
		return nil, err
	}
	upReq.Host = c.host
	upReq.Header = c.headers.Clone()
	c.addPaddingHeader(upReq)

	if c.options.Extra == nil || !c.options.Extra.NoGRPCHeader {
		upReq.Header.Set("Content-Type", "application/grpc")
	}

	go func() {
		resp, err := c.httpClient.Do(upReq)
		if err != nil {
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()

	return &splitConn{
		reader:     downResp.Body,
		writer:     upWriter,
		remoteAddr: c.serverAddr.TCPAddr(),
		localAddr:  &net.TCPAddr{},
	}, nil
}

// dialPacketUp packet-up 模式: 分块上传 + 流式下载
func (c *Client) dialPacketUp(ctx context.Context, requestURL url.URL, sessionID string) (net.Conn, error) {
	// 下行连接 (GET)
	// 使用 WithoutCancel 防止上下文取消影响长连接（与 xray-core 保持一致）
	downURL := requestURL
	downReq, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, downURL.String(), nil)
	if err != nil {
		return nil, err
	}
	downReq.Host = c.host
	downReq.Header = c.headers.Clone()
	c.addPaddingHeader(downReq)

	downResp, err := c.httpClient.Do(downReq)
	if err != nil {
		return nil, E.Cause(err, "xhttp: download request failed")
	}
	if downResp.StatusCode != http.StatusOK {
		downResp.Body.Close()
		return nil, E.New("xhttp: download unexpected status: ", downResp.Status)
	}

	// 创建上传管道
	uploadPipeReader, uploadPipeWriter := io.Pipe()

	conn := &packetUpConn{
		reader:      downResp.Body,
		uploadPipe:  uploadPipeWriter,
		remoteAddr:  c.serverAddr.TCPAddr(),
		localAddr:   &net.TCPAddr{},
		client:      c,
		requestURL:  requestURL,
		ctx:         ctx,
		closedWrite: make(chan struct{}),
	}

	// 启动上传协程
	go conn.uploadLoop(uploadPipeReader)

	return conn, nil
}

// addPaddingHeader 添加填充头部
func (c *Client) addPaddingHeader(req *http.Request) {
	paddingLen := 100
	if c.options.Extra != nil && c.options.Extra.XPaddingBytes != nil {
		paddingLen = randRange(int(c.options.Extra.XPaddingBytes.From), int(c.options.Extra.XPaddingBytes.To))
	} else {
		paddingLen = randRange(100, 1000)
	}

	// 使用 Referer 头部携带填充
	u := *req.URL
	u.RawQuery = "x_padding=" + strings.Repeat("X", paddingLen)
	req.Header.Set("Referer", u.String())
}

func (c *Client) Close() error {
	if transport, ok := c.transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
	return nil
}

// ========== 连接实现 ==========

// streamOneConn stream-one 模式连接
// 使用懒加载模式，在第一次读取时等待 HTTP 响应
// normalizeClosedError 把 HTTP/2 在连接收尾时暴露的内部 sentinel 规范化为 net.ErrClosed。
// 🔥 P-Box 修复(日志噪音): xhttp 的三种连接都直接以 HTTP/2 response body 作为读取端，
// body 关闭后仍在等待的那个方向会拿到 net/http2 的未导出错误（"http2: response body closed"
// 等）。它们是未导出变量，errors.Is 匹配不到任何 sentinel，上层 route.ConnectionManager 的
// E.IsClosedOrCanceled(只认 io.EOF/net.ErrClosed/EPIPE/ECONNRESET 等 8 个)判不出来，于是把
// 每一次正常的连接收尾都记成 ERROR "connection download closed: ..."，日志被刷屏。
func normalizeClosedError(err error) error {
	if err == nil || E.IsClosedOrCanceled(err) {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, "response body closed") || strings.Contains(msg, "http2: stream closed") {
		return net.ErrClosed
	}
	return err
}

type streamOneConn struct {
	reader     io.ReadCloser
	writer     io.WriteCloser
	remoteAddr net.Addr
	localAddr  net.Addr
	readReady  chan struct{}
	readErr    error
	once       sync.Once
}

func (c *streamOneConn) setReader(r io.ReadCloser) {
	c.reader = r
	c.once.Do(func() {
		if c.readReady != nil {
			close(c.readReady)
		}
	})
}

func (c *streamOneConn) setError(err error) {
	c.readErr = err
	c.once.Do(func() {
		if c.readReady != nil {
			close(c.readReady)
		}
	})
}

func (c *streamOneConn) Read(b []byte) (int, error) {
	if c.reader == nil {
		if c.readReady != nil {
			<-c.readReady
		}
		if c.readErr != nil {
			return 0, c.readErr
		}
		if c.reader == nil {
			return 0, io.ErrClosedPipe
		}
	}
	n, err := c.reader.Read(b)
	return n, normalizeClosedError(err)
}

func (c *streamOneConn) Write(b []byte) (int, error) {
	return c.writer.Write(b)
}

func (c *streamOneConn) Close() error {
	var errs []error
	if c.writer != nil {
		if err := c.writer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.reader != nil {
		if err := c.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

func (c *streamOneConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *streamOneConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *streamOneConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamOneConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamOneConn) SetWriteDeadline(t time.Time) error { return nil }

// streamOneConnH2 stream-one 模式连接 (使用 metacubex/http)
// 与 mihomo 实现保持一致
type streamOneConnH2 struct {
	net.Conn
	reader     io.ReadCloser
	pipeWriter *io.PipeWriter
	remoteAddr net.Addr
	localAddr  net.Addr
	closed     bool
	closeMu    sync.Mutex
}

func (c *streamOneConnH2) Read(b []byte) (int, error) {
	if c.reader == nil {
		return 0, io.EOF
	}
	return c.reader.Read(b)
}

func (c *streamOneConnH2) Write(b []byte) (int, error) {
	if c.pipeWriter != nil {
		return c.pipeWriter.Write(b)
	}
	return 0, io.ErrClosedPipe
}

func (c *streamOneConnH2) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	var errs []error
	if c.pipeWriter != nil {
		if err := c.pipeWriter.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.reader != nil {
		if err := c.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Conn != nil {
		if err := c.Conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

func (c *streamOneConnH2) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	if c.Conn != nil {
		return c.Conn.RemoteAddr()
	}
	return nil
}

func (c *streamOneConnH2) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	if c.Conn != nil {
		return c.Conn.LocalAddr()
	}
	return nil
}

func (c *streamOneConnH2) SetDeadline(t time.Time) error {
	if c.Conn != nil {
		return c.Conn.SetDeadline(t)
	}
	return nil
}

func (c *streamOneConnH2) SetReadDeadline(t time.Time) error {
	if c.Conn != nil {
		return c.Conn.SetReadDeadline(t)
	}
	return nil
}

func (c *streamOneConnH2) SetWriteDeadline(t time.Time) error {
	if c.Conn != nil {
		return c.Conn.SetWriteDeadline(t)
	}
	return nil
}

// 🔥 P-Box 修复(数据损坏): 此处原先实现了 Upstream() + ReaderReplaceable()==true。
// sing 的 bufio 拷贝在握手完成后会调 refreshUnwrap() 沿这条链一路解包，最终拿到的是
// 底层 TLS 连接 —— 之后读到的是【未经 HTTP/2 解帧】的原始字节，直接当成载荷用。
// xhttp 上本来就跑不了 vision（真正的 vision 走 TCP+TLS 直连），这两个方法没有存在的
// 理由，保留它们只会让中继场景（入站为 VMess/VLESS/Trojan 服务端连接）静默读到 h2 帧头。

// splitConn 分离式连接 (stream-up 模式)
type splitConn struct {
	reader     io.ReadCloser
	writer     io.WriteCloser
	remoteAddr net.Addr
	localAddr  net.Addr
}

func (c *splitConn) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	return n, normalizeClosedError(err)
}

func (c *splitConn) Write(b []byte) (int, error) { return c.writer.Write(b) }

func (c *splitConn) Close() error {
	var errs []error
	if err := c.writer.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := c.reader.Close(); err != nil {
		errs = append(errs, err)
	}
	return E.Errors(errs...)
}

func (c *splitConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *splitConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *splitConn) SetDeadline(t time.Time) error      { return nil }
func (c *splitConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *splitConn) SetWriteDeadline(t time.Time) error { return nil }

// packetUpConn packet-up 模式连接
type packetUpConn struct {
	reader      io.ReadCloser
	uploadPipe  *io.PipeWriter
	remoteAddr  net.Addr
	localAddr   net.Addr
	client      *Client
	requestURL  url.URL
	ctx         context.Context
	seq         atomic.Int64
	closedWrite chan struct{}
	closed      atomic.Bool
}

func (c *packetUpConn) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	return n, normalizeClosedError(err)
}

func (c *packetUpConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	return c.uploadPipe.Write(b)
}

func (c *packetUpConn) uploadLoop(pipeReader *io.PipeReader) {
	defer pipeReader.Close()

	maxPostBytes := int64(1000000) // 默认 1MB
	minInterval := int64(30)       // 默认 30ms

	if c.client.options.Extra != nil {
		if c.client.options.Extra.ScMaxEachPostBytes != nil {
			maxPostBytes = int64(randRange(
				int(c.client.options.Extra.ScMaxEachPostBytes.From),
				int(c.client.options.Extra.ScMaxEachPostBytes.To),
			))
		}
		if c.client.options.Extra.ScMinPostsIntervalMs != nil {
			minInterval = int64(randRange(
				int(c.client.options.Extra.ScMinPostsIntervalMs.From),
				int(c.client.options.Extra.ScMinPostsIntervalMs.To),
			))
		}
	}

	buffer := buf.NewSize(int(maxPostBytes))
	defer buffer.Release()

	var lastWrite time.Time

	for {
		buffer.Reset()

		// 读取数据
		n, err := buffer.ReadOnceFrom(pipeReader)
		if err != nil {
			if err != io.EOF && err != io.ErrClosedPipe {
				// 记录错误但继续
			}
			break
		}
		if n == 0 {
			continue
		}

		// 等待最小间隔
		if minInterval > 0 {
			elapsed := time.Since(lastWrite)
			if wait := time.Duration(minInterval)*time.Millisecond - elapsed; wait > 0 {
				time.Sleep(wait)
			}
		}

		// 发送 POST 请求
		// 与 xray-core 保持一致：URL 格式为 /path/sessionID/seq
		seq := c.seq.Add(1) - 1
		postURL := c.requestURL
		postURL.Path = postURL.Path + "/" + strconv.FormatInt(seq, 10)

		data := buffer.Bytes()
		// 使用 WithoutCancel 防止上下文取消影响长连接
		req, err := http.NewRequestWithContext(context.WithoutCancel(c.ctx), http.MethodPost, postURL.String(), bytes.NewReader(data))
		if err != nil {
			break
		}

		req.Host = c.client.host
		req.Header = c.client.headers.Clone()
		req.ContentLength = int64(len(data))
		c.client.addPaddingHeader(req)

		resp, err := c.client.httpClient.Do(req)
		if err != nil {
			break
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			break
		}

		lastWrite = time.Now()
	}

	close(c.closedWrite)
}

func (c *packetUpConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	var errs []error
	if err := c.uploadPipe.Close(); err != nil {
		errs = append(errs, err)
	}
	<-c.closedWrite // 等待上传协程结束
	if err := c.reader.Close(); err != nil {
		errs = append(errs, err)
	}
	return E.Errors(errs...)
}

func (c *packetUpConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *packetUpConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *packetUpConn) SetDeadline(t time.Time) error      { return nil }
func (c *packetUpConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *packetUpConn) SetWriteDeadline(t time.Time) error { return nil }

// ========== Xmux 管理器 ==========

// XmuxManager 管理 XHTTP 多路复用
type XmuxManager struct {
	config      *option.XmuxConfig
	newConnFunc func() *http.Client
	clients     []*XmuxClient
	access      sync.Mutex
}

// XmuxClient 单个 Xmux 客户端
type XmuxClient struct {
	Client       *http.Client
	OpenUsage    atomic.Int32
	LeftRequests atomic.Int32
	UnreusableAt time.Time
}

// NewXmuxManager 创建 Xmux 管理器
func NewXmuxManager(config *option.XmuxConfig, newConnFunc func() *http.Client) *XmuxManager {
	return &XmuxManager{
		config:      config,
		newConnFunc: newConnFunc,
		clients:     make([]*XmuxClient, 0),
	}
}

// GetClient 获取可用的客户端
func (m *XmuxManager) GetClient() *XmuxClient {
	m.access.Lock()
	defer m.access.Unlock()

	// 清理过期客户端
	now := time.Now()
	validClients := make([]*XmuxClient, 0, len(m.clients))
	for _, client := range m.clients {
		if client.LeftRequests.Load() > 0 &&
			(client.UnreusableAt.IsZero() || now.Before(client.UnreusableAt)) {
			validClients = append(validClients, client)
		}
	}
	m.clients = validClients

	// 检查是否需要新建
	maxConns := int32(0)
	if m.config.MaxConnections != nil {
		maxConns = randRange32(m.config.MaxConnections.From, m.config.MaxConnections.To)
	}

	if len(m.clients) == 0 || (maxConns > 0 && int32(len(m.clients)) < maxConns) {
		return m.newClient()
	}

	// 检查并发限制
	maxConcurrency := int32(0)
	if m.config.MaxConcurrency != nil {
		maxConcurrency = randRange32(m.config.MaxConcurrency.From, m.config.MaxConcurrency.To)
	}

	var available []*XmuxClient
	for _, client := range m.clients {
		if maxConcurrency == 0 || client.OpenUsage.Load() < maxConcurrency {
			available = append(available, client)
		}
	}

	if len(available) == 0 {
		return m.newClient()
	}

	// 随机选择
	idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(available))))
	return available[idx.Int64()]
}

func (m *XmuxManager) newClient() *XmuxClient {
	client := &XmuxClient{
		Client: m.newConnFunc(),
	}

	// 设置请求次数限制
	if m.config.HMaxRequestTimes != nil {
		client.LeftRequests.Store(randRange32(m.config.HMaxRequestTimes.From, m.config.HMaxRequestTimes.To))
	} else {
		client.LeftRequests.Store(1<<31 - 1)
	}

	// 设置过期时间
	if m.config.HMaxReusableSecs != nil {
		secs := randRange32(m.config.HMaxReusableSecs.From, m.config.HMaxReusableSecs.To)
		client.UnreusableAt = time.Now().Add(time.Duration(secs) * time.Second)
	}

	m.clients = append(m.clients, client)
	return client
}

// ========== 工具函数 ==========

func randRange(from, to int) int {
	if from >= to {
		return from
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(to-from+1)))
	return from + int(n.Int64())
}

func randRange32(from, to int32) int32 {
	if from >= to {
		return from
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(to-from+1)))
	return from + int32(n.Int64())
}
