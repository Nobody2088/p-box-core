package sip003

import (
	"context"
	"net"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ Plugin = (*ShadowTLSPlugin)(nil)

func init() {
	RegisterPlugin("shadow-tls", newShadowTLS)
}

type ShadowTLSPlugin struct {
	dialer     N.Dialer
	serverAddr M.Socksaddr
	client     *shadowtls.Client
}

func newShadowTLS(ctx context.Context, pluginOpts Args, router adapter.Router, dialer N.Dialer, serverAddr M.Socksaddr) (Plugin, error) {
	plugin := &ShadowTLSPlugin{
		dialer:     dialer,
		serverAddr: serverAddr,
	}

	// 解析版本，默认 v3
	version := 3
	if versionStr, loaded := pluginOpts.Get("version"); loaded {
		if v, err := strconv.Atoi(versionStr); err == nil && v >= 1 && v <= 3 {
			version = v
		}
	}

	// 获取密码
	password, _ := pluginOpts.Get("password")

	// 获取 SNI/Host
	host := serverAddr.AddrString()
	if h, loaded := pluginOpts.Get("host"); loaded {
		host = h
	}

	// 构建 TLS 配置
	tlsOptions := option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: host,
	}

	// 指纹
	if fp, loaded := pluginOpts.Get("fingerprint"); loaded {
		tlsOptions.UTLS = &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fp,
		}
	}

	// 版本限制
	if version == 1 {
		tlsOptions.MinVersion = "1.2"
		tlsOptions.MaxVersion = "1.2"
	}

	tlsConfig, err := tls.NewClient(ctx, logger.NOP(), host, tlsOptions)
	if err != nil {
		return nil, err
	}

	var tlsHandshakeFunc shadowtls.TLSHandshakeFunc
	switch version {
	case 1, 2:
		tlsHandshakeFunc = func(ctx context.Context, conn net.Conn, _ shadowtls.TLSSessionIDGeneratorFunc) error {
			return common.Error(tls.ClientHandshake(ctx, conn, tlsConfig))
		}
	case 3:
		if idConfig, loaded := tlsConfig.(tls.WithSessionIDGenerator); loaded {
			tlsHandshakeFunc = func(ctx context.Context, conn net.Conn, sessionIDGenerator shadowtls.TLSSessionIDGeneratorFunc) error {
				idConfig.SetSessionIDGenerator(sessionIDGenerator)
				return common.Error(tls.ClientHandshake(ctx, conn, tlsConfig))
			}
		} else {
			stdTLSConfig, err := tlsConfig.STDConfig()
			if err != nil {
				return nil, err
			}
			tlsHandshakeFunc = shadowtls.DefaultTLSHandshakeFunc(password, stdTLSConfig)
		}
	}

	client, err := shadowtls.NewClient(shadowtls.ClientConfig{
		Version:      version,
		Password:     password,
		Server:       serverAddr,
		Dialer:       dialer,
		TLSHandshake: tlsHandshakeFunc,
	})
	if err != nil {
		return nil, err
	}

	plugin.client = client
	return plugin, nil
}

func (p *ShadowTLSPlugin) DialContext(ctx context.Context) (net.Conn, error) {
	return p.client.DialContext(ctx)
}
