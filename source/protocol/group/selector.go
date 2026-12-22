package group

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterSelector(registry *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](registry, C.TypeSelector, NewSelector)
}

var (
	_ adapter.OutboundGroup = (*Selector)(nil)
	_ adapter.Referrer      = (*Selector)(nil)
	_ adapter.DynamicGroup  = (*Selector)(nil)
)

type Selector struct {
	outbound.Adapter
	access                       sync.Mutex // 🔥 P-Box: 保护 AddMember/RemoveMember 并发安全
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       logger.ContextLogger
	tags                         []string
	defaultTag                   string
	outbounds                    map[string]adapter.Outbound
	selected                     common.TypedValue[adapter.Outbound]
	history                      *urltest.HistoryStorage
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
}

func NewSelector(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SelectorOutboundOptions) (adapter.Outbound, error) {
	outbound := &Selector{
		Adapter:                      outbound.NewAdapter(C.TypeSelector, tag, nil, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		defaultTag:                   options.Default,
		outbounds:                    make(map[string]adapter.Outbound),
		history:                      service.PtrFromContext[urltest.HistoryStorage](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *Selector) Network() []string {
	selected := s.selected.Load()
	if selected == nil {
		return []string{N.NetworkTCP, N.NetworkUDP}
	}
	return selected.Network()
}

func (s *Selector) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.outbounds[tag] = detour
	}

	if s.Tag() != "" {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			selected := cacheFile.LoadSelected(s.Tag())
			if selected != "" {
				detour, loaded := s.outbounds[selected]
				if loaded {
					s.selected.Store(detour)
					return nil
				}
			}
		}
	}

	if s.defaultTag != "" {
		detour, loaded := s.outbounds[s.defaultTag]
		if !loaded {
			return E.New("default outbound not found: ", s.defaultTag)
		}
		s.selected.Store(detour)
		return nil
	}

	s.selected.Store(s.outbounds[s.tags[0]])
	return nil
}

func (s *Selector) All() []string {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]string(nil), s.tags...)
}

func (s *Selector) Selected(network string) adapter.Outbound {
	return s.selected.Load()
}

func (s *Selector) AttachConnection(closer io.Closer) func() {
	return s.interruptGroup.Add(closer, true)
}

func (s *Selector) References() ([]string, []string) {
	selected := s.selected.Load()
	if selected == nil {
		return s.All()[:1], nil
	}
	return []string{selected.Tag()}, nil
}

func (s *Selector) SelectOutbound(tag string) bool {
	s.access.Lock()
	defer s.access.Unlock()
	detour, loaded := s.outbounds[tag]
	if !loaded {
		return false
	}
	if s.selected.Swap(detour) == detour {
		return true
	}
	if s.Tag() != "" {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			err := cacheFile.StoreSelected(s.Tag(), tag)
			if err != nil {
				s.logger.Error("store selected: ", err)
			}
		}
	}
	s.interruptGroup.Interrupt(s.interruptExternalConnections)
	if s.history != nil {
		s.history.NotifyUpdated()
	}
	return true
}

func (s *Selector) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := s.selected.Load().DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return s.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

func (s *Selector) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := s.selected.Load().ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return s.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

// ==================== 🔥 P-Box: DynamicGroup 接口实现 ====================

// AddMember 动态添加成员节点
func (s *Selector) AddMember(tag string) error {
	s.access.Lock()
	defer s.access.Unlock()

	for _, t := range s.tags {
		if t == tag {
			return E.New("member already exists: ", tag)
		}
	}
	detour, loaded := s.outbound.Outbound(tag)
	if !loaded {
		return E.New("outbound not found: ", tag)
	}

	s.tags = append(s.tags, tag)
	s.outbounds[tag] = detour

	s.logger.Info("member added: ", tag, " (total: ", len(s.outbounds), ")")
	return nil
}

// RemoveMember 动态移除成员节点
func (s *Selector) RemoveMember(tag string) error {
	s.access.Lock()
	defer s.access.Unlock()

	targetIdx := -1
	for i, t := range s.tags {
		if t == tag {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return E.New("member not found: ", tag)
	}
	if len(s.tags) <= 1 {
		return E.New("cannot remove last member")
	}

	// 如果删除的是当前选中的节点，切换到下一个可用节点
	selected := s.selected.Load()
	if selected != nil && selected.Tag() == tag {
		for _, t := range s.tags {
			if t != tag {
				if ob, ok := s.outbounds[t]; ok {
					s.selected.Store(ob)
					if s.Tag() != "" {
						if cache := service.FromContext[adapter.CacheFile](s.ctx); cache != nil {
							if err := cache.StoreSelected(s.Tag(), t); err != nil {
								s.logger.Error("store selected: ", err)
							}
						}
					}
					break
				}
			}
		}
		s.interruptGroup.Interrupt(s.interruptExternalConnections)
	}

	s.tags = append(s.tags[:targetIdx], s.tags[targetIdx+1:]...)
	delete(s.outbounds, tag)

	s.logger.Info("member removed: ", tag, " (total: ", len(s.outbounds), ")")
	return nil
}

func RealTag(detour adapter.Outbound, network string) string {
	for {
		group, isGroup := detour.(adapter.OutboundGroup)
		if !isGroup {
			return detour.Tag()
		}
		detour = group.Selected(network)
		if detour == nil {
			return ""
		}
	}
}
