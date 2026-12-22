package inbound

import (
	"context"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ adapter.InboundManager = (*Manager)(nil)

type Manager struct {
	change       sync.Mutex
	scope        *adapter.Scope
	registry     adapter.InboundRegistry
	endpoint     adapter.EndpointManager
	access       sync.Mutex
	inbounds     []adapter.Inbound
	inboundByTag map[string]adapter.Inbound
}

func NewManager(registry adapter.InboundRegistry, endpoint adapter.EndpointManager) *Manager {
	return &Manager{
		registry:     registry,
		endpoint:     endpoint,
		inboundByTag: make(map[string]adapter.Inbound),
	}
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.change.Lock()
	defer m.change.Unlock()
	m.scope = scope
	m.access.Lock()
	inbounds := m.inbounds
	m.access.Unlock()
	for _, inbound := range inbounds {
		name := "inbound/" + inbound.Type() + "[" + inbound.Tag() + "]"
		err := scope.Start(name, inbound, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) Inbounds() []adapter.Inbound {
	m.access.Lock()
	defer m.access.Unlock()
	return slices.Clone(m.inbounds)
}

func (m *Manager) Get(tag string) (adapter.Inbound, bool) {
	m.access.Lock()
	inbound, found := m.inboundByTag[tag]
	m.access.Unlock()
	if found {
		return inbound, true
	}
	return m.endpoint.Get(tag)
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error {
	m.change.Lock()
	defer m.change.Unlock()
	inbound, err := m.registry.Create(ctx, router, logger, tag, outboundType, options)
	if err != nil {
		return err
	}
	m.access.Lock()
	_, loaded := m.inboundByTag[tag]
	m.access.Unlock()
	if loaded {
		return E.New("duplicate inbound tag: ", tag)
	}
	if m.scope != nil {
		if lifecycle, ok := any(inbound).(adapter.Lifecycle); ok {
			for _, stage := range adapter.ListStartStages {
				if err := m.scope.Start("inbound/"+inbound.Type()+"["+tag+"]", lifecycle, stage); err != nil {
					return E.Errors(err, m.scope.Remove(lifecycle))
				}
			}
		}
	}
	m.access.Lock()
	defer m.access.Unlock()
	m.inbounds = append(m.inbounds, inbound)
	m.inboundByTag[tag] = inbound
	return nil
}

func (m *Manager) Remove(tag string) error {
	m.change.Lock()
	defer m.change.Unlock()
	item, found := m.inboundByTag[tag]
	if !found {
		return E.New("unknown inbound tag: ", tag)
	}

	m.access.Lock()
	delete(m.inboundByTag, tag)
	m.inbounds = slices.DeleteFunc(m.inbounds, func(o adapter.Inbound) bool { return o == item })

	m.access.Unlock()
	if lifecycle, ok := any(item).(adapter.Lifecycle); ok && m.scope != nil {
		return m.scope.Remove(lifecycle)
	}
	return nil
}
