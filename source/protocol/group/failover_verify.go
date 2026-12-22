package group

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	M "github.com/sagernet/sing/common/metadata"
)

// The connection manager calls onClose on dial failure as well as stream close.
// Count a failed dial only once. Lazy handshakes are not activity until confirmed.
type routeTracker struct{ connected atomic.Bool }
type routeTrackerKey struct{}

func failureClass(err error) string {
	if err == nil {
		return "ok"
	}
	if !shouldCountFailure(err) {
		return "canceled"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	for _, v := range []string{"refused", "timeout", "unreachable", "reset", "tls", "eof", "handshake", "dns"} {
		if strings.Contains(msg, v) {
			return v
		}
	}
	return "transport"
}

func (f *Failover) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return dialRoute(f, ctx, network, func(c context.Context, o adapter.Outbound) (net.Conn, error) {
		return o.DialContext(c, network, destination)
	}, func(conn net.Conn) net.Conn {
		return f.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	})
}
func (f *Failover) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return dialRoute(f, ctx, "packet", func(c context.Context, o adapter.Outbound) (net.PacketConn, error) {
		return o.ListenPacket(c, destination)
	}, func(conn net.PacketConn) net.PacketConn {
		return f.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	})
}

// Each attempt inherits the parent; its own timer never shortens a subsequent attempt.
// Successful lazy streams retain the caller's lifetime. A speculative alternate is not
// part of the old node's interrupt group: committing the switch must not kill it.
func dialRoute[T io.Closer](f *Failover, ctx context.Context, network string, dial func(context.Context, adapter.Outbound) (T, error), wrap func(T) T) (T, error) {
	var zero T
	f.access.Lock()
	idx := int(f.selected.Load())
	if f.closing || idx < 0 || idx >= len(f.outbounds) {
		f.access.Unlock()
		return zero, errors.New("no available outbound")
	}
	epoch := f.epoch
	node := f.outbounds[idx]
	f.access.Unlock()
	var candidates []int
	var first error
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if f.ctx.Err() != nil {
			return zero, f.ctx.Err()
		}
		start := time.Now()
		c, stop := f.withConnectTimeout(ctx)
		conn, err := dial(c, node)
		stop()
		if ctx.Err() != nil || f.ctx.Err() != nil || c.Err() != nil {
			if err == nil {
				conn.Close()
			}
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			if f.ctx.Err() != nil {
				return zero, f.ctx.Err()
			}
			err = context.DeadlineExceeded
		}
		f.access.Lock()
		if f.epoch != epoch || f.closing || ctx.Err() != nil {
			f.access.Unlock()
			if err == nil {
				conn.Close()
			}
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			if err == nil {
				err = errors.New("failover route changed")
			}
			return zero, err
		}
		if err == nil {
			if tracked, _ := ctx.Value(routeTrackerKey{}).(*routeTracker); tracked != nil {
				if attempt == 0 {
					tracked.connected.Store(true)
				}
			} else {
				f.consecutiveFailures[idx].Store(0)
				f.markActiveLocked(idx)
			}
			if attempt == 0 {
				if f.outage {
					f.verifyLocked(idx, "outage_recovery")
				}
				conn = wrap(conn)
			} else {
				f.verifyLocked(int(f.selected.Load()), network+"_"+failureClass(first))
				f.logger.Info("temporary alternate idx=", idx, " network=", network, " elapsed=", time.Since(start))
			}
			f.access.Unlock()
			return conn, nil
		}
		if !shouldCountFailure(err) {
			f.access.Unlock()
			return zero, err
		}
		if attempt == 0 {
			first = err
			if f.recentlyActiveLocked(idx) {
				f.access.Unlock()
				return zero, err
			}
		}
		n := f.consecutiveFailures[idx].Add(1)
		f.logger.Warn("dial idx=", idx, " network=", network, " attempt=", attempt+1, " reason=", failureClass(err), " elapsed=", time.Since(start), " failures=", n, "/", f.maxFailures)
		if attempt == 0 {
			if int(n) < f.maxFailures {
				f.access.Unlock()
				return zero, err
			}
			candidates = f.candidatesLocked(idx)
		}
		if attempt >= len(candidates) {
			if ctx.Err() == nil {
				f.verifyLocked(int(f.selected.Load()), network+"_"+failureClass(first))
			}
			f.access.Unlock()
			return zero, first
		}
		idx = candidates[attempt]
		node = f.outbounds[idx]
		f.access.Unlock()
	}
}

// A successful connection to the proxy server alone does not establish reachability.
// Probe a complete HTTP exchange through each outbound. Alternate independent sites
// so an unavailable health target cannot by itself trigger group recovery.
func (f *Failover) probeURL(alternate bool) string {
	link := f.recoveryURL
	if link == "" {
		link = f.healthURL
	}
	if link == "" {
		link = "https://1.1.1.1/"
	}
	if alternate {
		u, _ := url.Parse(link)
		if u == nil || !strings.EqualFold(u.Hostname(), "www.gstatic.com") {
			return "https://www.gstatic.com/generate_204"
		}
		return "https://1.1.1.1/"
	}
	return link
}

func (f *Failover) probe(node adapter.Outbound, alternate bool) error {
	if f.ctx.Err() != nil {
		return f.ctx.Err()
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	_, err := urltest.URLTest(ctx, f.probeURL(alternate), node)
	return err
}

func (f *Failover) probeHealthy(node adapter.Outbound) bool {
	return node != nil && (f.probe(node, false) == nil || f.probe(node, true) == nil) && f.ctx.Err() == nil
}

type failureReport struct {
	EventID string
	Reason  string
	Nodes   []string
	Counts  map[string]int
	Probes  map[string][]string
}

// Caller holds access. Only one verification wave may be active. Snapshot membership
// and selection under the same lock and reject stale results after any transition.
func (f *Failover) verifyLocked(idx int, reason string) {
	if f.closing || idx < 0 || idx >= len(f.outbounds) || idx != int(f.selected.Load()) || !f.confirming.CompareAndSwap(false, true) {
		return
	}
	epoch := f.epoch
	nodes := append([]adapter.Outbound(nil), f.outbounds...)
	start := time.Now()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		defer f.confirming.Store(false)
		results := make([][]string, len(nodes))
		healthy := make([]bool, len(nodes))
		var wg sync.WaitGroup
		slots := make(chan struct{}, 8)
		for i, node := range nodes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case slots <- struct{}{}:
				case <-f.ctx.Done():
					return
				}
				defer func() { <-slots }()
				for attempt := 0; attempt < 3; attempt++ {
					if attempt > 0 {
						select {
						case <-time.After(f.verifyGap):
						case <-f.ctx.Done():
							return
						}
					}
					t := time.Now()
					err := f.probe(node, attempt == 1)
					if f.ctx.Err() != nil {
						return
					}
					class := failureClass(err)
					results[i] = append(results[i], class)
					f.logger.Info("verify idx=", i, " probe=", attempt+1, " reason=", class, " elapsed=", time.Since(t))
					if err == nil {
						healthy[i] = true
						return
					}
				}
			}()
		}
		wg.Wait()
		f.access.Lock()
		defer f.access.Unlock()
		if f.closing || f.ctx.Err() != nil || f.epoch != epoch || idx != int(f.selected.Load()) {
			return
		}
		if healthy[idx] {
			f.consecutiveFailures[idx].Store(0)
			f.healthFailures[idx].Store(0)
			f.markActiveLocked(idx)
			f.outage = false
			f.logger.Info("verified current idx=", idx, " reason=", reason, " likely target or transient failure; unchanged")
			return
		}
		// Prefer an eligible healthy alternate; lift a penalty only as a last resort.
		for pass := 0; pass < 2; pass++ {
			for k := 1; k < len(nodes); k++ {
				i := (idx + k) % len(nodes)
				if !healthy[i] || pass == 0 && f.inRecoveryPenaltyLocked(i) {
					continue
				}
				f.outage = false
				f.penaltyUntilNano[i].Store(0)
				f.commitSwitchLocked(idx, i)
				return
			}
		}
		for i := range nodes {
			if i != idx && f.lastActiveNano[i].Load() > start.UnixNano() {
				return
			}
		}
		if f.outage {
			return
		}
		f.outage = true
		report := failureReport{EventID: strconv.FormatInt(time.Now().UnixNano(), 36), Reason: reason, Nodes: append([]string(nil), f.tags...), Counts: map[string]int{}, Probes: map[string][]string{}}
		for i, tag := range report.Nodes {
			report.Counts[tag] = int(max(f.consecutiveFailures[i].Load(), f.healthFailures[i].Load()))
			report.Probes[tag] = results[i]
			f.logger.Error("outage id=", report.EventID, " idx=", i, " trigger=", reason, " failures=", report.Counts[tag], " probes=", strings.Join(results[i], ","))
		}
		f.allNodesFailedLocked(report)
	}()
}
