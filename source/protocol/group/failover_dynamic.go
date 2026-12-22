package group

// 🔥 P-Box: Failover 动态管理 (通知 + 成员增删 + 状态查询)
// 从 failover.go 拆分，保持单文件 ≤600 行

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

type failoverPlatformNotifier interface {
	OnNodeSwitched(fromNode string, toNode string)
	OnAllNodesFailed()
}

// 🔥 P-Box: notifyNodeSwitch 通知节点切换（iOS 回调 + HTTP Webhook + EventBus）
// reason: 切换原因（如 "failover"）；failures: fromNode 触发切换时的连续失败次数（供后端按阈值判定）。
func (f *Failover) notifyNodeSwitch(fromNode, toNode, reason string, failures int) {
	// iOS 平台回调
	platformInterface := service.FromContext[adapter.PlatformInterface](f.ctx)
	if platformNotifier, ok := platformInterface.(failoverPlatformNotifier); ok {
		platformNotifier.OnNodeSwitched(fromNode, toNode)
	}

	// 🔥 P-Box(P0 iOS 后台通知): OnNodeSwitched 未在 libbox PlatformInterface 暴露，
	//   iOS 端(gomobile 绑定)收不到；改走通用 SendNotification 桥(已绑定 send(_:))，
	//   使 iOS 扩展进程在后台切换时也能发本地通知。platformInterface 为 nil(如 Linux 服务端)时跳过，零回归。
	if platformInterface != nil {
		fromDesc := fromNode
		if fromDesc == "" {
			fromDesc = "原节点"
		}
		_ = platformInterface.SendNotification(&adapter.Notification{
			Identifier: "node_switch",
			TypeName:   "NodeSwitch",
			Title:      "节点已切换",
			Body:       fmt.Sprintf("节点 %s 不可用，已切换到 %s", fromDesc, toNode),
		})
	}

	// 🔥 EventBus / Webhook 载荷。字段与 P-Box 后端 NodeSwitchPayload 契约对齐：
	//   event=node_switch、group_tag、reason、failures 缺一都会让后端解析为空/0（此前的 bug）。
	//   同时保留 node_switched/group 旧字段，兼容仍在读旧字段的历史消费方。
	eventData := map[string]interface{}{
		"event": "node_switch", "event_id": fmt.Sprintf("%x", time.Now().UnixNano()),
		"event_legacy": "node_switched",
		"from_node":    fromNode,
		"to_node":      toNode,
		"reason":       reason,
		"failures":     failures,
		"group_tag":    f.Tag(),
		"group":        f.Tag(),
		"timestamp":    time.Now().Format(time.RFC3339),
	}

	// 🔥 HTTP Webhook 通知（Linux / P-Box 后端）
	if f.nodeSwitchWebhook != "" {
		go func() {
			if err := f.postWebhook(f.nodeSwitchWebhook, eventData); err != nil {
				f.logger.Warn("webhook notify failed: ", failureClass(err))
				return
			}
			f.logger.Info("🔔 webhook notified: ", fromNode, " -> ", toNode)
		}()
	}
}

// postWebhook 向 P-Box 后端投递事件。
// 🔥 P-Box 修复(自愈链 401): 后端内部回调已改为独立共享 secret 鉴权，必须带
// X-PBox-Internal-Token；非 2xx 也按失败上报，否则被 401 拒掉时日志里只会看到"已通知"。
func (f *Failover) postWebhook(url string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if f.webhookToken != "" {
		req.Header.Set("X-PBox-Internal-Token", f.webhookToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return E.New("webhook returned HTTP ", resp.StatusCode)
	}
	return nil
}

// 🔥 P-Box: notifyAllNodesFailed 通知所有节点都失败了
func (f *Failover) notifyAllNodesFailed(report failureReport) {
	// iOS 平台回调
	platformInterface := service.FromContext[adapter.PlatformInterface](f.ctx)
	if platformNotifier, ok := platformInterface.(failoverPlatformNotifier); ok {
		platformNotifier.OnAllNodesFailed()
	}

	// 🔥 P-Box(P0 iOS 后台通知): 同 notifyNodeSwitch，走通用 SendNotification 桥；nil 时跳过(零回归)。
	if platformInterface != nil {
		_ = platformInterface.SendNotification(&adapter.Notification{
			Identifier: "all_nodes_failed",
			TypeName:   "AllNodesFailed",
			Title:      "所有节点不可用",
			Body:       "全部备用节点均已失败，请检查网络或更换订阅",
		})
	}

	// 🔥 HTTP Webhook 通知
	if f.allNodesFailedWebhook != "" {
		// 🔥 P-Box 修复(契约): 后端 AllNodesFailedPayload 读的是 group_tag 与 nodes；
		// 此前只发 group，后端拿到空 nodes —— CF 模式判"未识别到 CF 节点"、off 模式零刷新。
		payload := map[string]any{
			"event":     "all_nodes_failed",
			"group_tag": f.Tag(),
			"group":     f.Tag(),
			"nodes":     report.Nodes,
			"event_id":  report.EventID, "reason": report.Reason, "failure_counts": report.Counts, "probes": report.Probes,
			"timestamp": time.Now().Format(time.RFC3339),
		}
		go func() {
			if err := f.postWebhook(f.allNodesFailedWebhook, payload); err != nil {
				f.logger.Warn("all_nodes_failed webhook notify failed: ", failureClass(err))
				return
			}
			f.logger.Info("🔔 all_nodes_failed webhook notified for group: ", f.Tag())
		}()
	}
}

// ==================== 🔥 P-Box: DynamicGroup 接口实现 ====================

// AddMember 动态添加成员节点
func (f *Failover) AddMember(tag string) error {
	detour, loaded := f.outboundManager.Outbound(tag)
	if !loaded {
		return E.New("outbound not found: ", tag)
	}

	f.access.Lock()
	defer f.access.Unlock()

	// 🔥 P-Box 修复: 在锁内检查重复，防止并发 AddMember 竞态
	for _, t := range f.tags {
		if t == tag {
			return E.New("member already exists: ", tag)
		}
	}

	f.epoch++
	f.outage = false
	f.tags = append(f.tags, tag)
	f.outbounds = append(f.outbounds, detour)
	f.consecutiveFailures = append(f.consecutiveFailures, atomic.Int32{})
	f.healthFailures = append(f.healthFailures, atomic.Int32{})
	f.lastActiveNano = append(f.lastActiveNano, atomic.Int64{})
	f.penaltyUntilNano = append(f.penaltyUntilNano, atomic.Int64{})

	f.logger.Info("member added: ", tag, " (total: ", len(f.outbounds), ")")
	return nil
}

// RemoveMember 动态移除成员节点
func (f *Failover) RemoveMember(tag string) error {
	f.access.Lock()
	defer f.access.Unlock()

	targetIdx := -1
	for i, t := range f.tags {
		if t == tag {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return E.New("member not found: ", tag)
	}
	if len(f.outbounds) <= 1 {
		return E.New("cannot remove last member")
	}

	// 如果删除的是当前选中的节点，切换到下一个
	f.epoch++
	f.outage = false
	currentIdx := int(f.selected.Load())
	if currentIdx == targetIdx {
		// 先切换再删除
		f.selected.Store(0)
		f.interruptGroup.Interrupt(f.interruptExternalConnections)
	} else if currentIdx > targetIdx {
		// 调整索引
		f.selected.Store(int32(currentIdx - 1))
	}

	f.tags = append(f.tags[:targetIdx], f.tags[targetIdx+1:]...)
	f.outbounds = append(f.outbounds[:targetIdx], f.outbounds[targetIdx+1:]...)
	f.consecutiveFailures = append(f.consecutiveFailures[:targetIdx], f.consecutiveFailures[targetIdx+1:]...)
	if targetIdx < len(f.healthFailures) {
		f.healthFailures = append(f.healthFailures[:targetIdx], f.healthFailures[targetIdx+1:]...)
	}
	if targetIdx < len(f.lastActiveNano) {
		f.lastActiveNano = append(f.lastActiveNano[:targetIdx], f.lastActiveNano[targetIdx+1:]...)
	}
	if targetIdx < len(f.penaltyUntilNano) {
		f.penaltyUntilNano = append(f.penaltyUntilNano[:targetIdx], f.penaltyUntilNano[targetIdx+1:]...)
	}

	f.logger.Info("member removed: ", tag, " (total: ", len(f.outbounds), ")")
	return nil
}

// Status 返回 Failover 详细状态
func (f *Failover) Status() map[string]interface{} {
	f.access.Lock()
	defer f.access.Unlock()

	currentIdx := int(f.selected.Load())
	members := make([]map[string]interface{}, 0, len(f.outbounds))
	for i, ob := range f.outbounds {
		var failures int32
		if i < len(f.consecutiveFailures) {
			failures = f.consecutiveFailures[i].Load()
		}
		members = append(members, map[string]interface{}{
			"tag":      ob.Tag(),
			"failures": failures,
			"active":   i == currentIdx, "health_failures": f.healthFailures[i].Load(), "penalized": f.inRecoveryPenaltyLocked(i),
		})
	}

	// 🔥 P-Box 修复: 越界检查
	selectedTag := ""
	if currentIdx >= 0 && currentIdx < len(f.tags) {
		selectedTag = f.tags[currentIdx]
	}

	return map[string]interface{}{
		"type":     "failover",
		"selected": selectedTag,
		"total":    len(f.outbounds),
		"members":  members, "active_health": f.healthTicker != nil, "confirming": f.confirming.Load(), "outage": f.outage, "threshold": f.maxFailures,
	}
}
