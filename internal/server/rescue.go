package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/prompt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// rescueMemory 记忆经实测成功绕过 11-128 的抢救级别（1=Split / 2=Move / 3=Degraded）。
// 按 (realm, model, mode, promptText, system/developer, tools) 严格隔离，30m 过期自动探回。
type rescueMemory struct {
	mu      sync.Mutex
	entries map[string]rescueEntry
}

type rescueEntry struct {
	step          int
	created, used time.Time
}

func rescueKey(body []byte, realm, model, mode, text string) string {
	if mode != "passthrough" && mode != "append" {
		return ""
	}
	var request struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
		Tools any `json:"tools"`
	}
	if json.Unmarshal(body, &request) != nil {
		return ""
	}
	var systems []any
	for _, m := range request.Messages {
		if m.Role != "system" && m.Role != "developer" {
			continue
		}
		content := m.Content
		if s, ok := content.(string); ok {
			var lines []string
			for _, line := range strings.Split(s, "\n") {
				if !strings.HasPrefix(strings.TrimSpace(line), "x-anthropic-billing-header:") {
					lines = append(lines, line)
				}
			}
			content = strings.Join(lines, "\n")
		}
		systems = append(systems, []any{m.Role, content})
	}
	if len(systems) == 0 {
		return ""
	}
	b, err := json.Marshal([]any{realm, model, mode, text, systems, request.Tools})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (m *rescueMemory) empty() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries) == 0
}

func (m *rescueMemory) lookup(key string, now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok {
		return 0
	}
	// 30 分钟后自动放行原文探测（命中不续期 created），上游放宽规则时自然恢复原始角色语义。
	if now.Sub(e.created) >= 30*time.Minute {
		delete(m.entries, key)
		return 0
	}
	e.used = now
	m.entries[key] = e
	return e.step
}

func (m *rescueMemory) forget(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
}

func (m *rescueMemory) remember(key string, step int, now time.Time) {
	if key == "" || step <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = make(map[string]rescueEntry)
	}
	if e, ok := m.entries[key]; ok {
		e.used = now
		m.entries[key] = e
		return
	}
	if len(m.entries) >= 1024 {
		var oldest string
		var at time.Time
		for k, e := range m.entries {
			if oldest == "" || e.used.Before(at) {
				oldest, at = k, e.used
			}
		}
		delete(m.entries, oldest)
	}
	m.entries[key] = rescueEntry{step, now, now}
}

func applyRescueStep(body []byte, step int) ([]byte, bool) {
	switch step {
	case 1:
		return prompt.SplitSystemMessages(body)
	case 2:
		return prompt.MoveSystemToUser(body, prompt.Degraded)
	case 3:
		return prompt.Rewrite(body, prompt.Degraded), true
	}
	return body, false
}

// applyChannelRescueStep 未知 11128（unapproved channel）两级自愈变换：
// 1 = 对 system/assistant 开场白插入逗号（保留 harness 名称的同时破坏整句精确匹配）；
// 2 = 将 system 移入首条 user 的 <instructions> 标签并用官方默认 system 占位。
func applyChannelRescueStep(body []byte, step int) ([]byte, bool) {
	switch step {
	case 1:
		return upstream.CommaPauseOpeners(body)
	case 2:
		return upstream.MoveSystemToUserInstructions(body)
	}
	return body, false
}
