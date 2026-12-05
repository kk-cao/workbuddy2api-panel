// connpool.go 按账号凭据隔离出站连接池：防不同 X-User-Id 复用同一条 TCP/TLS Keep-Alive 连接。
package upstream

import (
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
)

const (
	// accountMaxIdleConnsPerHost 单账号每 host 空闲连接上限，兼顾复用率与多账号 FD 预算。
	accountMaxIdleConnsPerHost = 2
	// accountMaxIdleConns 单账号跨 host 总空闲连接上限。
	accountMaxIdleConns = 4
	// defaultMaxAccountPools 派生账号连接池槽位上限（超过时按最久未使用淘汰并关闭空闲连接）。
	defaultMaxAccountPools = 128
)

// connPoolKey 按（账号槽位 + 是否聊天通道）隔离连接池。
// isDefault 区分空 UID 回落槽位与真实 UID，避免与字面量 "_default" 账号碰撞。
type connPoolKey struct {
	uid       string
	isDefault bool
	chat      bool
}

type connPoolEntry struct {
	base      *http.Transport
	gen       uint64
	transport *http.Transport
	lastUsed  int64
}

// accountConnPool 懒派生、并发安全的按账号出站连接池；零值可用。
type accountConnPool struct {
	mu       sync.Mutex
	gen      uint64
	seq      int64
	maxSlots int
	entries  map[connPoolKey]*connPoolEntry
}

func makeConnPoolKey(uid string, chat bool) connPoolKey {
	u := strings.TrimSpace(uid)
	if u == "" {
		return connPoolKey{isDefault: true, chat: chat}
	}
	return connPoolKey{uid: u, chat: chat}
}

func (p *accountConnPool) limit() int {
	if p.maxSlots > 0 {
		return p.maxSlots
	}
	return defaultMaxAccountPools
}

// clientFor 为指定账号返回连接隔离后的 *http.Client。
// 若 base 为 nil、或 base.Transport 不是 *http.Transport（例如单测注入 mock RoundTripper），
// 原样返回 base，确保零侵入兼容自定义 RoundTripper。
func (p *accountConnPool) clientFor(base *http.Client, uid string, chat bool) *http.Client {
	if base == nil || base.Transport == nil {
		return base
	}
	baseTr, ok := base.Transport.(*http.Transport)
	if !ok {
		return base
	}

	key := makeConnPoolKey(uid, chat)
	var stale []*http.Transport

	p.mu.Lock()
	if p.entries == nil {
		p.entries = make(map[connPoolKey]*connPoolEntry)
	}
	p.seq++
	curSeq := p.seq

	var derived *http.Transport
	if e, exists := p.entries[key]; exists && e.base == baseTr && e.gen == p.gen {
		e.lastUsed = curSeq
		derived = e.transport
	} else {
		if exists && e.transport != nil {
			stale = append(stale, e.transport)
		}
		derived = deriveTransport(baseTr, chat)
		p.entries[key] = &connPoolEntry{
			base:      baseTr,
			gen:       p.gen,
			transport: derived,
			lastUsed:  curSeq,
		}
		if capLimit := p.limit(); len(p.entries) > capLimit {
			stale = append(stale, p.evictOldestLocked(key)...)
		}
	}
	p.mu.Unlock()

	for _, tr := range stale {
		tr.CloseIdleConnections()
	}

	cl := *base
	cl.Transport = derived
	return &cl
}

// evictOldestLocked 在持锁状态下淘汰最久未使用的槽位（跳过刚写入的 keep），返回待关闭空闲连接的旧 Transport。
func (p *accountConnPool) evictOldestLocked(keep connPoolKey) []*http.Transport {
	capLimit := p.limit()
	var evicted []*http.Transport
	for len(p.entries) > capLimit {
		var (
			victimKey connPoolKey
			victim    *connPoolEntry
			found     bool
		)
		for k, e := range p.entries {
			if k == keep {
				continue
			}
			if !found || e.lastUsed < victim.lastUsed {
				victimKey = k
				victim = e
				found = true
			}
		}
		if !found {
			break
		}
		delete(p.entries, victimKey)
		if victim != nil && victim.transport != nil {
			evicted = append(evicted, victim.transport)
		}
	}
	return evicted
}

// mutateAndReset 在持锁状态下执行对基础 Transport 的变更（如拨号器/TLS 指纹/代理更新），
// 同时递增代数并摘出全部既有派生池，在解锁后关闭旧派生池的空闲连接。
// 在途请求继续使用旧 Transport 读完，后续请求懒派生新池。
func (p *accountConnPool) mutateAndReset(fn func()) {
	p.mu.Lock()
	if fn != nil {
		fn()
	}
	p.gen++
	stale := p.drainLocked()
	p.mu.Unlock()

	for _, tr := range stale {
		tr.CloseIdleConnections()
	}
}

// mutateBase 在持锁状态下安全更新基础 Transport 字段（与 deriveTransport 的 Clone 互斥，消除数据竞争）。
func (p *accountConnPool) mutateBase(fn func()) {
	p.mu.Lock()
	if fn != nil {
		fn()
	}
	p.mu.Unlock()
}

func (p *accountConnPool) drainLocked() []*http.Transport {
	if len(p.entries) == 0 {
		return nil
	}
	stale := make([]*http.Transport, 0, len(p.entries))
	for _, e := range p.entries {
		if e != nil && e.transport != nil {
			stale = append(stale, e.transport)
		}
	}
	clear(p.entries)
	return stale
}

// closeIdle 关闭全部派生池的空闲连接（保留槽位结构）。
func (p *accountConnPool) closeIdle() {
	p.mu.Lock()
	trs := make([]*http.Transport, 0, len(p.entries))
	for _, e := range p.entries {
		if e != nil && e.transport != nil {
			trs = append(trs, e.transport)
		}
	}
	p.mu.Unlock()

	for _, tr := range trs {
		tr.CloseIdleConnections()
	}
}

func (p *accountConnPool) slotCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// deriveTransport 从基础 Transport 克隆一个独立连接池的 *http.Transport，
// 保留 utls TLS 指纹拨号器、头序包装、代理与超时等配置，并施加单账号空闲连接预算。
func deriveTransport(base *http.Transport, chat bool) *http.Transport {
	tr := base.Clone()
	// 显式保留「非 nil 空 map 禁用 HTTP/2」语义，避免克隆退化为 nil 开启 h2。
	if base.TLSNextProto != nil && len(base.TLSNextProto) == 0 {
		tr.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
	}
	if tr.MaxIdleConnsPerHost <= 0 || tr.MaxIdleConnsPerHost > accountMaxIdleConnsPerHost {
		tr.MaxIdleConnsPerHost = accountMaxIdleConnsPerHost
	}
	if tr.MaxIdleConns <= 0 || tr.MaxIdleConns > accountMaxIdleConns {
		tr.MaxIdleConns = accountMaxIdleConns
	}
	// Chat SSE 通道的首字节等待超时由 ChatStreamContext 按模型在请求级强制执行，
	// 置 0 避免基础 Transport 的固定 ResponseHeaderTimeout 提前截断更长的按模型首字节超时。
	if chat {
		tr.ResponseHeaderTimeout = 0
	}
	return tr
}

// httpClientFor 返回按账号隔离的短 RPC *http.Client。
func (c *Client) httpClientFor(uid string) *http.Client {
	return c.connPool.clientFor(c.HTTP, uid, false)
}

// chatClientFor 返回按账号隔离的聊天 SSE *http.Client。
func (c *Client) chatClientFor(uid string) *http.Client {
	return c.connPool.clientFor(c.chatHTTP(), uid, true)
}

// CloseIdleConnections 关闭全部账号派生池及基础 HTTP/ChatHTTP 的空闲连接。
func (c *Client) CloseIdleConnections() {
	if c == nil {
		return
	}
	c.connPool.closeIdle()
	if c.HTTP != nil {
		roundTripCloseIdle(c.HTTP.Transport)
	}
	if c.ChatHTTP != nil && (c.HTTP == nil || c.ChatHTTP.Transport != c.HTTP.Transport) {
		roundTripCloseIdle(c.ChatHTTP.Transport)
	}
}
