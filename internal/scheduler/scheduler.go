// Package scheduler 定时任务：签到 / 活跃上报 / 猫猫旅行 / token keepalive 四类独立排程。
// 签到成功后重新查余额，余额 > 0 的冷却账号自动解冻。
package scheduler

import (
	"context"
	"fmt"
	"hash/fnv"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// Config 调度器依赖。
//
// 任务开关用「禁用」命名而非「启用」：零值 Config 即四类任务都启用（hours 回落默认），
// 与引入开关前的行为逐字一致（老调用方/老测试无需改动）。
type Config struct {
	Pool           *pool.Pool
	Upstream       *upstream.Client
	CheckinHours   []int // 默认 [9, 21]
	TravelHours    []int // 默认 [9,21]：一趟派出 + 一趟领奖闭环
	ActivityHours  []int // 默认 [10]
	KeepaliveHours []int // 默认 [22]
	BlackcatHours  []int // 默认 [23]：夜猫子（23:00–08:00 计数窗口）
	GrowthHours    []int // 默认 [1]：成长任务队列（Sequential 族每日零点解锁一环，
	// 01:00 自动扫描+执行；避开零点整防解锁竞态）

	// ExpiringSoonWindow 快过期积分窗口：签到/余额刷新查余额时，把到期时间
	// <= now+window 的套餐余额标记为"快过期"（pool 据此做最早到期优先，见
	// entry.creditsEarliestExpiry）。<=0 时不做路由门槛；展示仍使用完整逐包数据。
	ExpiringSoonWindow time.Duration

	// CheckinDisabled 显式关闭签到排程（对应 config 的 schedule.checkin_enabled=false）。
	// 禁用后不再有任何签到时点。旅行不再搭签到便车（已剥离为独立排程）。
	CheckinDisabled bool
	// TravelDisabled 显式关闭猫猫旅行排程（schedule.travel_enabled=false）。
	TravelDisabled bool
	// ActivityDisabled 显式关闭活跃上报排程（schedule.activity_enabled=false）。
	ActivityDisabled bool
	// KeepaliveDisabled 显式关闭 token 保活排程（schedule.keepalive_enabled=false）。
	KeepaliveDisabled bool
	// BlackcatDisabled 显式关闭夜猫子排程（schedule.blackcat_enabled=false）。
	BlackcatDisabled bool
	// GrowthDisabled 显式关闭成长任务自动排程（schedule.growth_enabled=false）。
	GrowthDisabled bool

	// GrowthHook 成长任务队列执行回调（panel.RunGrowthQueueOnce：扫描全部账号
	// 待办并执行，与面板「执行全部待办」按钮同管线）。调度器只管时点不管实现——
	// panel 在 scheduler 之后构造，用 SetGrowthHook 事后挂载；nil 时到点跳过。
	GrowthHook func()

	// TaskSweepHook 任务补领清扫回调（panel.RunTaskSweepOnce：把「已达标未领」
	// 的任务奖励领掉，不跑任何行为链路）。与 GrowthHook 同款延迟挂载；nil 时
	// ticker 到点跳过。见 issue #174：成长队列与「一键完成」都不负责这条补领链路。
	TaskSweepHook func()

	// JitterMinutes 名义整点之后的确定性偏移窗口（分钟，0=精确整点，上限 59）。
	// 不同任务族按 FNV(kind|日|小时) 错开在不同分钟启动，避免多任务与全网整点脉冲撞 429。
	JitterMinutes int
	// AccountSpreadMinutes 账号级摊开窗口（分钟，0=关闭）：排程触发的遍历任务在窗口内按账号错峰。
	AccountSpreadMinutes int
	// AccountSpreadMinGapSeconds 账号摊开时相邻两账号的最小间隔秒数（0=仅随机偏移）。
	AccountSpreadMinGapSeconds int
}

// Scheduler 调度器。
type Scheduler struct {
	background sync.WaitGroup

	cfg Config

	// mu/adoptTried 领养当日失败记录：uid → 自然日（CST）。门槛未达的账号当日不再重试，
	// 避免同日多趟对上游重试轰炸；进程重启即清零（无需持久化）。
	mu         sync.Mutex
	adoptTried map[string]string

	// authHealMu 保护 401→refresh 退避记账（uid → 上次进入退避的时刻，涵盖降级 token
	// 刷新成功与 RT 失效但 AT 仍有效两类无需高频重刷场景）及单窗口跳过日志去重标记。
	authHealMu     sync.Mutex
	authHealAt     map[string]authHealStamp
	renewals       sync.Map // *auth.Auth → *renewalJob，包含刷新后的计数与保存。
	authSkipLogged map[string]bool

	// schedMu 保护排程参数（时点/开关）；Reconfigure 可在运行期热改（面板保存配置时调用）。
	// rearmSchedule/rearmBalance/rearmSweep 是「排程已变，立即重算」通知：Run 与
	// 各周期循环各自消费，分别用独立 channel（同 channel 被多个 select 消费会丢信号）。
	schedMu       sync.Mutex
	rearmSchedule chan struct{}
	rearmBalance  chan struct{}
	rearmSweep    chan struct{}

	// spreadRunning 账号摊开启用时各任务族的在途占位标记（实例级），防止上一批尚未跑完时
	// 下一个时点再次拉起同类任务叠加并发。
	spreadRunning [taskKindCount]atomic.Bool

	// balanceInterval 余额刷新间隔（纳秒，0=暂停）。atomic 读写：执行循环每轮读当前值，
	// SetBalanceInterval 可任意时刻热改（面板保存配置）。
	balanceInterval atomic.Int64

	// sweepInterval 任务补领清扫间隔（纳秒，0=暂停）。语义同 balanceInterval：
	// SetTaskSweepInterval 可热改（面板保存配置后下一轮生效）。
	sweepInterval atomic.Int64

	// lastBalanceRefresh 最近一次后台余额刷新的完成时刻（Unix 纳秒，0=尚未跑过）。
	// 供面板「到期提醒」标注数据年龄：卡片展示的是这份快照，必须让年龄可读，
	// 否则界面 5 秒轮询会让人误以为数据也是 5 秒级新鲜。
	lastBalanceRefresh atomic.Int64
	balanceWork        sync.Map // *auth.Auth -> completion channel, held through the post-check-in snapshot
}

// New 构建。
func New(cfg Config) *Scheduler {
	if len(cfg.CheckinHours) == 0 {
		cfg.CheckinHours = []int{9, 21}
	}
	if len(cfg.TravelHours) == 0 {
		cfg.TravelHours = []int{9, 21}
	}
	if len(cfg.ActivityHours) == 0 {
		cfg.ActivityHours = []int{10}
	}
	if len(cfg.KeepaliveHours) == 0 {
		cfg.KeepaliveHours = []int{22}
	}
	if len(cfg.BlackcatHours) == 0 {
		cfg.BlackcatHours = []int{23}
	}
	return &Scheduler{
		cfg:           cfg,
		adoptTried:    make(map[string]string),
		rearmSchedule: make(chan struct{}, 1),
		rearmBalance:  make(chan struct{}, 1),
		rearmSweep:    make(chan struct{}, 1),
	}
}

// ExpiringSoonWindow 返回当前快过期路由窗口（读取时与热配置写在 schedMu 下同步）。
func (s *Scheduler) ExpiringSoonWindow() time.Duration {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	return s.cfg.ExpiringSoonWindow
}

// SetExpiringSoonWindow 热更新快过期路由窗口。窗口变化时清空池内旧快照，避免在下一轮
// 余额刷新覆盖前，继续用旧窗口得出的最早到期顺序选号。
func (s *Scheduler) SetExpiringSoonWindow(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.schedMu.Lock()
	changed := s.cfg.ExpiringSoonWindow != d
	s.cfg.ExpiringSoonWindow = d
	poolRef := s.cfg.Pool
	s.schedMu.Unlock()
	if changed && poolRef != nil {
		poolRef.ClearExpiringSnapshots()
	}
}

// Reconfigure 热更新排程参数（面板保存配置后调用）：改时点/开关并通知运行中的循环重算。
// 空 hours 视为「未配置」保留原值（与 config.normalize 的回落语义一致）。
// SetGrowthHook 挂载/替换成长任务队列回调（panel 构造晚于 scheduler，事后接线）。
func (s *Scheduler) SetGrowthHook(fn func()) {
	s.schedMu.Lock()
	s.cfg.GrowthHook = fn
	s.schedMu.Unlock()
}

// Revalidate after any stagger and before token maintenance. In the server
// the upstream client also checks the realm and account before each RPC.
func (s *Scheduler) canMaintain(a *auth.Auth) bool {
	return s.cfg.Pool.CanMaintain(a) && s.cfg.Upstream.AllowMaintenance(a)
}

// The standalone scheduler may have a pool but no server policy.
func (s *Scheduler) operationHeld(a *auth.Auth, op string) bool {
	return s.cfg.Pool.OperationWait(a, op) > 0 || s.cfg.Upstream.OperationWait(a, op) > 0
}

// SetJitterAndSpread 热更新整点抖动与账号摊开参数；jitter 变更时立即重算下一次唤醒。
func (s *Scheduler) SetJitterAndSpread(jitterMinutes, spreadMinutes, spreadMinGapSeconds int) {
	if jitterMinutes < 0 {
		jitterMinutes = 0
	}
	if jitterMinutes > 59 {
		jitterMinutes = 59
	}
	if spreadMinutes < 0 {
		spreadMinutes = 0
	}
	if spreadMinGapSeconds < 0 {
		spreadMinGapSeconds = 0
	}
	s.schedMu.Lock()
	jitterChanged := s.cfg.JitterMinutes != jitterMinutes
	s.cfg.JitterMinutes = jitterMinutes
	s.cfg.AccountSpreadMinutes = spreadMinutes
	s.cfg.AccountSpreadMinGapSeconds = spreadMinGapSeconds
	s.schedMu.Unlock()
	if jitterChanged {
		poke(s.rearmSchedule)
	}
}

func (s *Scheduler) Reconfigure(checkinHours, travelHours, activityHours, keepaliveHours, blackcatHours, growthHours []int,
	checkinDisabled, travelDisabled, activityDisabled, keepaliveDisabled, blackcatDisabled, growthDisabled bool) {
	s.schedMu.Lock()
	if len(checkinHours) > 0 {
		s.cfg.CheckinHours = checkinHours
	}
	if len(travelHours) > 0 {
		s.cfg.TravelHours = travelHours
	}
	if len(activityHours) > 0 {
		s.cfg.ActivityHours = activityHours
	}
	if len(keepaliveHours) > 0 {
		s.cfg.KeepaliveHours = keepaliveHours
	}
	if len(blackcatHours) > 0 {
		s.cfg.BlackcatHours = blackcatHours
	}
	if len(growthHours) > 0 {
		s.cfg.GrowthHours = growthHours
	}
	s.cfg.CheckinDisabled = checkinDisabled
	s.cfg.TravelDisabled = travelDisabled
	s.cfg.ActivityDisabled = activityDisabled
	s.cfg.KeepaliveDisabled = keepaliveDisabled
	s.cfg.BlackcatDisabled = blackcatDisabled
	s.cfg.GrowthDisabled = growthDisabled
	s.schedMu.Unlock()
	poke(s.rearmSchedule)
	poke(s.rearmBalance)
}

// poke 非阻塞发一次唤醒信号（已有待处理信号则忽略，语义等价）。
func poke(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// nextFire 返回 now 之后最近的一个整点触发时间；hours 为本地小时（0-23）。
func nextFire(now time.Time, hours []int) time.Time {
	return nextFireKind(now, hours, taskCheckin, 0)
}

// jitterOffset 同一任务族、同一天、同一小时返回确定性偏移（[0, jitterMinutes*60) 秒）。
// 使用 FNV 而非 math/rand：nextWake 每轮重算，同一小时内偏移必须稳定以免重复触发。
func jitterOffset(kind taskKind, nominal time.Time, jitterMinutes int) time.Duration {
	if jitterMinutes <= 0 {
		return 0
	}
	if jitterMinutes > 59 {
		jitterMinutes = 59
	}
	secs := int64(jitterMinutes) * 60
	h := fnv.New32a()
	_, _ = fmt.Fprintf(h, "%s|%s", kind, nominal.Format("2006-01-02T15"))
	return time.Duration(int64(h.Sum32())%secs) * time.Second
}

// nextFireKind 返回 now 之后最近的一个（名义整点 + 确定性抖动偏移）触发时间。
// jitterMinutes 上限 59，保证偏移绝不跨小时，只需检查今明两日（d=0,1）。
func nextFireKind(now time.Time, hours []int, kind taskKind, jitterMinutes int) time.Time {
	var earliest time.Time
	for _, h := range hours {
		for d := 0; d < 2; d++ {
			nominal := time.Date(now.Year(), now.Month(), now.Day(), h, 0, 0, 0, now.Location()).AddDate(0, 0, d)
			t := nominal.Add(jitterOffset(kind, nominal, jitterMinutes))
			if !t.After(now) {
				continue
			}
			if earliest.IsZero() || t.Before(earliest) {
				earliest = t
			}
			break
		}
	}
	return earliest
}

// taskKind 调度任务类型。
type taskKind int

const (
	taskCheckin taskKind = iota
	taskTravel
	taskActivity
	taskKeepalive
	taskBlackcat
	taskGrowth
	taskKindCount
)

func (k taskKind) String() string {
	switch k {
	case taskCheckin:
		return "checkin"
	case taskTravel:
		return "travel"
	case taskActivity:
		return "activity"
	case taskKeepalive:
		return "keepalive"
	case taskBlackcat:
		return "blackcat"
	case taskGrowth:
		return "growth"
	default:
		return "task"
	}
}

// nextWake 返回 now 之后最近的唤醒时刻，以及该时刻需要执行的全部任务。
// 多类任务若配到同一小时（如签到与旅行都含 9），jitterMinutes=0 时同刻触发，
// jitterMinutes>0 时按任务族各自哈希错开在不同分钟启动。
// 已显式禁用的任务不进候选（nextFireKind 对其零值返回零时间，nextWake 再跳过零时点）。
// 排程参数在 schedMu 下快照，与 Reconfigure 的并发写隔离。
func (s *Scheduler) nextWake(now time.Time) (time.Time, []taskKind) {
	s.schedMu.Lock()
	checkinHours, keepaliveHours, blackcatHours := s.cfg.CheckinHours, s.cfg.KeepaliveHours, s.cfg.BlackcatHours
	travelHours, activityHours := s.cfg.TravelHours, s.cfg.ActivityHours
	checkinOff, keepaliveOff, blackcatOff := s.cfg.CheckinDisabled, s.cfg.KeepaliveDisabled, s.cfg.BlackcatDisabled
	growthHours, growthOff := s.cfg.GrowthHours, s.cfg.GrowthDisabled
	travelOff, activityOff := s.cfg.TravelDisabled, s.cfg.ActivityDisabled
	jitter := s.cfg.JitterMinutes
	s.schedMu.Unlock()

	type slot struct {
		at   time.Time
		kind taskKind
	}
	var slots []slot
	if !checkinOff {
		slots = append(slots, slot{nextFireKind(now, checkinHours, taskCheckin, jitter), taskCheckin})
	}
	if !travelOff {
		slots = append(slots, slot{nextFireKind(now, travelHours, taskTravel, jitter), taskTravel})
	}
	if !activityOff {
		slots = append(slots, slot{nextFireKind(now, activityHours, taskActivity, jitter), taskActivity})
	}
	if !keepaliveOff {
		slots = append(slots, slot{nextFireKind(now, keepaliveHours, taskKeepalive, jitter), taskKeepalive})
	}
	if !blackcatOff {
		slots = append(slots, slot{nextFireKind(now, blackcatHours, taskBlackcat, jitter), taskBlackcat})
	}
	if !growthOff {
		slots = append(slots, slot{nextFireKind(now, growthHours, taskGrowth, jitter), taskGrowth})
	}
	var earliest time.Time
	for _, sl := range slots {
		if sl.at.IsZero() {
			continue
		}
		if earliest.IsZero() || sl.at.Before(earliest) {
			earliest = sl.at
		}
	}
	if earliest.IsZero() {
		return time.Time{}, nil
	}
	var kinds []taskKind
	for _, sl := range slots {
		if !sl.at.IsZero() && sl.at.Equal(earliest) {
			kinds = append(kinds, sl.kind)
		}
	}
	return earliest, kinds
}

// wakeupGraceDelay 迟到唤醒补跑的派发前网络宽限：Windows Modern Standby exit 后
// 网络栈/DNS 1-2s 才恢复（issue #152 实测 dial tcp lookup no such host 与
// Kernel-Power 507 standby exit ≤1s 重合），宽限 5s 覆盖 90%+ 唤醒场景。
// 只对迟到补跑生效（准点触发零延迟），零配置。测试可缩短（与
// travelAccountDelay「测试可置 0」同口径）。
var wakeupGraceDelay = 5 * time.Second

// wakeupLateThreshold 迟到判定阈值：now 晚于槽位计划时刻超过 1s 才算迟到补跑。
// 毫秒级抖动（timer 正常触发的偏移量级）不算，避免准点触发被误宽限。
const wakeupLateThreshold = 1 * time.Second

// awaitWakeupGrace 迟到唤醒补跑派发前的网络宽限：槽位时刻已过点超过阈值
// （机器刚从睡眠唤醒）时先等满 wakeupGraceDelay 让网络栈/DNS 就绪再派发。
// 准点/阈值内抖动零延迟直接放行。ctx 取消立即返回 false（优雅停机不等宽限
// 睡满，本批放弃，下轮 nextWake 照旧从"现在"起算）。返回是否继续派发。
func awaitWakeupGrace(ctx context.Context, planned time.Time) bool {
	if late := time.Since(planned); late <= wakeupLateThreshold {
		return ctx.Err() == nil // 准点触发：零延迟放行
	}
	log.Printf("wakeup grace %s: late catch-up for slot %s", wakeupGraceDelay, planned.Format("15:04"))
	return sleepCtx(ctx, wakeupGraceDelay)
}

// wallclockCheckStep 墙钟校验段长：等待槽位时单次 timer 的最大时长，每段醒来用
// 墙钟重判是否到点。值是「时点精度」与「空闲唤醒频率」的折中——60s 段内时点
// 偏差上限 60s，对签到/保活类任务足够。
const wallclockCheckStep = time.Minute

// slotWake waitSlot 的三态结果。
type slotWake int

const (
	slotFired  slotWake = iota // 墙钟已到达计划时点：补跑本批
	slotRearm                  // 排程已变（Reconfigure）：上层重算下一次唤醒
	slotCancel                 // ctx 取消：上层优雅退出
)

// waitSlot 分段等待到 next 的**墙钟**时刻（next 由 nextFire 用 time.Date 构造、
// 不携带单调读数，time.Until 对它是纯墙钟差）。
//
// 为什么不一把 time.NewTimer(time.Until(next)) 睡到底：timer 的等待基于单调时钟，
// macOS / Windows Modern Standby 睡眠会冻结它——睡眠时长不足整个等待时，fire
// 被顺延「睡眠时长」（墙钟已过点、timer 还要继续等），时点被错过且不会立即补跑；
// 睡眠时长超过整个等待时倒是无害的（唤醒瞬间 timer 到期，awaitWakeupGrace 补跑）。
// 分段睡、每段醒来用墙钟重判，把冻结的影响限制在一段之内：睡眠结束后的第一段
// 末尾必然发现「墙钟已越过时点」并立即补跑，偏差上限 = step + 睡眠落段余量。
//
// ctx 取消 / rearmSchedule（在线改配置重排）在每段的 select 里随时返回，段长
// 不影响两者响应性。返回三态见 slotWake。
func (s *Scheduler) waitSlot(ctx context.Context, next time.Time, step time.Duration) slotWake {
	for {
		wallRemain := time.Until(next)
		if wallRemain <= 0 {
			return slotFired
		}
		d := wallRemain
		if d > step {
			d = step
		}
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return slotCancel
		case <-s.rearmSchedule:
			timer.Stop()
			return slotRearm
		case <-timer.C:
			// 段末回到循环顶用墙钟重判：正常推进时若干段后到点；单调时钟被
			// 睡眠冻结时，墙钟大幅前进，至多一段之后即到点补跑。
		}
	}
}

// WaitBackground is called after cancellation and after Run has returned.
func (s *Scheduler) WaitBackground() { s.background.Wait() }

// Run 主循环，阻塞直到 ctx 取消。
// Reconfigure 触发 rearmSchedule 时提前唤醒重算（新时点/开关立即生效）。
func (s *Scheduler) Run(ctx context.Context) {
	for {
		next, kinds := s.nextWake(time.Now())
		if next.IsZero() {
			// 四类任务全部禁用：不空转，等重排通知（在线改配置重新启用）或退出信号。
			select {
			case <-ctx.Done():
				return
			case <-s.rearmSchedule:
				continue
			}
		}
		switch s.waitSlot(ctx, next, wallclockCheckStep) {
		case slotCancel:
			return
		case slotRearm:
			continue // 排程已变：重算下一次唤醒
		case slotFired:
			// 到点任务在排程时确定（不依赖唤醒时刻的小时数），迟到唤醒也不会漏跑。
			// 迟到唤醒（睡眠跨过槽位时刻，timer 在唤醒瞬间才到期）先等网络宽限：
			// 唤醒瞬间 DNS 未就绪，零宽限派发等于把唯一一次补跑机会打在注定失败
			// 的窗口里（issue #152）；准点触发零延迟不受影响。
			if !awaitWakeupGrace(ctx, next) {
				return // ctx 取消：放弃本批，优雅退出
			}
			// 唤醒时全部并行派发：每类一个 goroutine，慢任务族（如活跃上报
			// 多号 × 间隔 ≈ 数分钟睡眠）不再阻塞同槽其他任务族；返回前等全部
			// 任务收尾（下一轮 nextWake 照旧从"现在"起算，多轮重叠的风险与
			// 串行版相同——nextWake 只挑现在之后的时点）。
			s.runBatch(ctx, kinds)
		}
	}
}

// runBatch 并行派发一批任务（同一唤醒时刻的多类任务）。
// 未启用账号摊开时等全部任务完成返回；启用账号摊开时异步派发（避免摊开窗口阻塞后续
// 错开在几分钟后的其他任务族），并靠 spreadRunning 防止同类任务重入叠加。
func (s *Scheduler) runBatch(ctx context.Context, kinds []taskKind) {
	spread := s.spreadEnabled()
	var wg sync.WaitGroup
	for _, k := range kinds {
		// Settings may have changed during wake-up grace.
		if !s.taskEnabled(k) {
			continue
		}
		if spread && k < taskKindCount && !s.spreadRunning[k].CompareAndSwap(false, true) {
			log.Printf("spread: %s 上一批尚未收尾，跳过本时点", k)
			continue
		}
		wg.Add(1)
		s.background.Add(1)
		go func(k taskKind) {
			defer s.background.Done()
			defer wg.Done()
			if spread && k < taskKindCount {
				defer s.spreadRunning[k].Store(false)
			}
			switch k {
			case taskCheckin:
				s.runCheckin(ctx, spread)
			case taskTravel:
				s.runTravel(ctx, spread)
			case taskActivity:
				s.runActivity(ctx, spread)
			case taskKeepalive:
				s.runKeepaliveBatch(ctx, spread, true)
			case taskBlackcat:
				s.runBlackcat(ctx, spread)
			case taskGrowth:
				// 成长任务队列：回调在 panel 侧异步启动（返回不等执行完），nil 未挂载则跳过。
				s.schedMu.Lock()
				hook := s.cfg.GrowthHook
				s.schedMu.Unlock()
				if hook != nil {
					hook()
				}
			}
		}(k)
	}
	if !spread {
		wg.Wait()
	}
}

func (s *Scheduler) taskEnabled(k taskKind) bool {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	disabled := [taskKindCount]bool{
		taskCheckin: s.cfg.CheckinDisabled, taskKeepalive: s.cfg.KeepaliveDisabled,
		taskTravel: s.cfg.TravelDisabled, taskActivity: s.cfg.ActivityDisabled,
		taskGrowth: s.cfg.GrowthDisabled, taskBlackcat: s.cfg.BlackcatDisabled,
	}
	return k >= 0 && k < taskKindCount && !disabled[k]
}

func (s *Scheduler) ScheduledGrowthEnabled() bool {
	return s.taskEnabled(taskGrowth)
}

// sleepCtx 可取消的等待：ctx 取消立即返回 false（优雅停机不必等限速睡醒），
// 等满返回 true。d<=0 立即放行。
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// RunCheckinNow 立即对所有账号执行签到 + 余额刷新 + 解冻。
// 仅余额不足的账号可借签到恢复，禁用、暂停和限流的账号跳过。
// 旅行已从签到剥离为独立排程（travel_hours），不再搭签到便车。
// 末尾追加连登管家（streak.go）：可兑换档位自动兑换 + 抽奖次数自动抽完——
// 连登兑换按天数解锁，挂在每日签到后即「到天数那天自动完成兑换→抽奖闭环」。
func (s *Scheduler) RunCheckinNow() {
	s.runCheckin(context.Background(), false)
}

// runCheckin 签到遍历。spread=true（排程路径）时按账号级偏移错开，CN 与 global 均参与错峰。
func (s *Scheduler) runCheckin(ctx context.Context, spread bool) {
	plan := s.spreadPlan(taskCheckin, spread, time.Now())
	refused := make(map[string]bool)
	for _, st := range plan.order(s.cfg.Pool.List()) {
		if st.Disabled || st.Paused {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			continue
		}
		if !plan.wait(ctx, st.UID) {
			return
		}
		if err := s.checkinAccount(ctx, a); err != nil {
			refused[st.UID] = true
		}
	}
	s.runStreakBonus(ctx, spread, refused)
}

// A check-in changes the balance. Serialize it with polling, and let any
// concurrent poll join the new snapshot instead of overwriting it.
// Only explicit refusals propagate to the follow-up streak pass.
func (s *Scheduler) checkinAccount(ctx context.Context, a *auth.Auth) error {
	release := s.beginBalance(ctx, a, true)
	if release == nil {
		return nil
	}
	defer release()
	if !s.canMaintain(a) || ctx.Err() != nil {
		return nil
	}
	st, ok := s.cfg.Pool.Status(a.UID)
	if !ok {
		return nil
	}
	login := s.cfg.Pool.LoginAttempt(a)
	if !st.CheckinDone && !a.IsEnterprise() {
		if a.IsGlobal() {
			if err := s.checkinGlobal(a); streakStopped(err) {
				return err
			}
		} else if err := s.cfg.Upstream.DailyCheckin(a); err == nil || upstream.IsAlreadyCheckin(err) {
			if !s.cfg.Pool.NoteLoginCheckin(login) {
				return upstream.ErrMaintenancePaused
			}
			log.Printf("checkin %s: 今日已签到", logfmt.Label(a.UID, a.NicknameValue()))
		} else {
			log.Printf("checkin %s: %v", logfmt.Label(a.UID, a.NicknameValue()), err)
			if streakStopped(err) {
				return err
			}
		}
	}
	if ctx.Err() == nil && s.canMaintain(a) {
		if _, err := s.readBalance(ctx, a, false); upstream.StopFollowups(err) {
			return err
		}
	}
	return nil
}

// RunActivityNow 立即对池内所有可用账号执行一次对话活跃上报。
// 禁用、暂停或处于限流期的账号均跳过。
// 无 AccessToken 的跳过；账号间限速 activityAccountDelay。
// CN 与 global 账号**都上报**（PR #45 实测国际版 /v2/report 在 workbuddy.ai 上
// code=0 OK，点亮连登）；一条上报同时点亮 growth 连登 + 解锁 first_buddy 任务。
// 上报成功后续跑 streak 自检（checkActivityStreak）：回读连登天数，发现
// 「上报 200 但 streak 没涨」的静默丢弃（只读 oracle，不做重试）。
// RunActivityNow 是无 ctx 的外部入口（面板/测试一次性触发）；排程主循环走
// runActivity（ctx 取消时立即放弃剩余账号，不等限速睡满）。
func (s *Scheduler) RunActivityNow() {
	s.runActivity(context.Background(), false)
}

// runActivity 活跃上报遍历，随 ctx 取消立即退出。
func (s *Scheduler) runActivity(ctx context.Context, spread bool) {
	plan := s.spreadPlan(taskActivity, spread, time.Now())
	first := true
	for _, st := range plan.order(s.cfg.Pool.List()) {
		if st.Disabled || st.Paused {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.AccessTokenValue() == "" {
			continue
		}
		// 企业版跳过活跃上报：/v2/report 本身返回 200（不报错），但它唯一的作用是
		// 点亮 growth 连登天数 / 解锁 first_buddy 领养——这两者对企业号都是 403
		// （「growth system is only available for personal users」），即**零收益**。
		// 该类"静默无效"最易被忽略（日志无异常），故显式跳过，不给上游多发一次请求。
		// 企业切换会话（token_source=enterprise_switch）同跳：report 返回 200 却被
		// 上游静默丢弃（连登不涨），同样是零收益（见 auth.IsEnterpriseSession）。
		if a.IsEnterpriseSession() {
			continue
		}
		// global 账号同样上报（PR #45 实测国际版 /v2/report 在 workbuddy.ai 上 code=0 OK，
		// 点亮连登）；realmBase 路由/头由 upstream.billingJSON/BillingHeaders 按 realm 切，
		// 无需改动 upstream。此处曾按「D4 门控：global 无活跃体系」跳过 global，实测该
		// 判断不成立——国际版 /v2/report 可用，跳过即国际版账号永远点不亮连登（上游
		// a190252 同口径修复）。checkin/travel 的 global 门控不受影响，仍跳过。
		if plan != nil {
			if !plan.wait(ctx, st.UID) {
				return
			}
		} else if !first {
			if !sleepCtx(ctx, activityAccountDelay) {
				return // 优雅停机：不等限速睡满，剩余账号下轮再报
			}
		}
		if !s.canMaintain(a) {
			continue
		}
		first = false
		cid := fmt.Sprintf("wb2api-%d", time.Now().UnixMilli())
		if err := s.cfg.Upstream.ReportChatActivity(a, cid, ""); err != nil {
			log.Printf("activity %s: %v", logfmt.Label(a.UID, a.NicknameValue()), err)
			continue
		}
		s.checkActivityStreak(a) // 上报成功 → 回读 streak 自检
	}
}

// checkActivityStreak 上报成功后回读连登天数（只读 oracle，发现静默失败）。
// 背景：REPORT-active-map.md §2 实测「上报 200 但静默丢弃」（缺 userId 时 progress 不动），
// 上报 200 ≠ streak 计分——需要回读验证闭环。
// 异常检测口径：days==0 → warn（report OK but streak.days=0 (silent drop?)）；
// GET 失败 → warn 但不影响主流程（上报本身已成功，按天幂等，不做重试）。
// 日志每号一行、一眼可 grep：`activity %s: streak days=%d`（成功也打，方便对账）。
// 返回 true 表示「上报 OK 但 streak 可疑」（days==0 或回读失败），供测试断言。
func (s *Scheduler) checkActivityStreak(a *auth.Auth) bool {
	days, err := s.cfg.Upstream.GrowthStreak(a)
	if err != nil {
		log.Printf("activity %s: streak check failed (report OK): %v", logfmt.Label(a.UID, a.NicknameValue()), err)
		return true
	}
	if days == 0 {
		log.Printf("activity %s: report OK but streak.days=0 (silent drop?)", logfmt.Label(a.UID, a.NicknameValue()))
		return true
	}
	log.Printf("activity %s: streak days=%d", logfmt.Label(a.UID, a.NicknameValue()), days)
	return false
}

// RunKeepaliveNow 与定时保活遵循同一套账号限制，不强制唤醒停用账号。
func (s *Scheduler) RunKeepaliveNow() {
	s.runKeepalive(context.Background(), false)
}

func (s *Scheduler) runKeepalive(ctx context.Context, spread bool) {
	s.runKeepaliveBatch(ctx, spread, false)
}

// Applies to automatic keepalive only. NeedsRefresh caps this window at
// one fifth of a known lifetime, so fresh short-lived tokens are not churned.
const scheduledKeepaliveWindow = 7 * 24 * time.Hour

func (s *Scheduler) runKeepaliveBatch(ctx context.Context, spread, scheduled bool) {
	plan := s.spreadPlan(taskKeepalive, spread, time.Now())
	for _, st := range plan.order(s.cfg.Pool.List()) {
		if st.Disabled || st.Paused {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			continue
		}
		if !plan.wait(ctx, st.UID) {
			return
		}
		if ctx.Err() != nil || !s.canMaintain(a) || s.operationHeld(a, upstream.OpRefresh) {
			continue
		}
		s.keepaliveAccount(ctx, a, st, scheduled)
	}
}

type renewalJob struct {
	done    chan struct{}
	renewed bool // published by closing done, including the account checks
}

// Waiters share the outcome, never the responsibility for counting a failure.
func (s *Scheduler) beginRenewal(ctx context.Context, a *auth.Auth) (*renewalJob, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	job := &renewalJob{done: make(chan struct{})}
	running, loaded := s.renewals.LoadOrStore(a, job)
	if !loaded {
		return job, true
	}
	job = running.(*renewalJob)
	select {
	case <-ctx.Done():
		return nil, false
	case <-job.done:
		return job, false
	}
}

func (s *Scheduler) endRenewal(a *auth.Auth, job *renewalJob) {
	s.renewals.Delete(a)
	close(job.done)
}

func (s *Scheduler) keepaliveAccount(ctx context.Context, a *auth.Auth, st pool.Status, scheduled bool) {
	job, leader := s.beginRenewal(ctx, a)
	if !leader {
		return
	}
	defer s.endRenewal(a, job)
	if ctx.Err() != nil || !s.canMaintain(a) || s.cfg.Pool.RenewalProbeDeferred(a) || s.operationHeld(a, upstream.OpRefresh) {
		return
	}
	if scheduled && (!s.taskEnabled(taskKeepalive) || !a.NeedsRefresh(scheduledKeepaliveWindow) || !s.cfg.Pool.MaintenanceIdle(a)) {
		return
	}
	login := s.cfg.Pool.LoginAttempt(a)
	var err error
	if scheduled {
		var did bool
		did, err = s.cfg.Upstream.RefreshScheduled(ctx, a, scheduledKeepaliveWindow)
		if err == nil && !did {
			return
		}
	} else {
		err = s.cfg.Upstream.RefreshForKeepalive(a)
	}
	if err != nil {
		s.renewalFailure(a, login, err, false)
		return
	}
	if s.cfg.Pool.ClearSessionDeadForGen(st.UID, login.Gen) {
		s.clearAuthHeal(st.UID, login.Gen)
		job.renewed = true
	}
}

// poolExpiryBuckets 把 upstream 的按日到期批次转换为 pool 结构。两个包字段同构，
// 手工转换是为了不让底层 pool 反向依赖 upstream。
func poolExpiryBuckets(in []upstream.ExpiryBucket) []pool.ExpiryBucket {
	if len(in) == 0 {
		return nil
	}
	out := make([]pool.ExpiryBucket, len(in))
	for i, b := range in {
		out[i] = pool.ExpiryBucket{Date: b.Date, ExpireAt: b.ExpireAt, Remain: b.Remain}
	}
	return out
}

// RunBalanceRefreshNow 并发查询余额并更新池内 credits。
// 手动刷新可绕过快照复用，但不能绕过账号限制。
// 供两类入口复用：后台周期任务（StartBalanceRefresh）与面板手动全量刷新。
func (s *Scheduler) RunBalanceRefreshNow() {
	s.refreshBalances(context.Background(), false)
}

func (s *Scheduler) refreshBalances(ctx context.Context, background bool) {
	var wg sync.WaitGroup
	var queried atomic.Bool
	var staggerWin time.Duration
	if cur := time.Duration(s.balanceInterval.Load()); cur >= 5*time.Second {
		staggerWin = min(spreadIntervalStagger(cur, 0.15), 30*time.Second)
	}
	for _, st := range s.cfg.Pool.List() {
		if st.Disabled || st.Paused {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil {
			continue
		}
		delay := spreadStaggerDelay(staggerWin, st.UID)
		wg.Add(1)
		go func(a *auth.Auth, uid string, delay time.Duration) {
			defer wg.Done()
			if delay > 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			if ctx.Err() != nil || !s.canMaintain(a) {
				return
			}
			release := s.beginBalance(ctx, a, false)
			if release == nil {
				return
			}
			defer release()
			if background && !s.cfg.Pool.NeedsBalancePoll(a, 5*time.Minute) {
				return
			}
			if ok, _ := s.readBalance(ctx, a, true); ok {
				queried.Store(true)
			}
		}(a, st.UID, delay)
	}
	wg.Wait()
	if queried.Load() {
		s.lastBalanceRefresh.Store(time.Now().UnixNano())
	}
}

// beginBalance lets concurrent reads join. A write must wait for the
// preceding read and then take its own lock to get a post-change balance.
func (s *Scheduler) beginBalance(ctx context.Context, a *auth.Auth, write bool) func() {
	done := make(chan struct{})
	for ctx.Err() == nil {
		running, loaded := s.balanceWork.LoadOrStore(a, done)
		if !loaded {
			return func() { s.balanceWork.Delete(a); close(done) }
		}
		select {
		case <-ctx.Done():
			return nil
		case <-running.(chan struct{}):
			if !write {
				return nil
			}
		}
	}
	return nil
}

func (s *Scheduler) readBalance(ctx context.Context, a *auth.Auth, heal bool) (bool, error) {
	if heal {
		renewed, err := s.PrepareBalance(ctx, a)
		if err != nil {
			return false, err
		}
		heal = !renewed
	} else if ctx.Err() != nil || !a.ActiveLogin() || s.cfg.Upstream.RefreshInProgress(a) || s.operationHeld(a, upstream.OpBalance) {
		// A follow-up to a check-in never starts a new renewal.
		return false, upstream.ErrMaintenancePaused
	}
	login := s.cfg.Pool.LoginAttempt(a)
	remain, total, expiring, at, earliest, buckets, err := s.cfg.Upstream.UserResourceSnapshot(a, s.ExpiringSoonWindow())
	if !s.cfg.Pool.LoginCurrent(login) {
		return false, upstream.ErrMaintenancePaused
	}
	if err != nil {
		log.Printf("balance realm=%s: request failed kind=%s", a.Realm(), upstream.RefreshDeadKind(err))
		s.noteBalanceAuthFailure(ctx, a, login, err, heal)
		return false, err
	}
	if !s.canMaintain(a) {
		return false, upstream.ErrMaintenancePaused
	}
	if !s.cfg.Pool.RecordBalance(login, pool.CreditsSnapshot{
		Remain: remain, Total: total, Expiring: expiring, EarliestAt: at,
		EarliestRemaining: earliest, ExpiryBuckets: poolExpiryBuckets(buckets),
	}, true) {
		return false, upstream.ErrMaintenancePaused
	}
	s.clearAuthHeal(a.UID, login.Gen)
	return true, nil
}

// StartBalanceRefresh keeps the timer available for hot reloads even when initially disabled.
func (s *Scheduler) StartBalanceRefresh(ctx context.Context, interval time.Duration) {
	s.balanceInterval.Store(int64(max(interval, 0)))
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		if interval > 0 {
			s.refreshBalances(ctx, true)
		}
		var logged time.Duration
		for {
			cur := time.Duration(s.balanceInterval.Load())
			if cur != logged {
				log.Printf("scheduler: 余额后台刷新每 %s（暂停中显示 0s）", cur)
				logged = cur
			}
			if cur <= 0 {
				// 被热改暂停：等重排通知（重新启用时唤醒）或退出。
				select {
				case <-ctx.Done():
					return
				case <-s.rearmBalance:
					continue
				}
			}
			wait := cur
			if cur >= 5*time.Second {
				wait += periodicJitter(cur, 0.15, "balance_refresh")
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.rearmBalance:
				timer.Stop() // 间隔已变：立刻按新值重算
			case <-timer.C:
				s.refreshBalances(ctx, true)
			}
		}
	}()
}

// StartTaskSweep 默认暂停，显式开启时才安排下一次扫描。
func (s *Scheduler) StartTaskSweep(ctx context.Context, interval time.Duration) {
	s.sweepInterval.Store(int64(max(interval, 0)))
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		var logged time.Duration
		for {
			cur := time.Duration(s.sweepInterval.Load())
			if cur != logged {
				log.Printf("scheduler: 任务补领清扫每 %s（暂停中显示 0s）", cur)
				logged = cur
			}
			if cur <= 0 {
				// 被热改暂停：等重排通知（重新启用时唤醒）或退出。
				select {
				case <-ctx.Done():
					return
				case <-s.rearmSweep:
					continue
				}
			}
			wait := cur
			if cur >= 5*time.Second {
				wait += periodicJitter(cur, 0.15, "task_sweep")
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.rearmSweep:
				timer.Stop() // 间隔已变：立刻按新值重算
			case <-timer.C:
				s.schedMu.Lock()
				hook := s.cfg.TaskSweepHook
				s.schedMu.Unlock()
				if hook != nil && s.sweepInterval.Load() > 0 {
					hook()
				}
			}
		}
	}()
}

// RunTaskSweepNow 立刻跑一轮任务补领清扫（手动触发/测试用）。
func (s *Scheduler) RunTaskSweepNow() {
	s.schedMu.Lock()
	hook := s.cfg.TaskSweepHook
	s.schedMu.Unlock()
	if hook != nil {
		hook()
	}
}

// SetTaskSweepHook 挂载/替换任务补领清扫回调（panel 构造晚于 scheduler，事后接线）。
func (s *Scheduler) SetTaskSweepHook(fn func()) {
	s.schedMu.Lock()
	s.cfg.TaskSweepHook = fn
	s.schedMu.Unlock()
}

// SetTaskSweepInterval 热改任务补领清扫间隔；<=0 表示暂停循环（面板关闭该开关时）。
func (s *Scheduler) SetTaskSweepInterval(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.sweepInterval.Store(int64(d))
	poke(s.rearmSweep)
}

// SetBalanceInterval 热改余额刷新间隔；<=0 表示暂停循环（面板关闭该开关时）。
func (s *Scheduler) SetBalanceInterval(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.balanceInterval.Store(int64(d))
	poke(s.rearmBalance)
}

// BalanceInterval 当前余额后台刷新间隔（0=暂停）。面板 overview 据此告诉用户
// 「到期提醒」卡片的数据节奏，而不是让 5 秒界面轮询冒充数据新鲜度。
func (s *Scheduler) BalanceInterval() time.Duration {
	return time.Duration(s.balanceInterval.Load())
}

// BalanceRefreshedAt 最近一次后台余额刷新的完成时刻（零值 = 尚未跑过）。
func (s *Scheduler) BalanceRefreshedAt() time.Time {
	if v := s.lastBalanceRefresh.Load(); v != 0 {
		return time.Unix(0, v)
	}
	return time.Time{}
}
