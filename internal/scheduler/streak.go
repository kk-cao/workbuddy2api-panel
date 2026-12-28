// streak.go 连登管家：签到排程后自动检查连登兑换档位 → 可兑换即兑换 → 按抽奖次数抽奖。
//
// 背景（2026-09-12）：成长中心连登档位（7d/14d/28d）按连续登录天数解锁，兑换发
// credit/energy/补签卡/抽奖次数；抽奖次数只能从兑换获得。兑换按钮在 UI 上恒可点，
// 但未解锁时服务端 403「连续登录天数不足」——所以放在每日签到后跑一遍（幂等），
// 到天数那天自动完成「兑换 → 抽奖」闭环，无需人工盯。
package scheduler

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func streakStopped(err error) bool {
	return upstream.StopFollowups(err)
}

// streakAccountDelay 排程错峰路径下连登管家账号间平滑间隔，避免签到错峰结束后瞬间连发多组 RPC。
var streakAccountDelay = 2 * time.Second

// RunStreakBonusNow 对所有可用账号执行连登兑换 + 抽奖（幂等：locked/无次数自动跳过）。
// 由面板手动触发；排程签到末尾按本轮签到拒绝记录跳过对应账号。
func (s *Scheduler) RunStreakBonusNow() {
	s.runStreakBonus(context.Background(), false, nil)
}

func (s *Scheduler) runStreakBonus(ctx context.Context, pace bool, refused map[string]bool) {
	first := true
	for _, st := range s.cfg.Pool.List() {
		if ctx.Err() != nil {
			return
		}
		if st.Disabled || refused[st.UID] {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.AccessTokenValue() == "" {
			continue
		}
		if a.IsGlobal() {
			continue // D4 门控：global 无 CN 任务体系，不发起任何上游调用
		}
		if a.IsEnterpriseSession() {
			continue // 企业版 / 企业切换会话门控：无成长体系（/activity/growth/streak 企业号 403；切换会话 200 但不计分）
		}
		if pace && !first {
			if !sleepCtx(ctx, streakAccountDelay) {
				return
			}
		}
		if !s.canMaintain(a) {
			continue
		}
		first = false
		// 自动签到各账号独立，手动批次仍保持遇拒即止。
		if streakStopped(s.streakBonusAccount(a)) && refused == nil {
			return
		}
	}
}

// streakBonusAccount 单账号：补签保连登 → 礼包/补偿 → 兑换所有已解锁档位 → 抽完所有 chances。
func (s *Scheduler) streakBonusAccount(a *auth.Auth) error {
	// 0. 补签保连登：昨日漏签且有补签卡则补上（连续天数一断就要重攒 7 天）。
	if err := s.makeupYesterday(a); streakStopped(err) {
		return err
	}
	// 0.5 礼包/补偿（每号一次，无则业务错误静默跳过）。
	if credit, err := s.cfg.Upstream.ClaimGift(a); err == nil {
		log.Printf("streak-bonus %s: 🎊 新手礼包 +%dc", logfmt.Label(a.UID, a.NicknameValue()), credit)
	} else if streakStopped(err) {
		return err
	}
	// 补偿改为「先查状态 → 待领才领」（issue #189）：旧写法 `if credit, err :=
	// ClaimCompensation(...); err == nil` 把「没有补偿」「已经领过」与「领取真的
	// 失败」压成同一形态，补偿带截止日（实测那次为 10/22）时签到一旦停摆就静默
	// 过期。现在无待领不记日志，但状态查询失败与领取失败一律显式告警。
	if err := s.streakCompensation(a); streakStopped(err) {
		return err
	}

	full, err := s.cfg.Upstream.GrowthStreakFull(a)
	if err != nil {
		log.Printf("streak-bonus %s: %v", logfmt.Label(a.UID, a.NicknameValue()), err)
		return err
	}
	statuses := map[string]string{
		"7d":  full.RedemptionStatus.Tier7dStatus,
		"14d": full.RedemptionStatus.Tier14dStatus,
		"28d": full.RedemptionStatus.Tier28dStatus,
	}
	for _, tier := range full.RedemptionStatus.Tiers {
		status := statuses[tier.Tier]
		if status == "locked" || status == "claimed" {
			continue
		}
		if err := s.cfg.Upstream.GrowthRedeemTier(a, tier.Tier); err != nil {
			// 明确拒绝时不能再兑换其他档位或抽奖。
			log.Printf("streak-bonus %s: redeem %s: %v", logfmt.Label(a.UID, a.NicknameValue()), tier.Tier, err)
			if streakStopped(err) {
				return err
			}
			continue
		}
		log.Printf("streak-bonus %s: ★ 兑换 %s 档（+%dc +%de 卡×%d 抽奖×%d）",
			a.UID, tier.Tier, tier.Credit, tier.Energy, tier.Cards, tier.Chances)
	}
	// 抽奖：按当前 chances 全抽完（兑换刚发的次数已在服务端累加）。
	chances, err := s.cfg.Upstream.LotteryChances(a)
	if err != nil {
		log.Printf("streak-bonus %s: lottery summary: %v", logfmt.Label(a.UID, a.NicknameValue()), err)
		return err
	}
	for i := 0; i < chances; i++ {
		raw, err := s.cfg.Upstream.LotteryDraw(a)
		if err != nil {
			log.Printf("streak-bonus %s: draw: %v", logfmt.Label(a.UID, a.NicknameValue()), err)
			return err
		}
		log.Printf("streak-bonus %s: 🎲 第%d抽 %s", logfmt.Label(a.UID, a.NicknameValue()), i+1, compactJSON(raw))
	}
	if chances > 0 {
		log.Printf("streak-bonus %s: 抽奖完成 %d 次", logfmt.Label(a.UID, a.NicknameValue()), chances)
	}
	return nil
}

// claimOne 只返回错误文本。这里保留原始错误，避免按日志文本判断是否继续。
func (s *Scheduler) streakCompensation(a *auth.Auth) error {
	label := logfmt.Label(a.UID, a.NicknameValue())
	st, err := s.cfg.Upstream.GetCompensationStatus(a)
	if err != nil {
		log.Printf("compensation %s: 查状态失败: %v", label, err)
		return err
	}
	if !st.Pending() {
		return nil
	}
	credit, err := s.cfg.Upstream.ClaimCompensation(a)
	if err != nil {
		log.Printf("compensation %s: 待领 %dc 但领取失败: %v", label, st.CreditNum, err)
		return err
	}
	log.Printf("compensation %s: 🎊 补偿领取 +%dc（截止 %s）", label, credit, st.EndTime)
	return nil
}

// compactJSON 裁剪奖品载荷（日志单行可读）。
func compactJSON(raw json.RawMessage) string {
	s := string(raw)
	if len(s) > 220 {
		return s[:220] + "…"
	}
	return s
}

// makeupYesterday 昨日漏签且有补签卡时自动补签（保住连登连续天数）。
// 无卡或无漏签时跳过，保留上游错误供调用方识别明确拒绝。
func (s *Scheduler) makeupYesterday(a *auth.Auth) error {
	missed, err := s.cfg.Upstream.HeatmapYesterdayMissed(a)
	if err != nil || !missed {
		return err
	}
	full, err := s.cfg.Upstream.GrowthStreakFull(a)
	if err != nil || full.MakeupCards.Balance <= 0 {
		return err
	}
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := s.cfg.Upstream.UseMakeupCard(a, yesterday); err != nil {
		log.Printf("streak-bonus %s: 补签 %s 失败: %v", logfmt.Label(a.UID, a.NicknameValue()), yesterday, err)
		return err
	}
	log.Printf("streak-bonus %s: ★ 已用补签卡补签 %s（保连登）", logfmt.Label(a.UID, a.NicknameValue()), yesterday)
	return nil
}
