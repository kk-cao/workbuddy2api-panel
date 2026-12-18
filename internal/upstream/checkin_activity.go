// checkin_activity.go 签到活动状态查询（POST /billing/meter/checkin-activity-status）。
package upstream

import (
	"encoding/json"
	"net/http"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

const (
	checkinActivityPath   = "/billing/meter/checkin-activity-status"
	checkinActivityPathV2 = "/v2/billing/meter/checkin-activity-status"
)

// CheckinActivity 签到活动状态。
type CheckinActivity struct {
	Active          bool   `json:"active"`
	TodayCheckedIn  bool   `json:"today_checked_in"`
	StreakDays      int64  `json:"streak_days"`
	DailyCredit     int64  `json:"daily_credit"`
	BonusCredit     int64  `json:"bonus_credit,omitempty"`
	TodayCredit     int64  `json:"today_credit"`
	WeekCheckinDays int64  `json:"week_checkin_days"`
	TotalCredits    int64  `json:"total_credits"`
	EndTime         string `json:"end_time"`
}

// EffectiveCredit 返回当日签到应得积分，优先 TodayCredit，缺失时回落 DailyCredit + BonusCredit。
func (s CheckinActivity) EffectiveCredit() int64 {
	if s.TodayCredit > 0 {
		return s.TodayCredit
	}
	return s.DailyCredit + s.BonusCredit
}

func (c *Client) checkinActivityPaths(a *auth.Auth) []string {
	if c.globalOn(a) {
		return []string{checkinActivityPath, checkinActivityPathV2}
	}
	return []string{checkinActivityPathV2}
}

// GetCheckinActivityStatus 只读查询签到活动状态（不参与任何账号惩罚）。
func (c *Client) GetCheckinActivityStatus(a *auth.Auth) (CheckinActivity, error) {
	data, err := c.billingMeterJSON(a, c.checkinActivityPaths(a), http.MethodPost, map[string]any{})
	if err != nil {
		return CheckinActivity{}, err
	}
	var raw struct {
		Active          *bool  `json:"active"`
		TodayCheckedIn  bool   `json:"today_checked_in"`
		StreakDays      int64  `json:"streak_days"`
		DailyCredit     int64  `json:"daily_credit"`
		BonusCredit     int64  `json:"bonus_credit"`
		TodayCredit     int64  `json:"today_credit"`
		WeekCheckinDays int64  `json:"week_checkin_days"`
		TotalCredits    int64  `json:"total_credits"`
		EndTime         string `json:"end_time"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return CheckinActivity{}, err
	}
	// Active 兼容缺省：仅当上游明确返回 active=false 时判定为未开启。
	active := raw.Active == nil || *raw.Active
	return CheckinActivity{
		Active:          active,
		TodayCheckedIn:  raw.TodayCheckedIn,
		StreakDays:      raw.StreakDays,
		DailyCredit:     raw.DailyCredit,
		BonusCredit:     raw.BonusCredit,
		TodayCredit:     raw.TodayCredit,
		WeekCheckinDays: raw.WeekCheckinDays,
		TotalCredits:    raw.TotalCredits,
		EndTime:         raw.EndTime,
	}, nil
}
