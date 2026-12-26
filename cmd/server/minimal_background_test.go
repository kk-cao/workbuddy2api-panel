package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/livecfg"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestMinimalBackgroundUpgradeAndHotReload(t *testing.T) {
	const legacy = `{"api_key":"test","global":{"enabled":false},"schedule":{
		"checkin_hours":[9,21],"balance_refresh_minutes":5,"task_sweep_enabled":true,
		"growth_enabled":true,"travel_enabled":true,"activity_enabled":true,
		"blackcat_enabled":true,"include_disabled_in_tasks":true,"keepalive_hours":[22]}}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		s := c.Schedule
		if !s.MinimalBackground || !s.CheckinEnabled || len(s.CheckinHours) != 1 || s.CheckinHours[0] != 9 ||
			!s.KeepaliveEnabled || len(s.KeepaliveHours) != 1 || s.KeepaliveHours[0] != 22 ||
			s.GrowthEnabled || s.ActivityEnabled || s.TravelEnabled || s.BlackcatEnabled ||
			s.TaskSweepEnabled || s.IncludeDisabledInTasks || c.TaskSweepInterval != 0 || c.Global.Enabled ||
			c.BalanceRefreshInterval != 30*time.Minute {
			t.Fatalf("unexpected effective schedule %+v", s)
		}
	}
	check()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != legacy {
		t.Fatal("loading rewrote the source config")
	}
	pl := pool.New("")
	defer pl.Close()
	sch := scheduler.New(scheduler.Config{Pool: pl})
	live := livecfg.New(livecfg.Snapshot{APIKey: "test"})
	_, err = saveConfig([]byte(`{"schedule":{"growth_enabled":true,"balance_refresh_minutes":1}}`), path, live, pl, upstream.New(), sch)
	if err != nil {
		t.Fatal(err)
	}
	check()
	if sch.BalanceInterval() != 30*time.Minute {
		t.Fatal("hot save bypassed minimum interval")
	}
}

func TestMinimalBackgroundHonorsOptOutAndLongerIntervals(t *testing.T) {
	c, err := ParseConfig([]byte(`{"schedule":{"balance_refresh_minutes":60,"checkin_hours":[11,18],"keepalive_enabled":false}}`))
	if err != nil || c.BalanceRefreshInterval != time.Hour || c.Schedule.KeepaliveEnabled ||
		len(c.Schedule.CheckinHours) != 1 || c.Schedule.CheckinHours[0] != 11 {
		t.Fatal("overrode a stricter setting", err)
	}
	if _, err := ParseConfig([]byte(`{"schedule":{"checkin_hours":[9,27]}}`)); err == nil {
		t.Fatal("hidden invalid second hour")
	}
	c, err = ParseConfig([]byte(`{"schedule":{"minimal_background":false,"task_sweep_enabled":true,
		"travel_enabled":true,"checkin_hours":[9,21],"include_disabled_in_tasks":true}}`))
	if err != nil || c.TaskSweepInterval != 15*time.Minute || !c.Schedule.TravelEnabled ||
		len(c.Schedule.CheckinHours) != 2 || c.Schedule.IncludeDisabledInTasks {
		t.Fatal("explicit config not respected", err)
	}
}
