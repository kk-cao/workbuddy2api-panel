package main

import "testing"

func TestAggregateResourceAccountsMixedUnits(t *testing.T) {
	// 混有 point 非积分包时不得用 TotalDosage 覆盖过滤后的积分总额。
	remain, used, size, packs := aggregateResourceAccounts(9999, []resourcePackage{
		{CapacityUnit: "credits", CycleCapacitySize: 100, CycleCapacityRemain: 80},
		{CapacityUnit: "point", CycleCapacitySize: 500, CycleCapacityRemain: 500},
	})
	if remain != 80 || used != 20 || size != 100 || packs != 1 {
		t.Fatalf("mixed got remain=%d used=%d size=%d packs=%d, want 80/20/100/1", remain, used, size, packs)
	}

	// 全为积分包时仍保留 TotalDosage 下限语义。
	remain2, used2, size2, packs2 := aggregateResourceAccounts(250, []resourcePackage{
		{CapacityUnit: "", CycleCapacitySize: 100, CycleCapacityRemain: 80},
	})
	if remain2 != 80 || used2 != 170 || size2 != 250 || packs2 != 1 {
		t.Fatalf("credits-only got remain=%d used=%d size=%d packs=%d, want 80/170/250/1", remain2, used2, size2, packs2)
	}
}
