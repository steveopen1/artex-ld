package db

import (
	"context"
	"testing"
)

// TestClaimReportJobsRespectsGlobalConcurrency 锁住「并发上限是全局的」这条契约。
//
// 曾经 limit 只被当成 SQL 的 LIMIT（每轮领取条数），于是 3 秒一轮的 tick 会不断
// 追加领取：一次历史回填实测瞬间堆到 62 个并发报告作业，LLM 出口直接被打满。
// 现在领取前先扣掉仍在租约内的 running，所以第二、第三次领取必须领不到。
func TestClaimReportJobsRespectsGlobalConcurrency(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()

	// 造 4 个待领作业（各自独立漏洞，避免幂等键冲突）。
	var ids []int64
	for i := 0; i < 4; i++ {
		fid, err := d.AddFinding(0, 0, "conc-test", "并发上限测试", "low", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatalf("AddFinding: %v", err)
		}
		f := fid
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM finding_report_jobs WHERE finding_id=$1`, f)
			_, _ = d.DeleteFinding(f)
		})
		ids = append(ids, fid)
	}
	t.Cleanup(func() {
		for _, f := range ids {
			_, _ = d.Exec(`DELETE FROM finding_report_jobs WHERE finding_id=$1`, f)
		}
	})

	first, err := d.ClaimFindingReportJobs(ctx, "conc-test-a", 2)
	if err != nil {
		t.Fatalf("首次领取: %v", err)
	}
	if len(first) == 0 {
		t.Skip("库里没有可领作业（可能被其它用例或线上实例抢先领走）")
	}
	t.Cleanup(func() {
		for _, j := range first {
			_ = d.ReleaseReportJob(ctx, j.ID, "test cleanup")
		}
	})

	// 此刻并发已满，第二轮必须领到 0 个（旧实现会再领 2 个）。
	again, err := d.ClaimFindingReportJobs(ctx, "conc-test-b", 2)
	if err != nil {
		t.Fatalf("二次领取: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("并发上限失效：已有 %d 个 running，第二轮又领了 %d 个", len(first), len(again))
	}
}
