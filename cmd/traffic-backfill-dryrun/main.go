// traffic-backfill-dryrun：评估「历史漏洞能否回填流量绑定」，只读、不写库。
//
// 为什么先 dry-run：绑定是不可逆的一次性写入，且原设计明确"不根据历史文字猜测补绑"。
// 这里用生产同款的 traffic.ResolveSteps（method+path → query/body/响应特征逐级收窄）
// 对给定时间窗做匹配，只统计命中率，不落任何数据。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"artex/config"
	"artex/db"
	"artex/evidence"
	"artex/traffic"
)

type step struct {
	Request  string `json:"request"`
	Response string `json:"response"`
}

type repro struct {
	EntryPoint string `json:"entry_point"`
	Steps      []step `json:"steps"`
}

func main() {
	trafficDir := flag.String("traffic", "/tmp/demo-data/traffic", "traffic 数据目录（apply 需含 _blobs 才能取报文快照）")
	evidenceDir := flag.String("evidence", "/tmp/demo-data/evidence", "证据快照落盘目录（仅 apply）")
	limit := flag.Int("limit", 0, "最多评估多少条（0 = 全部）")
	apply := flag.Bool("apply", false, "真正写入绑定（默认只统计）；会连锁生成报告作业")
	flag.Parse()

	dsn, source, err := config.PostgresDSN()
	if err != nil {
		fail("读取 DSN 失败: %v", err)
	}
	fmt.Printf("DB: %s\n", source)
	pg, err := db.Open(dsn)
	if err != nil {
		fail("连接 PG 失败: %v", err)
	}
	defer pg.Close()

	tr, err := traffic.Open(*trafficDir, "127.0.0.1:0")
	if err != nil {
		fail("打开 traffic 索引失败: %v", err)
	}
	defer tr.Close()

	var store *evidence.Store
	if *apply {
		if err := os.MkdirAll(*evidenceDir, 0o755); err != nil {
			fail("创建证据目录失败: %v", err)
		}
		store = evidence.New(pg, tr, *evidenceDir)
	}

	q := `SELECT f.id, COALESCE(f.task_id,0), f.created_at, f.reproduction::text,
             COALESCE(t.first_run_at, t.created_at)
      FROM findings f LEFT JOIN tasks t ON t.id = f.task_id
      WHERE f.reproduction IS NOT NULL AND f.reproduction::text NOT IN ('{}','null')
        AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id = f.id)
      ORDER BY f.id`
	if *limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", *limit)
	}
	rows, err := pg.Query(q)
	if err != nil {
		fail("查询失败: %v", err)
	}
	type item struct {
		id       int64
		taskID   int64
		created  time.Time
		raw      string
		windowAt time.Time
	}
	var items []item
	for rows.Next() {
		var it item
		var win *time.Time
		if err := rows.Scan(&it.id, &it.taskID, &it.created, &it.raw, &win); err != nil {
			rows.Close()
			fail("扫描失败: %v", err)
		}
		if win != nil {
			it.windowAt = *win
		} else {
			it.windowAt = it.created
		}
		items = append(items, it)
	}
	rows.Close()

	ctx := context.Background()
	_ = ctx
	resolvedFindings, totalSteps, resolvedSteps, applied := 0, 0, 0, 0
	byTask := map[int64][2]int{} // taskID -> [有命中, 无命中]
	var samples []string
	for _, it := range items {
		var r repro
		if json.Unmarshal([]byte(it.raw), &r) != nil || len(r.Steps) == 0 {
			continue
		}
		refs := make([]traffic.StepRef, len(r.Steps))
		for i, s := range r.Steps {
			refs[i] = traffic.StepRef{Request: s.Request, Response: s.Response}
		}
		ids := tr.ResolveSteps(it.windowAt.Unix(), time.Now().Unix(), refs)
		hit := 0
		for _, id := range ids {
			if id != "" {
				hit++
			}
		}
		totalSteps += len(ids)
		resolvedSteps += hit
		if *apply && hit > 0 {
			refs := make([]db.TrafficRef, 0, hit)
			for i, id := range ids {
				if id == "" {
					continue
				}
				role := "supporting"
				if len(refs) == 0 {
					role = "proof" // 复现的第一步作为结论证据，其余按佐证
				}
				refs = append(refs, db.TrafficRef{TrafficID: id, Role: role, Note: fmt.Sprintf("历史回填：复现第 %d 步", i+1)})
			}
			if _, err := store.Bind(ctx, it.id, refs); err != nil {
				fmt.Printf("  ✗ finding#%d 绑定失败: %v\n", it.id, err)
			} else {
				applied++
				fmt.Printf("  ✓ finding#%d 绑定 %d 条证据\n", it.id, len(refs))
			}
		}
		if hit > 0 {
			resolvedFindings++
			byTask[it.taskID] = [2]int{byTask[it.taskID][0] + 1, byTask[it.taskID][1]}
			if len(samples) < 8 {
				samples = append(samples, fmt.Sprintf("  finding#%d task#%d：%d/%d 步命中", it.id, it.taskID, hit, len(ids)))
			}
		} else {
			byTask[it.taskID] = [2]int{byTask[it.taskID][0], byTask[it.taskID][1] + 1}
		}
	}

	mode := "Dry-run（未写任何数据）"
	if *apply {
		mode = "APPLY（已写入绑定）"
	}
	fmt.Printf("\n=== %s ===\n", mode)
	fmt.Printf("评估漏洞：%d 条\n", len(items))
	fmt.Printf("可回填（≥1 步命中）：%d 条（%.1f%%）\n", resolvedFindings, pct(resolvedFindings, len(items)))
	fmt.Printf("步骤命中：%d / %d（%.1f%%）\n", resolvedSteps, totalSteps, pct(resolvedSteps, totalSteps))
	if *apply {
		fmt.Printf("实际写入成功：%d 条\n", applied)
	}
	fmt.Printf("\n按任务：\n")
	for tid, c := range byTask {
		fmt.Printf("  task#%-3d 可回填 %d / 不可回填 %d\n", tid, c[0], c[1])
	}
	if len(samples) > 0 {
		fmt.Printf("\n命中样本：\n")
		for _, s := range samples {
			fmt.Println(s)
		}
	}
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) * 100 / float64(b)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
