package server

// 报告作业：调度 + HTTP + 宿主发布校验。
//
// 与原链路的关系：原先 reporter 由 agent_triggers 的 on_tool_call 触发（内存队列，
// 重启即丢）。现在发现入库时在同一事务里建作业，由本文件的调度器按租约领取、
// 有界重试；reporter 的 on_tool_call 触发器被跳过（见 scheduler.fireToolCalls）。

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"artex/db"
)

const (
	reportJobTick        = 3 * time.Second
	reportJobConcurrency = 2 // 同时最多两份报告作业：报告是重任务，并发过高会挤占渗透主流程
	reportJobMinChars    = 200
)

// reportJobOwner 是租约标识：同一进程重启后 owner 变化，旧租约由过期时间回收。
var reportJobOwner = func() string {
	host, _ := os.Hostname()
	return fmt.Sprintf("%s/%d", host, os.Getpid())
}()

// ---------- 宿主发布校验 ----------

var placeholderMarkers = []string{"（略）", "(略)", "（省略）", "(省略)", "省略号", "TODO"}

const (
	reportStepMinRunes     = 15
	reportStepPlaceholderN = 60
)

// validateFindingReport 是发布闸门：返回缺失项（空 = 通过）。
//
// 判据全部是结构性的（章节、步骤数、单步信息量、是否给出预期/实际），
// 占位词只作为"短步骤"的旁证，不做全文子串匹配——否则「省略 Token 头」
// 这类正当手法描述会被误判。
func validateFindingReport(report string) []string {
	var missing []string
	if utf8.RuneCountInString(strings.TrimSpace(report)) < reportJobMinChars {
		missing = append(missing, fmt.Sprintf("正文过短（<%d 字符）", reportJobMinChars))
	}
	missing = append(missing, missingReportSections(report)...)
	sec := reportStepSection(report)
	if strings.TrimSpace(sec) == "" {
		missing = append(missing, "复现步骤没有分步骤内容")
		return missing
	}
	steps := splitReportSteps(sec)
	if len(steps) < 2 {
		missing = append(missing, "复现步骤不足 2 步（需要可逐步照做的过程）")
	}
	for i, st := range steps {
		body := strings.TrimSpace(st)
		n := utf8.RuneCountInString(body)
		if n < reportStepPlaceholderN && hasPlaceholderMarker(body) {
			missing = append(missing, fmt.Sprintf("复现第 %d 步是占位描述", i+1))
			continue
		}
		if n < reportStepMinRunes {
			missing = append(missing, fmt.Sprintf("复现第 %d 步内容过短（%d 字符）", i+1, n))
		}
	}
	if !strings.Contains(sec, "预期") && !strings.Contains(sec, "实际") && !strings.Contains(sec, "结果") {
		missing = append(missing, "复现步骤缺少预期/实际结果")
	}
	return missing
}

func hasPlaceholderMarker(s string) bool {
	for _, m := range placeholderMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// splitReportSteps 按三级标题或行首序号切步骤；两种都没有时整段视为一步。
func splitReportSteps(sec string) []string {
	lines := strings.Split(sec, "\n")
	var out []string
	var cur []string
	flush := func() {
		if body := strings.TrimSpace(strings.Join(cur, "\n")); body != "" {
			out = append(out, body)
		}
		cur = nil
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "###") || isOrderedStepLine(t) {
			flush()
			continue
		}
		cur = append(cur, l)
	}
	flush()
	if len(out) == 0 {
		return []string{sec}
	}
	return out
}

func isOrderedStepLine(t string) bool {
	r := []rune(t)
	if len(r) == 0 {
		return false
	}
	i := 0
	for i < len(r) && r[i] >= '0' && r[i] <= '9' {
		i++
	}
	if i == 0 || i > 2 || i >= len(r) {
		return false
	}
	switch r[i] {
	case '.', '、', ')', '）':
		return true
	}
	return false
}

// reportStepSection 截取「复现步骤」这一节（到下一个二级标题为止）。
func reportStepSection(report string) string {
	lines := strings.Split(report, "\n")
	start := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if start < 0 {
			if strings.HasPrefix(t, "## ") && (strings.Contains(t, "复现") || strings.Contains(t, "重现")) {
				start = i + 1
			}
			continue
		}
		if strings.HasPrefix(t, "## ") {
			return strings.Join(lines[start:i], "\n")
		}
	}
	if start >= 0 {
		return strings.Join(lines[start:], "\n")
	}
	return ""
}

// ---------- 调度 ----------

func (s *Server) runFindingReportJobs(ctx context.Context) {
	fmt.Printf("[report-job] scheduler started owner=%s conc=%d tick=%s\n", reportJobOwner, reportJobConcurrency, reportJobTick)
	t := time.NewTicker(reportJobTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tickFindingReportJobs(ctx)
		}
	}
}

func (s *Server) tickFindingReportJobs(ctx context.Context) {
	pg := s.m.pg
	if pg == nil || s.ctx.Err() != nil {
		return
	}
	// 1) 回收租约过期的作业（进程重启/卡死）；连续失败到上限的直接判失败。
	if _, err := pg.RecoverStaleReportJobs(ctx); err != nil {
		return
	}
	// 2) 领取并启动。
	jobs, err := pg.ClaimFindingReportJobs(ctx, reportJobOwner, reportJobConcurrency)
	if err != nil {
		return
	}
	for _, job := range jobs {
		if err := s.startFindingReportJob(ctx, job); err != nil {
			logf := fmt.Sprintf("[report-job #%d] 启动失败: %v", job.ID, err)
			_ = pg.ReleaseReportJob(ctx, job.ID, logf)
		}
	}
}

// startFindingReportJob 把一份作业变成一次 reporter 会话。
func (s *Server) startFindingReportJob(ctx context.Context, job *db.FindingReportJob) error {
	pg := s.m.pg
	f, err := pg.GetFinding(job.FindingID)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("漏洞不存在")
	}
	if f.Report != "" && f.ReportEvidenceVersion == f.EvidenceVersion && job.EvidenceVersion == f.EvidenceVersion {
		// 报告已经是当前证据版本的：收尾，别再花模型额度。
		return pg.MarkReportJobCompleted(ctx, job.ID, 0)
	}
	nodeID := int64(0)
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	msg := reportJobMessage(job, job.FindingID, nodeID, f.EvidenceVersion)
	title := fmt.Sprintf("报告撰写 · 漏洞 #%d", job.FindingID)
	var desc, goal string
	if taskID > 0 {
		if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
			desc, goal = t.Description, t.Goal
		}
	}
	// mergeable=false：每份作业是一个独立漏洞的报告，不能被合并成一次会话。
	if !s.StartTriggeredRun("reporter", title, msg, taskID, false, desc, goal) {
		return fmt.Errorf("reporter 会话无法启动（agent 未就绪）")
	}
	return nil
}

// reportJobMessage 拼出作业上下文；复用 reporter 的既有触发文案保证指令一致。
func reportJobMessage(job *db.FindingReportJob, findingID, nodeID, evidenceVersion int64) string {
	head := fmt.Sprintf("【报告作业 #%d】这是系统为该漏洞创建的报告作业（证据版本 %d）。\n"+
		"独立漏洞记录 ID finding_id=%d；探索节点 ID node_id=%d（get_task_node_detail / update_finding_report 用 node_id）。\n\n",
		job.ID, job.EvidenceVersion, findingID, nodeID)
	body := "请按你的职责撰写详细报告，并调用 update_finding_report(finding_id=node_id, report, evidence_version) 保存。\n" +
		"若该漏洞已绑定真实流量，报告里必须有 `### 已绑定真实流量` 小节，逐条列出报文的方法/路径/状态码，并说明它证明了什么。\n" +
		"发布前系统会做结构校验：必须包含 漏洞概述/影响与危害/复现步骤/证据/修复建议，且复现步骤要分步、不得用省略号或占位；\n" +
		"不达标时报告会保存为「待补证」草稿而**不会**替换正式报告，你可以补齐后再次提交。\n"
	if evidenceVersion > 0 {
		body += fmt.Sprintf("当前证据版本 = %d；保存时必须原样传入。\n", evidenceVersion)
	}
	return head + body
}

// completeReportJobAfterSave 在报告落库成功后收尾作业。
func (s *Server) completeReportJobAfterSave(ctx context.Context, findingID, conversationID int64) {
	if job, err := s.m.pg.ActiveReportJobForFinding(ctx, findingID); err == nil && job != nil {
		_ = s.m.pg.MarkReportJobCompleted(ctx, job.ID, conversationID)
	}
}

// ---------- HTTP ----------

// findingReportJob GET /api/findings/{id}/report-job
func (s *Server) findingReportJob(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "漏洞 id 无效")
		return
	}
	job, err := pg.ReportJobForFinding(r.Context(), id)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"job": job})
}

// listFindingReportJobs GET /api/finding-report-jobs?task_id=&limit=
func (s *Server) listFindingReportJobs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var taskID int64
	if v := strings.TrimSpace(r.URL.Query().Get("task_id")); v != "" {
		taskID, _ = strconv.ParseInt(v, 10, 64)
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := pg.ListFindingReportJobs(r.Context(), taskID, limit)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	counts, err := pg.ReportJobCounts(r.Context(), taskID)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"jobs": jobs, "counts": counts})
}

// retryFindingReportJob POST /api/finding-report-jobs/{id}/retry
func (s *Server) retryFindingReportJob(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "作业 id 无效")
		return
	}
	if err := pg.RetryReportJob(r.Context(), id); err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// cancelFindingReportJob POST /api/finding-report-jobs/{id}/cancel
func (s *Server) cancelFindingReportJob(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "作业 id 无效")
		return
	}
	if err := pg.CancelReportJob(r.Context(), id); err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// backfillFindingReportJobs POST /api/finding-report-jobs/backfill
// body: {task_id, dry_run, limit(≤20)} —— 为历史缺报告/待完善的漏洞补建作业。
func (s *Server) backfillFindingReportJobs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID int64 `json:"task_id"`
		DryRun bool  `json:"dry_run"`
		Limit  int   `json:"limit"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.Limit <= 0 || req.Limit > 20 {
		req.Limit = 20
	}
	cands, err := pg.BackfillReportJobCandidates(r.Context(), req.TaskID, req.Limit)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	created := []int64{}
	skipped := 0
	for _, c := range cands {
		if req.DryRun {
			continue
		}
		isNew, err := pg.CreateReportJob(c.FindingID, c.EvidenceVersion)
		if err != nil {
			continue
		}
		if isNew {
			created = append(created, c.FindingID)
		} else {
			skipped++
		}
	}
	writeJSON(w, 200, map[string]any{
		"candidates": len(cands),
		"created":    created,
		"skipped":    skipped,
		"dry_run":    req.DryRun,
	})
}

// reportJobCounts GET /api/finding-report-jobs/counts?task_id=
func (s *Server) reportJobCounts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var taskID int64
	if v := strings.TrimSpace(r.URL.Query().Get("task_id")); v != "" {
		taskID, _ = strconv.ParseInt(v, 10, 64)
	}
	counts, err := pg.ReportJobCounts(r.Context(), taskID)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, counts)
}
