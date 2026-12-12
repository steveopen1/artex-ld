package db

// 报告作业（finding 级）：持久化"发现 → 报告"的作业记录。
//
// 为什么需要它：原先是 agent_triggers 的 on_tool_call 监听 report_finding，每来一个漏洞
// 就在内存队列里起一个 reporter 会话 —— 进程重启后队列丢失、没有幂等键（同一漏洞
// 可能被重复写）、没有有界重试、也没有"待补证"这个中间态。
//
// 现在：作业落库（与发现同事务创建），调度器带租约领取、失败有界退避重试、
// 证据版本变化时旧作业淘汰（superseded）、报告不达标时保留草稿进 need_evidence
// 且**不覆盖**正式报告正文。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	ReportJobQueued       = "queued"        // 等待生成
	ReportJobRunning      = "running"       // 生成中
	ReportJobNeedEvidence = "need_evidence" // 待补证（有草稿，但不覆盖正式正文）
	ReportJobCompleted    = "completed"     // 完成
	ReportJobFailed       = "failed"        // 失败（重试耗尽）
	ReportJobCancelled    = "cancelled"     // 取消
	ReportJobSuperseded   = "superseded"    // 证据版本已更新，被淘汰
)

// ReportJobLease 是作业租约时长：超过这个时间没续上的 running 作业会被回收重排。
const ReportJobLease = 120 * time.Second

// FindingReportJob 是一份报告作业。
type FindingReportJob struct {
	ID              int64      `json:"id"`
	FindingID       int64      `json:"finding_id"`
	TaskID          *int64     `json:"task_id,omitempty"`
	EvidenceVersion int64      `json:"evidence_version"`
	Status          string     `json:"status"`
	Attempts        int        `json:"attempts"`
	MaxAttempts     int        `json:"max_attempts"`
	NextRetryAt     *time.Time `json:"next_retry_at,omitempty"`
	ConversationID  *int64     `json:"conversation_id,omitempty"`
	Error           string     `json:"error"`
	Missing         string     `json:"missing"`
	HasDraft        bool       `json:"has_draft"`
	CreatedAt       time.Time  `json:"created_at"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

const reportJobCols = `id, finding_id, task_id, evidence_version, status, attempts, max_attempts,
next_retry_at, conversation_id, error, missing, (draft <> ''), created_at, started_at, finished_at`

func scanReportJob(sc interface{ Scan(...any) error }) (*FindingReportJob, error) {
	j := &FindingReportJob{}
	var taskID, convID sql.NullInt64
	var next, started, finished sql.NullTime
	if err := sc.Scan(&j.ID, &j.FindingID, &taskID, &j.EvidenceVersion, &j.Status, &j.Attempts,
		&j.MaxAttempts, &next, &convID, &j.Error, &j.Missing, &j.HasDraft, &j.CreatedAt, &started, &finished); err != nil {
		return nil, err
	}
	if taskID.Valid {
		v := taskID.Int64
		j.TaskID = &v
	}
	if convID.Valid {
		v := convID.Int64
		j.ConversationID = &v
	}
	if next.Valid {
		v := next.Time
		j.NextRetryAt = &v
	}
	if started.Valid {
		v := started.Time
		j.StartedAt = &v
	}
	if finished.Valid {
		v := finished.Time
		j.FinishedAt = &v
	}
	return j, nil
}

// createReportJobTx 在事务内为某个 (finding, evidence_version) 建作业。
// 幂等：同一证据版本已存在作业时什么都不做（ON CONFLICT DO NOTHING）。
func createReportJobTx(tx *sql.Tx, findingID, evidenceVersion int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // 漏洞已不存在：不建作业，也不算错误
		}
		return err
	}
	var tid any
	if taskID.Valid {
		tid = taskID.Int64
	}
	_, err := tx.Exec(`INSERT INTO finding_report_jobs(finding_id, task_id, evidence_version)
VALUES ($1,$2,$3) ON CONFLICT (finding_id, evidence_version) DO NOTHING`, findingID, tid, evidenceVersion)
	return err
}

// CreateReportJob 非事务版本（回填/手工补作业用）。
func (d *DB) CreateReportJob(findingID, evidenceVersion int64) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var before int64
	if err := tx.QueryRow(`SELECT count(*) FROM finding_report_jobs WHERE finding_id=$1 AND evidence_version=$2`,
		findingID, evidenceVersion).Scan(&before); err != nil {
		return false, err
	}
	if err := createReportJobTx(tx, findingID, evidenceVersion); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return before == 0, nil
}

// supersedeReportJobsTx 淘汰同一漏洞的其它活跃作业（证据版本变了）。
func supersedeReportJobsTx(tx *sql.Tx, findingID, keepVersion int64) error {
	_, err := tx.Exec(`UPDATE finding_report_jobs SET status='superseded', finished_at=now(),
error=CASE WHEN error='' THEN '证据已更新，旧版本报告作业被淘汰' ELSE error END
WHERE finding_id=$1 AND evidence_version<>$2 AND status IN ('queued','running','failed','need_evidence')`,
		findingID, keepVersion)
	return err
}

// ClaimFindingReportJobs 领取可执行的作业：queued，或失败但未耗尽重试且到点的。
// 使用租约 + SKIP LOCKED：多实例/多 tick 不会重复领同一份。
func (d *DB) ClaimFindingReportJobs(ctx context.Context, owner string, limit int) ([]*FindingReportJob, error) {
	if limit <= 0 {
		limit = 1
	}
	// limit 是「全局并发上限」而不是「每轮领取条数」：只把它当 LIMIT 用的话，
	// 3 秒一轮的 tick 会不断追加领取，running 数量没有上界（实测一次回填瞬间堆到 62 个）。
	// 这里先扣掉仍在租约内的 running，再决定这一轮还能领几个。
	var active int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM finding_report_jobs
		WHERE status='running' AND lease_until IS NOT NULL AND lease_until > now()`).Scan(&active); err != nil {
		return nil, err
	}
	if active >= limit {
		return nil, nil
	}
	limit -= active
	rows, err := d.QueryContext(ctx, `
WITH picked AS (
    SELECT id FROM finding_report_jobs
    WHERE (status='queued' AND (next_retry_at IS NULL OR next_retry_at <= now()))
       OR (status='failed' AND attempts < max_attempts AND next_retry_at IS NOT NULL AND next_retry_at <= now())
    ORDER BY id
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
UPDATE finding_report_jobs j
SET status='running', attempts=j.attempts+1,
    lease_owner=$1, lease_until=now() + ($3::double precision * interval '1 second'),
    started_at=COALESCE(j.started_at, now()), error=''
FROM picked
WHERE j.id = picked.id
RETURNING `+reportJobColsQualified, owner, limit, int(ReportJobLease.Seconds()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingReportJob{}
	for rows.Next() {
		j, err := scanReportJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// RecoverStaleReportJobs 回收租约过期的 running 作业（服务重启 / 进程卡死）。
// 重启不消耗额外重试次数之外的惩罚：attempts 在领取时已经 +1，所以连续崩溃仍会
// 被 max_attempts 兜住，不会无限重启。
func (d *DB) RecoverStaleReportJobs(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='queued', lease_owner='', lease_until=NULL
WHERE status='running' AND (lease_until IS NULL OR lease_until < now())`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// MarkReportJobCompleted 标记完成；conversationID>0 时记录关联会话。
func (d *DB) MarkReportJobCompleted(ctx context.Context, id int64, conversationID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='completed', finished_at=now(), lease_owner='', lease_until=NULL, error='', missing=''
WHERE id=$1 AND status IN ('queued','running')`, id)
	if err != nil {
		return err
	}
	if conversationID > 0 {
		_, err = d.ExecContext(ctx, `UPDATE finding_report_jobs SET conversation_id=$2 WHERE id=$1`, id, conversationID)
	}
	return err
}

// MarkReportJobNeedEvidence 报告不达标：保留草稿 + 缺口说明，状态置待补证。
// 正式报告正文不会被这份草稿覆盖（由调用方保证：只有校验通过才写 findings.report）。
func (d *DB) MarkReportJobNeedEvidence(ctx context.Context, id int64, draft, missing string) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='need_evidence', draft=$2, missing=$3, finished_at=now(),
    lease_owner='', lease_until=NULL, error=''
WHERE id=$1`, id, draft, missing)
	return err
}

// ReleaseReportJob 会话结束但没拿到达标报告时调用：按尝试次数决定重试还是失败。
// 退避：30s / 60s / 90s（有界，最多 3 次）。
func (d *DB) ReleaseReportJob(ctx context.Context, id int64, reason string) error {
	var attempts, maxAttempts int
	if err := d.QueryRowContext(ctx, `SELECT attempts, max_attempts FROM finding_report_jobs WHERE id=$1`, id).
		Scan(&attempts, &maxAttempts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if attempts >= maxAttempts {
		_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='failed', finished_at=now(), lease_owner='', lease_until=NULL, error=$2
WHERE id=$1`, id, truncateText(reason, 500))
		return err
	}
	backoff := time.Duration(attempts*30) * time.Second
	_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='failed', next_retry_at=now() + ($2::double precision * interval '1 second'),
    lease_owner='', lease_until=NULL, error=$3
WHERE id=$1`, id, int(backoff.Seconds()), truncateText(reason, 500))
	return err
}

// CancelReportJob 取消作业：会话即使继续跑完也无法再写入报告（写入前会校验作业状态）。
func (d *DB) CancelReportJob(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='cancelled', finished_at=now(), lease_owner='', lease_until=NULL
WHERE id=$1 AND status IN ('queued','running','failed','need_evidence')`, id)
	return err
}

// RetryReportJob 人工重试：重置尝试次数并立刻可领。
func (d *DB) RetryReportJob(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_report_jobs
SET status='queued', attempts=0, next_retry_at=NULL, error='', finished_at=NULL,
    lease_owner='', lease_until=NULL
WHERE id=$1 AND status IN ('failed','need_evidence','cancelled','completed','superseded')`, id)
	return err
}

// ReportJobForFinding 返回某个漏洞**最新**的作业（详情页展示用）。
func (d *DB) ReportJobForFinding(ctx context.Context, findingID int64) (*FindingReportJob, error) {
	row := d.QueryRowContext(ctx, `SELECT `+reportJobCols+` FROM finding_report_jobs
WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID)
	j, err := scanReportJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

// ReportJobByFindingVersion 找到某漏洞某证据版本的作业（报告写入时定位作业）。
func (d *DB) ReportJobByFindingVersion(ctx context.Context, findingID, evidenceVersion int64) (*FindingReportJob, error) {
	row := d.QueryRowContext(ctx, `SELECT `+reportJobCols+` FROM finding_report_jobs
WHERE finding_id=$1 AND evidence_version=$2 ORDER BY id DESC LIMIT 1`, findingID, evidenceVersion)
	j, err := scanReportJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

// ActiveReportJobForFinding 返回仍在进行中的作业（queued/running/need_evidence），
// 报告工具据此决定"是先存草稿还是直接落正式正文"。
func (d *DB) ActiveReportJobForFinding(ctx context.Context, findingID int64) (*FindingReportJob, error) {
	row := d.QueryRowContext(ctx, `SELECT `+reportJobCols+` FROM finding_report_jobs
WHERE finding_id=$1 AND status IN ('queued','running','need_evidence') ORDER BY id DESC LIMIT 1`, findingID)
	j, err := scanReportJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

// ReportJobDraft 读取待补证草稿（详情页"查看草稿"）。
func (d *DB) ReportJobDraft(ctx context.Context, id int64) (string, error) {
	var draft string
	err := d.QueryRowContext(ctx, `SELECT draft FROM finding_report_jobs WHERE id=$1`, id).Scan(&draft)
	return draft, err
}

// ListFindingReportJobs 列作业（任务概览/报告页用）。
func (d *DB) ListFindingReportJobs(ctx context.Context, taskID int64, limit int) ([]*FindingReportJob, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + reportJobCols + ` FROM finding_report_jobs`
	args := []any{}
	if taskID > 0 {
		q += ` WHERE task_id=$1`
		args = append(args, taskID)
	}
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingReportJob{}
	for rows.Next() {
		j, err := scanReportJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// FindingReportJobCounts 是任务级报告完成度（任务概览的"报告完成 / 待完善"）。
type FindingReportJobCounts struct {
	Total        int `json:"total"`
	Completed    int `json:"completed"`
	NeedEvidence int `json:"need_evidence"`
	Running      int `json:"running"`
	Queued       int `json:"queued"`
	Failed       int `json:"failed"`
	Stale        int `json:"stale"` // 完成但证据已更新 = 待完善
}

// ReportJobCounts 统计任务（或全局）的报告作业状态。
// Stale 的口径：作业已完成，但漏洞的证据版本已经前进（报告基于旧证据）。
func (d *DB) ReportJobCounts(ctx context.Context, taskID int64) (*FindingReportJobCounts, error) {
	q := `SELECT count(*),
       count(*) FILTER (WHERE j.status='completed'),
       count(*) FILTER (WHERE j.status='need_evidence'),
       count(*) FILTER (WHERE j.status='running'),
       count(*) FILTER (WHERE j.status='queued'),
       count(*) FILTER (WHERE j.status='failed'),
       count(*) FILTER (WHERE j.status='completed' AND j.evidence_version < f.evidence_version)
FROM finding_report_jobs j JOIN findings f ON f.id=j.finding_id
WHERE j.status <> 'superseded'`
	args := []any{}
	if taskID > 0 {
		q += ` AND j.task_id=$1`
		args = append(args, taskID)
	}
	c := &FindingReportJobCounts{}
	err := d.QueryRowContext(ctx, q, args...).Scan(&c.Total, &c.Completed, &c.NeedEvidence,
		&c.Running, &c.Queued, &c.Failed, &c.Stale)
	return c, err
}

// BackfillReportJobCandidate 是"缺报告"的漏洞（批量补齐用）。
type BackfillReportJobCandidate struct {
	FindingID       int64
	TaskID          *int64
	EvidenceVersion int64
	Reason          string
}

// BackfillReportJobCandidates 找出应该补报告作业的漏洞：
// 报告为空，或报告基于的证据版本落后（待完善）。默认只看最近 limit 条。
func (d *DB) BackfillReportJobCandidates(ctx context.Context, taskID int64, limit int) ([]BackfillReportJobCandidate, error) {
	if limit <= 0 || limit > 20 {
		limit = 20
	}
	q := `SELECT f.id, f.task_id, f.evidence_version,
       CASE WHEN COALESCE(f.report,'')='' THEN 'missing' ELSE 'stale' END
FROM findings f
WHERE (COALESCE(f.report,'')='' OR f.report_evidence_version <> f.evidence_version)`
	args := []any{limit}
	if taskID > 0 {
		q += ` AND f.task_id=$2`
		args = append(args, taskID)
	}
	q += ` ORDER BY f.id DESC LIMIT $1`
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackfillReportJobCandidate{}
	for rows.Next() {
		var c BackfillReportJobCandidate
		var tid sql.NullInt64
		if err := rows.Scan(&c.FindingID, &tid, &c.EvidenceVersion, &c.Reason); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.Int64
			c.TaskID = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// reportJobColsQualified 是 reportJobCols 的 j. 限定版本（Claim 的 RETURNING 用）。
// 不能对 reportJobCols 做字符串替换：里面含表达式 (draft <> ”)，机械加前缀会变成非法 SQL。
const reportJobColsQualified = `j.id, j.finding_id, j.task_id, j.evidence_version, j.status,
j.attempts, j.max_attempts, j.next_retry_at, j.conversation_id, j.error, j.missing,
(j.draft <> ''), j.created_at, j.started_at, j.finished_at`

func truncateText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
