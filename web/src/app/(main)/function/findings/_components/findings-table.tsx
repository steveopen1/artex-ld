/**
 * findings-table.tsx：发现列表表格主体，平铺与按任务分组视图共用，承载勾选、行内编辑、复测、深入、删除操作。
 * 主要函数/类型：
 *   - FindingsTable：表格主体组件
 *   - FindingEdit / FindingReport：行内编辑缓冲 / 复测报告状态
 *   - findingRowKey / isSameFinding / fmtTime：行标识、同发现判断、时间格式化
 *   - SEVERITIES / FINDING_STATUSES / UNASSIGNED_TASK：严重度、状态选项与未分配任务哨兵值
 */
"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  ChevronRightIcon,
  FileTextIcon,
  FlaskConicalIcon,
  FolderIcon,
  FolderOpenIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { FilteredEmptyState } from "@/components/filtered-empty-state";
import { FindingCaseMembers, FindingSeverityCounts } from "@/components/finding-case-list";
import { Markdown } from "@/components/markdown";
import { SelectAllControl } from "@/components/select-all-control";
import { StatusBadge } from "@/components/status-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cleanFindingText, cleanFindingTitle } from "@/lib/finding-text";
import { statusMeta } from "@/lib/status";
import { VULN_CLASS_LABELS, VULN_CLASS_OPTIONS, vulnClassLabel } from "@/lib/vulnclass";
import { VulnClassBadge } from "@/components/vuln-class-badge";

// 漏洞类型徽标统一由 components/vuln-class-badge 提供（两套列表共用同一张色表）。
import type {
  ActiveFindingRetest,
  Finding,
  FindingAsset,
  FindingCaseListRow,
  FindingStatus,
  Severity,
} from "@/lib/types";
import { cn } from "@/lib/utils";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

export const UNASSIGNED_TASK = "__unassigned__";

// 行内编辑缓冲:当前展开行的名称/类别/严重等级。
export interface FindingEdit {
  name: string;
  vulnclass: string;
  severity: Severity;
}

export type FindingReport = { status: "loading" | "done" | "error"; text: string };

function isStructuredReproductionReport(report: string) {
  return (
    /^##\s+(?:复现步骤|测试过程|复现过程)\s*$/im.test(report) && /^\s*(?:###\s*)?步骤\s*\d+[.、:：)）]/im.test(report)
  );
}

// Exploration node ids are only unique inside a task. Prefer the persisted
// finding id and otherwise namespace the node id by task so editing one group
// cannot update a similarly-named node in another expanded group.
export function findingRowKey(finding: Finding): string {
  if (finding.finding_id) return `finding:${finding.finding_id}`;
  return `node:${finding.task_id ?? UNASSIGNED_TASK}:${finding.id}`;
}

export function isSameFinding(left: Finding, right: Finding): boolean {
  return findingRowKey(left) === findingRowKey(right);
}

export function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const COLUMN_COUNT = 10;

interface FindingsTableProps {
  items: Finding[];
  caseRows?: FindingCaseListRow[];
  hideHeader?: boolean;
  matchedIds?: number[];
  presentation?: "records" | "task" | "asset";
  selectedIds: Set<string>;
  onToggleSelected: (id: string, checked: boolean) => void;
  onToggleSelectedPage: (ids: string[], checked: boolean) => void;
  /** 当前展开行的 findingRowKey;null = 全部收起。 */
  expandedKey: string | null;
  onToggleRow: (finding: Finding) => void;
  reports: Record<string, FindingReport>;
  edit: FindingEdit | null;
  onEditChange: React.Dispatch<React.SetStateAction<FindingEdit | null>>;
  saving: boolean;
  onSave: (finding: Finding) => void;
  onStatusChange: (finding: Finding, next: FindingStatus) => void;
  onRetest: (finding: Finding) => void;
  activeRetests: Record<string, ActiveFindingRetest>;
  onDeepen: (finding: Finding) => void;
  onDelete: (finding: Finding) => void;
  /** 全选框的无障碍标签,平铺视图与分组视图措辞不同。 */
  selectAllLabel?: string;
  /** 「全选全部筛选结果」：由页面拉取当前筛选命中的全部 id 后回填勾选集。 */
  onSelectAllMatching?: () => void;
  selectingAllMatching?: boolean;
  /** 清空整个勾选集(含跨页选中的项)。 */
  onClearSelection?: () => void;
  /** 当前筛选命中的总条数,仅用于空状态文案。 */
  totalHint?: number;
  /** 是否有生效中的筛选条件(空状态据此决定是否给「清除筛选」出口)。 */
  hasFilters?: boolean;
  /** 一键清除全部筛选条件。 */
  onClearFilters?: () => void;
}

// FindingsTable 是发现列表的表格主体,平铺视图与按任务分组视图共用同一份行渲染
// (勾选 / 行内展开 / 行内改名与改状态 / 复测 / 深入 / 删除),差异只在外层容器与分页。
export function FindingsTable({
  items,
  caseRows,
  hideHeader = false,
  matchedIds,
  presentation = "records",
  selectedIds,
  onToggleSelected,
  onToggleSelectedPage,
  expandedKey,
  onToggleRow,
  reports,
  edit,
  onEditChange,
  saving,
  onSave,
  onStatusChange,
  onRetest,
  activeRetests,
  onDeepen,
  onDelete,
  selectAllLabel = "选择当前页全部",
  onSelectAllMatching,
  selectingAllMatching = false,
  onClearSelection,
  totalHint,
  hasFilters = false,
  onClearFilters,
}: FindingsTableProps) {
  const selectableIds = items.map((finding) => finding.finding_id).filter((id): id is string => Boolean(id));

  // caseRows 是「合并组」视图的行模型；平铺/资产视图没有组概念，用 items 直接铺行。
  // 注意：这里必须判空数组——否则调用方传 []（平铺视图就是这么传的）会得到 0 行，
  // 表现为「分页写着共 409 条，表格却是暂无数据」。
  const rows: FindingCaseListRow[] =
    caseRows && caseRows.length > 0 ? caseRows : items.map((finding) => ({ finding, matched_ids: [] }));

  const shared: Omit<FindingsTableProps, "items" | "caseRows"> = {
    presentation,
    selectedIds,
    onToggleSelected,
    onToggleSelectedPage,
    expandedKey,
    onToggleRow,
    reports,
    edit,
    onEditChange,
    saving,
    onSave,
    onStatusChange,
    onRetest,
    activeRetests,
    onDeepen,
    onDelete,
    onSelectAllMatching,
    selectingAllMatching,
    onClearSelection,
  };

  return (
    /* 固定列宽保证展开内容不撑开表格；窄屏只在表格内部横向滚动。 */
    <Table className="min-w-[64rem] table-fixed">
      {hideHeader ? (
        <colgroup>
          <col className="w-10" />
          <col className="w-8" />
          <col className="w-20" />
          <col />
          <col className="w-44" />
          <col className="w-28" />
          <col className="w-32" />
          <col className="w-24" />
          <col className="w-48" />
        </colgroup>
      ) : null}
      {!hideHeader ? (
        <TableHeader>
          <TableRow>
            <TableHead className="w-10">
              <SelectAllControl
                pageIds={selectableIds}
                selectedIds={selectedIds}
                onToggleSelectedPage={onToggleSelectedPage}
                onSelectAllMatching={onSelectAllMatching}
                selectingAllMatching={selectingAllMatching}
                onClearSelection={onClearSelection}
                selectAllLabel={selectAllLabel}
              />
            </TableHead>
            <TableHead className="w-8" />
            <TableHead className="w-20">严重度</TableHead>
            {/* 类型紧跟严重度：两个都是"这条要不要先修"的判据，位置统一。 */}
            <TableHead className="w-32">类型</TableHead>
            <TableHead>漏洞名称</TableHead>
            <TableHead className="w-44">资产</TableHead>
            <TableHead className="w-28">状态</TableHead>
            <TableHead className="w-32">所属任务</TableHead>
            <TableHead className="w-24">时间</TableHead>
            <TableHead className="w-48">操作</TableHead>
          </TableRow>
        </TableHeader>
      ) : null}
      <TableBody>
        {rows.map((row) => {
          if (row.case) return <FindingFolderTableRows key={`case:${row.case.id}`} row={row} shared={shared} />;
          const f = row.finding;
          if (!f) return null;
          // 标题兜底：worker 写库时不一定填 name，落到 vulnclass 上就是
          // unauthorized_api / info_leak 这种英文标识当标题，中文界面里看着
          // 就像一条"没有内容的漏洞"。摘要至少是人话，优先于分类名。
          const rowTitle =
            cleanFindingTitle(f.name) ||
            cleanFindingText(f.summary) ||
            (f.vulnclass ? vulnClassLabel(f.vulnclass) : "未分类");
          // 标题已经用了摘要时不再在下面重复一遍。
          const summaryLine = f.name ? cleanFindingText(f.summary) : "";
          const rowKey = findingRowKey(f);
          const open = expandedKey === rowKey;
          const retest = f.finding_id ? activeRetests[f.finding_id] : undefined;
          return (
            <React.Fragment key={rowKey}>
              <TableRow
                className={cn(
                  "cursor-pointer",
                  matchedIds && !matchedIds.includes(Number(f.finding_id)) && "bg-muted/30",
                )}
                role="button"
                tabIndex={0}
                aria-expanded={open}
                onClick={() => onToggleRow(f)}
                onKeyDown={(event) => {
                  if (event.target !== event.currentTarget || (event.key !== "Enter" && event.key !== " ")) return;
                  event.preventDefault();
                  onToggleRow(f);
                }}
              >
                <TableCell onClick={(e) => e.stopPropagation()}>
                  {f.finding_id && (
                    <Checkbox
                      checked={selectedIds.has(f.finding_id)}
                      onCheckedChange={(c) => onToggleSelected(f.finding_id as string, c === true)}
                      aria-label="选择该漏洞"
                    />
                  )}
                </TableCell>
                <TableCell>
                  <ChevronRightIcon
                    className={cn("size-4 text-muted-foreground transition-transform", open && "rotate-90")}
                  />
                </TableCell>
                <TableCell>
                  <StatusBadge domain="severity" value={f.severity} dot />
                </TableCell>
                <TableCell>
                  <VulnClassBadge vulnclass={f.vulnclass} className="text-[11px]" />
                </TableCell>
                <TableCell className="max-w-md">
                  <div className="flex min-w-0 flex-col gap-0.5">
                    {/* 类型已独立成「类型」列（紧跟严重度），标题行不再重复徽标。 */}
                    <div className="flex min-w-0 items-center gap-1.5">
                      {f.finding_id ? (
                        <Link
                          href={`/function/findings/detail?id=${f.finding_id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="truncate font-medium hover:text-link hover:underline"
                          title="查看发现详情"
                        >
                          {rowTitle}
                        </Link>
                      ) : (
                        <span className="truncate font-medium">{rowTitle}</span>
                      )}
                    </div>
                    {summaryLine ? <span className="truncate text-muted-foreground text-xs">{summaryLine}</span> : null}
                    {matchedIds && !matchedIds.includes(Number(f.finding_id)) ? (
                      <Badge variant="outline" className="w-fit">
                        未命中当前筛选
                      </Badge>
                    ) : null}
                    <Badge variant="outline">流量证据 {f.traffic_count ?? 0} 条</Badge>
                  </div>
                </TableCell>
                <TableCell>
                  <FindingAssetLabels assets={f.assets} />
                </TableCell>
                <TableCell onClick={(e) => e.stopPropagation()}>
                  {f.finding_id ? (
                    <Select value={f.status} onValueChange={(v) => onStatusChange(f, v as FindingStatus)}>
                      <SelectTrigger
                        size="sm"
                        className="h-7 w-full border-0 bg-transparent px-0 shadow-none hover:bg-transparent focus-visible:ring-0 dark:bg-transparent dark:hover:bg-transparent"
                      >
                        <StatusBadge domain="finding" value={f.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        {FINDING_STATUSES.map((st) => (
                          <SelectItem key={st} value={st}>
                            {statusMeta("finding", st).label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : (
                    <StatusBadge domain="finding" value={f.status} dot />
                  )}
                </TableCell>
                <TableCell>
                  {f.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${f.task_id}`}
                      onClick={(e) => e.stopPropagation()}
                      className="inline-flex max-w-full items-center gap-1 text-link hover:underline"
                      title={f.task_name?.trim() ? f.task_name : f.task_description}
                    >
                      <span className="truncate">{f.task_name?.trim() ? f.task_name : f.task_description}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </TableCell>
                <TableCell className="text-xs text-muted-foreground tabular-nums">{fmtTime(f.ts)}</TableCell>
                <TableCell onClick={(e) => e.stopPropagation()}>
                  <div className="flex items-center gap-1">
                    {retest ? (
                      <Button asChild size="sm" variant="ghost">
                        <Link href={`/chat?c=${retest.conversation_id}`} title="查看正在进行的复测会话">
                          <Spinner data-icon="inline-start" />
                          复测中
                        </Link>
                      </Button>
                    ) : null}
                    {!retest && f.finding_id && !f.inherited ? (
                      <Button size="sm" variant="ghost" onClick={() => onRetest(f)} title="在独立会话中复测该漏洞">
                        <RotateCcwIcon data-icon="inline-start" />
                        复测
                      </Button>
                    ) : null}
                    {f.finding_id && f.task_id && (
                      <Button size="sm" variant="ghost" onClick={() => onDeepen(f)}>
                        <FlaskConicalIcon data-icon="inline-start" />
                        深入
                      </Button>
                    )}
                    {f.finding_id && (
                      <AlertDialog>
                        <AlertDialogTrigger asChild>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7 text-muted-foreground hover:text-destructive"
                            aria-label="删除漏洞"
                          >
                            <Trash2Icon className="size-4" />
                          </Button>
                        </AlertDialogTrigger>
                        <AlertDialogContent>
                          <AlertDialogHeader>
                            <AlertDialogTitle>确认删除该漏洞？</AlertDialogTitle>
                            <AlertDialogDescription className="break-words">
                              「
                              <span className="break-all">
                                {cleanFindingTitle(f.name) || cleanFindingText(f.summary) || (f.vulnclass ? vulnClassLabel(f.vulnclass) : `#${f.finding_id}`)}
                                <VulnClassBadge vulnclass={f.vulnclass} className="ml-2 align-middle" variant="badge" />
                              </span>
                              」将被永久删除， 同时从发现列表、任务发现 Tab 与探索图中移除，此操作不可撤销。
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogCancel>取消</AlertDialogCancel>
                            <AlertDialogAction onClick={() => onDelete(f)}>删除</AlertDialogAction>
                          </AlertDialogFooter>
                        </AlertDialogContent>
                      </AlertDialog>
                    )}
                  </div>
                </TableCell>
              </TableRow>
              {open && (
                <TableRow className="hover:bg-transparent">
                  {/* whitespace-normal 覆盖 TableCell 默认的 nowrap,否则展开区文字
                      被强制单行、直接溢出单元格。 */}
                  <TableCell colSpan={COLUMN_COUNT} className="bg-muted/30 whitespace-normal">
                    <div className="flex flex-col gap-2 px-2 py-1">
                      {/* 行内编辑:名称/类别/严重等级,可改并保存(仅独立 finding 行)。 */}
                      {f.finding_id && edit && (
                        <div className="flex flex-wrap items-end gap-3 rounded-md border bg-background px-3 py-2.5">
                          <div className="flex min-w-[12rem] flex-1 flex-col gap-1">
                            <Label className="text-xs text-muted-foreground">漏洞名称</Label>
                            <Input
                              value={edit.name}
                              onChange={(e) => onEditChange((s) => (s ? { ...s, name: e.target.value } : s))}
                              placeholder="可读标题，留空回退类别"
                            />
                          </div>
                          <div className="flex min-w-[10rem] flex-col gap-1">
                            <Label className="text-xs text-muted-foreground">类别</Label>
                            {/* 原来是自由文本输入框：用户看到的是 sqli / weak_credential 这类内部枚举，
                                还容易拼错。改成受控枚举 + 中文标签，存回去仍是稳定 key；
                                历史脏数据单独作为一项保留，避免一保存就被改写成 other。 */}
                            <Select
                              value={edit.vulnclass || "other"}
                              onValueChange={(v) => onEditChange((s) => (s ? { ...s, vulnclass: v } : s))}
                            >
                              <SelectTrigger size="sm" className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {VULN_CLASS_OPTIONS.map(([value, label]) => (
                                  <SelectItem key={value} value={value}>
                                    {label}
                                  </SelectItem>
                                ))}
                                {edit.vulnclass && !VULN_CLASS_LABELS[edit.vulnclass] ? (
                                  <SelectItem value={edit.vulnclass}>其他（{edit.vulnclass}）</SelectItem>
                                ) : null}
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="flex flex-col gap-1">
                            <Label className="text-xs text-muted-foreground">严重等级</Label>
                            <Select
                              value={edit.severity}
                              onValueChange={(v) => onEditChange((s) => (s ? { ...s, severity: v as Severity } : s))}
                            >
                              <SelectTrigger size="sm" className="w-28">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {SEVERITIES.map((sv) => (
                                  <SelectItem key={sv} value={sv}>
                                    {statusMeta("severity", sv).label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          <Button size="sm" disabled={saving} onClick={() => onSave(f)}>
                            {saving ? "保存中…" : "保存"}
                          </Button>
                        </div>
                      )}
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <ShieldAlertIcon className="size-3.5" />
                        证据
                        {f.vulnclass && (
                          <span>
                            · 类型：
                            <span className="rounded bg-muted px-1.5 py-0.5">{vulnClassLabel(f.vulnclass)}</span>
                          </span>
                        )}
                        {f.param_id && <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{f.param_id}</code>}
                        {f.assets && f.assets.length > 0 && (
                          <span className="flex flex-wrap items-center gap-1">
                            · 资产：
                            {f.assets.map((a) => (
                              <code key={a.id} className="rounded bg-muted px-1.5 py-0.5 font-mono" title={a.type}>
                                {a.label}
                              </code>
                            ))}
                          </span>
                        )}
                      </div>
                      <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                        {f.evidence}
                      </pre>

                      {/* 旧版详细报告保留；新版合并报告在详情页按概览/步骤/根因/修复展示。 */}
                      {f.finding_id && !isStructuredReproductionReport(reports[rowKey]?.text ?? "") && (
                        <div className="flex flex-col gap-1.5">
                          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                            <span className="flex items-center gap-2">
                              <FileTextIcon className="size-3.5" />
                              详细报告
                            </span>
                            {reports[rowKey]?.status === "done" && reports[rowKey]?.text.trim() && (
                              <CopyButton
                                text={reports[rowKey]?.text}
                                successMessage="已复制详细报告"
                                variant="ghost"
                                className="h-6 px-2 text-xs"
                              />
                            )}
                          </div>
                          {(() => {
                            const rep = reports[rowKey];
                            if (!rep || rep.status === "loading")
                              return <p className="text-xs text-muted-foreground">加载中…</p>;
                            if (rep.status === "error")
                              return <p className="text-xs text-muted-foreground">报告加载失败。</p>;
                            if (!rep.text.trim())
                              return <p className="text-xs text-muted-foreground">暂无详细报告。</p>;
                            return (
                              // break-words 会继承到段落/列表,pre 另加
                              // whitespace-pre-wrap 让代码块也换行——否则长代码行/长 URL
                              // 会撑宽 colSpan 单元格,把整张表挤出横向滚动条。
                              <div className="min-w-0 break-words rounded-md border bg-background px-3 py-2 [&_pre]:whitespace-pre-wrap">
                                <Markdown text={rep.text} />
                              </div>
                            );
                          })()}
                        </div>
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              )}
            </React.Fragment>
          );
        })}
        {/* 空态必须和「实际渲染的行」用同一个来源：rows 已经是 caseRows（非空）或 items 兜底，
            这里再按 caseRows 是否存在判断，会在 caseRows=[] + items 有数据时同时渲染数据行和空态
            （表现就是「列表能滑到底，但底下挂着一个暂无数据」）。 */}
        {rows.length === 0 && (
          <TableRow>
            <TableCell colSpan={COLUMN_COUNT} className="p-0">
              <FilteredEmptyState
                title="没有匹配的发现"
                description="当前筛选条件下没有匹配的发现，可以清除筛选条件后重新浏览。"
                total={totalHint}
                hasFilters={hasFilters}
                onClearFilters={onClearFilters}
              />
            </TableCell>
          </TableRow>
        )}
      </TableBody>
    </Table>
  );
}

// Ordinary reports and merged folders share one asset presentation, including
// truncation and overflow counts, so labels align in every table view.
function FindingAssetLabels({
  assets = [],
  totalCount = assets.length,
}: {
  assets?: FindingAsset[];
  totalCount?: number;
}) {
  if (assets.length === 0) return <span className="text-muted-foreground">—</span>;
  const visibleAssets = assets.slice(0, 3);
  const remaining = Math.max(totalCount, assets.length) - visibleAssets.length;
  return (
    <div className="flex min-w-0 flex-wrap gap-1">
      {visibleAssets.map((asset) => (
        <code
          key={asset.id}
          className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
          title={`${asset.type} · ${asset.label}`}
        >
          {asset.label}
        </code>
      ))}
      {remaining > 0 ? <span className="text-xs text-muted-foreground">+{remaining}</span> : null}
    </div>
  );
}

// Folder summaries occupy the same columns as the current view's ordinary rows.
// Expanded members reuse those rows without a second heading or column header.
function FindingFolderTableRows({
  row,
  shared,
}: {
  row: FindingCaseListRow;
  shared: Omit<FindingsTableProps, "items" | "caseRows">;
}) {
  const [open, setOpen] = React.useState(false);
  const group = row.case;
  if (!group) return null;
  // Match the current table's ordinary rows, which display the task description.
  // 所属任务优先显示「任务名称」（tasks.name）；未命名任务才回退到长描述。
  const taskLabel = row.task_name?.trim() ? row.task_name : row.task_description;
  const assets = row.assets ?? [];
  const assetCount = row.asset_count ?? assets.length;
  return (
    <>
      <TableRow className={cn(open && "bg-muted/60")}>
        <TableCell />
        <TableCell>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls={`finding-table-members-${group.id}`}
            aria-label={`${open ? "收起" : "展开"}${group.title}`}
          >
            <ChevronRightIcon className={cn("size-4 transition-transform", open && "rotate-90")} />
          </Button>
        </TableCell>
        <TableCell>
          <FindingSeverityCounts counts={group} />
        </TableCell>
        <TableCell>
          <div className="flex min-w-0 items-start gap-2">
            {open ? (
              <FolderOpenIcon className="mt-0.5 size-4 shrink-0 text-link" />
            ) : (
              <FolderIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
            )}
            <div className="flex min-w-0 flex-col gap-0.5">
              <Link
                className="truncate font-medium hover:text-link hover:underline"
                title={group.title}
                href={`/function/findings/case?id=${group.id}`}
              >
                {group.title}
              </Link>
              <span className="truncate text-muted-foreground text-xs">
                {group.count} 条上报 · {group.report_version !== group.version ? "统一报告待更新" : "统一报告已生成"}
              </span>
            </div>
          </div>
        </TableCell>
        <TableCell>
          <FindingAssetLabels assets={assets} totalCount={assetCount} />
        </TableCell>
        <TableCell>
          <span className="text-muted-foreground" title="请查看成员各自的处置状态">
            —
          </span>
        </TableCell>
        <TableCell>
          {group.task_id ? (
            <Link
              className="inline-flex max-w-full items-center gap-1 text-link hover:underline"
              title={taskLabel}
              href={`/function/tasks/detail?id=${group.task_id}`}
            >
              <span className="truncate">{taskLabel}</span>
              <ArrowUpRightIcon className="size-3 shrink-0" />
            </Link>
          ) : (
            <span className="text-muted-foreground">—</span>
          )}
        </TableCell>
        <TableCell className="text-muted-foreground text-xs tabular-nums">
          {row.last_found_at ? fmtTime(row.last_found_at) : "—"}
        </TableCell>
        <TableCell>
          <Button asChild size="sm" variant="ghost">
            <Link href={`/function/findings/case?id=${group.id}`}>统一报告</Link>
          </Button>
        </TableCell>
      </TableRow>
      {open ? (
        <TableRow>
          <TableCell colSpan={COLUMN_COUNT} className="whitespace-normal bg-muted/20 px-4 py-4">
            <section id={`finding-table-members-${group.id}`} aria-label={`${group.title}的原始上报`}>
              <FindingCaseMembers
                caseId={group.id}
                version={group.version}
                nested
                renderRecords={(members) => (
                  <FindingsTable {...shared} items={members} matchedIds={row.matched_ids} hideHeader />
                )}
              />
            </section>
          </TableCell>
        </TableRow>
      ) : null}
    </>
  );
}
