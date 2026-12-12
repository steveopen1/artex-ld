/**
 * page.tsx：Agent 管理页——卡片网格、新建对话框与编辑抽屉。
 * 主要函数/类型：
 *   - AgentsPage：默认导出页组件，加载 agent 列表并管理编辑 Sheet / 模板库面板
 *   - AgentGridCard：可点击的 agent 瓦片（含删除按钮与模板库入口）
 *   - CreateAgentDialog：新建 agent 的对话框
 */
"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { PageState } from "@/components/page-state";
import { Bot, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { AgentEditor } from "@/components/agent-editor";
import { ClickableRow } from "@/components/clickable-row";
import { EngineerAvatar, type EngineerRole } from "@/components/engineer-avatar";
// 【增强·P-TPL·U8】起
import { PlannerTemplateManager, WorkerTemplateManager } from "@/components/prompt-template-manager";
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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";

// 【增强·P-TPL·U8】止

// ═══ ALKAID 增强 · [P-TPL·U8 AgentGridCard planner 瓦片入口 chip] ═══
// 功能介绍：AgentGridCard 加 onOpenPlannerTemplates 可选属性——仅 planner 瓦片传入，
//           在统计行渲染「提示词：模板库 →」chip，点击打开 planner模板管理 Sheet（U8-c）
// 日期：2026-10-21
// Agent 瓦片头像：四个内建角色沿用会话页的固定面孔（主控/规划/审核/执行），
// 其余 Agent 按 key 生成不同工程师——否则 14 张卡片全是同一个头像，读者分不清。
const CORE_AGENT_ROLE: Record<string, EngineerRole> = {
  mainagent: "main",
  planner: "planner",
  review: "review",
  worker: "worker",
};

// 与会话页/团队流共用 seed：同一个内建 Agent 在各处是同一张脸。
const CORE_AGENT_SEED: Record<string, string> = {
  mainagent: "main",
  planner: "planner",
  review: "review",
  worker: "worker",
};

function agentAvatarRole(key: string): EngineerRole {
  if (CORE_AGENT_ROLE[key]) return CORE_AGENT_ROLE[key];
  const k = key.toLowerCase();
  if (k.includes("goal") || k.includes("plan")) return "planner";
  if (k.includes("review") || k.includes("retest") || k.includes("dispatch")) return "review";
  if (k.includes("main") || k.includes("report")) return "main";
  if (k.includes("asset") || k.includes("tool") || k.includes("trace") || k.includes("credential")) return "system";
  return "worker";
}

// AgentGridCard is one clickable tile opening the agent's editor drawer. Custom
// (non-builtin) agents get a delete button.
function AgentGridCard({
  agent,
  onOpen,
  onDeleted,
  onOpenPlannerTemplates, // 【增强·P-TPL·U8】仅 planner 瓦片传入：打开 planner模板管理面板
  onOpenWorkerTemplates,
}: {
  agent: Agent;
  onOpen: () => void;
  onDeleted: () => void;
  onOpenPlannerTemplates?: () => void; // 【增强·P-TPL·U8】
  onOpenWorkerTemplates?: () => void;
}) {
  async function del() {
    try {
      await api.deleteAgent(agent.key);
      toast.success(`已删除 Agent「${agent.name}」`);
      onDeleted();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }
  return (
    <div className="hover:border-primary/50 group relative flex flex-col gap-2 rounded-lg border p-4 transition-colors">
      <button type="button" onClick={onOpen} className="flex flex-col gap-2 text-left">
        <div className="flex flex-wrap items-center gap-2">
          <EngineerAvatar
            seed={`agent-${CORE_AGENT_SEED[agent.key] ?? agent.key}`}
            role={agentAvatarRole(agent.key)}
            size={22}
            variant={!CORE_AGENT_ROLE[agent.key]}
            title={agent.name}
          />
          <span className="text-sm font-medium">{agent.name}</span>
          <span className="text-muted-foreground font-mono text-xs">{agent.key}</span>
          {agent.builtin ? (
            <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
              内置
            </Badge>
          ) : (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              自定义
            </Badge>
          )}
          {!agent.enabled && (
            <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[10px]">
              已停用
            </Badge>
          )}
        </div>
        <p className="text-muted-foreground line-clamp-2 min-h-8 text-xs">{agent.description || "（无描述）"}</p>
        <div className="text-muted-foreground flex flex-wrap gap-1.5 text-[10px]">
          <span className="rounded border px-1.5 py-0.5">MCP {agent.mcp_count ?? 0}</span>
          <span className="rounded border px-1.5 py-0.5">Skill {agent.skill_count ?? 0}</span>
          <span className="rounded border px-1.5 py-0.5">工具 {agent.tool_count ?? 0}</span>
          {/* 【增强·P-TPL·U8】起 —— 「提示词：模板库 →」chip：打开 planner模板管理 Sheet（span 而非 <a>/<button>：button 内不能嵌交互元素） */}
          {onOpenPlannerTemplates && (
            <ClickableRow
              as="span"
              className="hover:border-foreground focus-visible:ring-ring cursor-pointer rounded border px-1.5 py-0.5 focus-visible:ring-2 focus-visible:outline-none"
              title="planner 提示词由模板库管理；新建任务时选择模板，未选则用默认模板打底"
              onActivate={onOpenPlannerTemplates}
              onClick={(e) => {
                e.stopPropagation();
                onOpenPlannerTemplates();
              }}
              ariaLabel="打开 planner 提示词模板库"
            >
              提示词：模板库 →
            </ClickableRow>
          )}
          {onOpenWorkerTemplates && (
            <ClickableRow
              as="span"
              className="hover:border-foreground focus-visible:ring-ring cursor-pointer rounded border px-1.5 py-0.5 focus-visible:ring-2 focus-visible:outline-none"
              title="worker 提示词由模板库管理；新建任务时选择模板，未选则用默认模板打底"
              onActivate={onOpenWorkerTemplates}
              onClick={(e) => {
                e.stopPropagation();
                onOpenWorkerTemplates();
              }}
              ariaLabel="打开 worker 提示词模板库"
            >
              提示词：模板库 →
            </ClickableRow>
          )}
          {/* 【增强·P-TPL·U8】止 */}
        </div>
      </button>
      {!agent.builtin && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-muted-foreground hover:text-destructive absolute top-2 right-2 opacity-0 transition-opacity group-hover:opacity-100"
              aria-label={`删除 Agent ${agent.name}`}
            >
              <Trash2Icon className="size-3.5" />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除 Agent「{agent.name}」？</AlertDialogTitle>
              <AlertDialogDescription>
                将一并删除它的提示词、变量、可见性与工具绑定。此操作不可撤销。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={del}>删除</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  );
}

function CreateAgentDialog({ onCreated }: { onCreated: (key: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const [key, setKey] = React.useState("");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function create() {
    setBusy(true);
    try {
      const a = await api.createAgent(key.trim(), name.trim(), description.trim());
      toast.success(`已创建 Agent「${a.name}」`);
      setOpen(false);
      setKey("");
      setName("");
      setDescription("");
      onCreated(a.key);
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const keyOk = /^[a-z][a-z0-9_]*$/.test(key.trim());
  const canCreate = keyOk && name.trim().length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon /> 新建 Agent
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新建自定义 Agent</DialogTitle>
          <DialogDescription>
            创建一个会话型助手。key 用于内部标识，创建后不可更改；名称与描述用于识别。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-1.5">
            <Label htmlFor="agent-key">Key</Label>
            <Input
              id="agent-key"
              placeholder="如 research_helper"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              className="font-mono"
            />
            {key.length > 0 && !keyOk && (
              <span className="text-destructive text-xs">小写字母开头，仅含小写字母/数字/下划线</span>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-name">名称</Label>
            <Input id="agent-name" placeholder="如 研究助手" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-desc">描述</Label>
            <Textarea
              id="agent-desc"
              placeholder="一句话说明这个 Agent 是干什么的"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={create} disabled={!canCreate}>
            创建
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function AgentsPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  // 首帧必须区分"还没加载完"与"确实没有"：之前没有 loading，一进页面先显示
  // "暂无 Agent" 再跳成网格，用户会以为数据被清空。初值 true = 尚未拿到结果。
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [editKey, setEditKey] = React.useState<string | null>(null);
  // 【增强·P-TPL·U8】起 —— planner模板管理面板开合状态（模板数据由 PlannerTemplateManager 自管，本页不拉列表）
  const [plannerTplMgrOpen, setPlannerTplMgrOpen] = React.useState(false);
  const [workerTplMgrOpen, setWorkerTplMgrOpen] = React.useState(false);
  // 【增强·P-TPL·U8】止

  const reload = React.useCallback(() => {
    api
      .agents()
      .then((list) => {
        setAgents(list);
        setError(null);
      })
      .catch((e: unknown) => {
        // 不再吞错：失败要与"确实没有"可区分；保留旧数据，避免误清空。
        setError((e as Error)?.message || "Agent 列表加载失败");
      })
      .finally(() => setLoading(false));
  }, []);
  React.useEffect(() => {
    reload();
  }, [reload]);

  const editing = agents.find((a) => a.key === editKey) ?? null;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <PageHeader
        title="Agent"
        description="内置 Agent 的提示词/配置，以及自定义会话 Agent 的创建与管理"
        actions={
          <CreateAgentDialog
            onCreated={(key) => {
              reload();
              setEditKey(key);
            }}
          />
        }
      />

      <Card>
        <CardHeader>
          <CardTitle>Agent 清单</CardTitle>
          <CardDescription>共 {agents.length} 个</CardDescription>
        </CardHeader>
        <CardContent>
          <PageState
            loading={loading}
            error={error}
            rows={agents}
            onRetry={() => {
              setLoading(true);
              reload();
            }}
            skeleton="cards"
            skeletonRows={6}
            emptyProps={{
              bare: true,
              icon: <Bot />,
              title: "暂无 Agent",
              hint: "还没有 Agent，点击右上角「新建 Agent」创建一个会话型助手。",
            }}
          >
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {agents.map((a) => (
                <AgentGridCard
                  key={a.key}
                  agent={a}
                  onOpen={() => setEditKey(a.key)}
                  onDeleted={reload}
                  // 【增强·P-TPL·U8】起
                  onOpenPlannerTemplates={a.key === "planner" ? () => setPlannerTplMgrOpen(true) : undefined}
                  onOpenWorkerTemplates={a.key === "worker" ? () => setWorkerTplMgrOpen(true) : undefined}
                  // 【增强·P-TPL·U8】止
                />
              ))}
            </div>
          </PageState>
        </CardContent>
      </Card>

      {/* 【增强·P-TPL·U8】起 —— planner模板管理 Sheet：planner 瓦片「提示词：模板库 →」chip 打开 */}
      <PlannerTemplateManager open={plannerTplMgrOpen} onOpenChange={setPlannerTplMgrOpen} />
      <WorkerTemplateManager open={workerTplMgrOpen} onOpenChange={setWorkerTplMgrOpen} />
      {/* 【增强·P-TPL·U8】止 */}

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditKey(null)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-[45vw] data-[side=right]:sm:max-w-[45vw]"
        >
          {editing && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle className="flex items-center gap-2">
                  {editing.name}
                  <span className="text-muted-foreground font-mono text-xs">{editing.key}</span>
                  {!editing.builtin && (
                    <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                      自定义
                    </Badge>
                  )}
                </SheetTitle>
                <SheetDescription>{editing.description || "提示词、配置、可见资源与工具绑定"}</SheetDescription>
              </SheetHeader>
              <AgentEditor agentKey={editing.key} onSaved={reload} />
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
