/**
 * execution-calibration.tsx：任务总览的「执行校准」汇总卡。
 *
 * 把图里的证据状态（已验证 / 已否定 / 已被压缩替代）与独立复核的待办收在一处，
 * 让研究者一眼判断「当前结论有多可信」，而不是在播报板里翻几十条节点自己数。
 *
 * 数据全部复用现有接口：
 *   - /exploration/graph  → fact/digest 的 state
 *   - /tasks/{id}/review/proposed → 待独立复核的意图
 */
"use client";

import * as React from "react";

import { BadgeCheckIcon, ClipboardCheckIcon, LayersIcon, ShieldXIcon } from "lucide-react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

type Counts = { verified: number; denied: number; superseded: number; pendingReview: number };

export function ExecutionCalibration({
  taskId,
  onOpenTab,
}: {
  taskId: string;
  onOpenTab?: (tab: string) => void;
}) {
  const [counts, setCounts] = React.useState<Counts>({
    verified: 0,
    denied: 0,
    superseded: 0,
    pendingReview: 0,
  });
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      if (typeof document !== "undefined" && document.hidden) return;
      const [graph, review] = await Promise.all([
        api.explorationGraph(taskId).catch(() => ({ nodes: [] as { type: string; state: string }[] })),
        api.reviewProposed(taskId).catch(() => []),
      ]);
      if (!alive) return;
      let verified = 0;
      let denied = 0;
      let superseded = 0;
      for (const n of graph.nodes ?? []) {
        if (n.type === "fact" && n.state === "confirmed") verified += 1;
        else if (n.type === "fact" && n.state === "dismissed") denied += 1;
        else if (n.type === "digest" && n.state === "superseded") superseded += 1;
      }
      setCounts({ verified, denied, superseded, pendingReview: review.length });
      setLoaded(true);
    };
    void load();
    const t = setInterval(load, 30000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [taskId]);

  const items = [
    {
      key: "verified",
      label: "已验证事实",
      value: counts.verified,
      icon: BadgeCheckIcon,
      tone: "text-emerald-500",
      hint: "状态为 confirmed 的事实节点",
      tab: "broadcast",
    },
    {
      key: "denied",
      label: "已否定事实",
      value: counts.denied,
      icon: ShieldXIcon,
      tone: "text-rose-400",
      hint: "被证据推翻或排除的假设",
      tab: "broadcast",
    },
    {
      key: "superseded",
      label: "已修订替代",
      value: counts.superseded,
      icon: LayersIcon,
      tone: "text-amber-400",
      hint: "被更新的压缩结论替代",
      tab: "broadcast",
    },
    {
      key: "review",
      label: "待独立复核",
      value: counts.pendingReview,
      icon: ClipboardCheckIcon,
      tone: "text-blue-400",
      hint: "需要 review agent 复核的意图",
      tab: "sessions",
    },
  ];

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <BadgeCheckIcon className="size-4 text-link" />
          执行校准
          <span className="text-muted-foreground text-xs font-normal">
            证据状态与独立复核的当前快照
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {items.map((it) => {
            const Icon = it.icon;
            return (
              <button
                key={it.key}
                type="button"
                onClick={() => onOpenTab?.(it.tab)}
                title={`${it.hint} · 点击查看`}
                className="hover:bg-muted/40 group flex flex-col gap-1 rounded-lg border px-3 py-2.5 text-left transition-colors"
              >
                <span className="text-muted-foreground flex items-center gap-1.5 text-xs">
                  <Icon className={cn("size-3.5", it.tone)} />
                  {it.label}
                </span>
                <span className={cn("text-2xl font-semibold tabular-nums", it.tone)}>
                  {loaded ? it.value : "—"}
                </span>
                <span className="text-muted-foreground/70 truncate text-[10px] group-hover:text-muted-foreground">
                  {it.hint}
                </span>
              </button>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}
