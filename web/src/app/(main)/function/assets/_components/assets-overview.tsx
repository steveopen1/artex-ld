/**
 * assets-overview.tsx：资产模块的「概览」视图。
 *
 * 资产模块原来的首屏直接是一张按类型切分的表格；这里先回答"我有什么"：
 *   - 规模（资产、站点、企业、图标覆盖）
 *   - 构成（类型分布，可点击下钻）
 *   - 重点站点（资产数最多的 host）
 *   - 站点图标预览（后台抓取的 favicon）
 * 具体的逐条资产仍放在「资产清单」里。
 */
"use client";

import * as React from "react";

import { BuildingIcon, Globe2Icon, ImageIcon, LayersIcon, Loader2Icon, NetworkIcon } from "lucide-react";

import { DistributionBar, type VizTone } from "@/components/biz-viz";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { AssetHostRow, AssetIconItem, Company } from "@/lib/types";
import { cn } from "@/lib/utils";

import type { AssetView } from "./asset-view";

function Kpi({
  icon: Icon,
  label,
  value,
  hint,
  tone,
  onClick,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone: string;
  onClick?: () => void;
}) {
  const Comp = onClick ? "button" : "div";
  return (
    <Comp
      type={onClick ? "button" : undefined}
      onClick={onClick}
      className={cn(
        "flex min-w-0 flex-col gap-2 rounded-xl border bg-card/60 px-3 py-3 text-left",
        onClick && "transition-colors hover:border-primary/40 hover:bg-accent/40",
      )}
    >
      <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
        <span className={cn("flex size-6 items-center justify-center rounded-md", tone)}>
          <Icon className="size-3.5" />
        </span>
        {label}
      </span>
      <span className="font-semibold text-xl tabular-nums">{value}</span>
      {hint && <span className="truncate text-[10px] text-muted-foreground">{hint}</span>}
    </Comp>
  );
}

export function AssetsOverview({
  counts,
  companies,
  segments,
  onView,
  onOpenHost,
}: {
  counts: Record<string, number>;
  companies: Company[];
  segments: { label: string; value: number; tone: VizTone }[];
  onView: (view: AssetView) => void;
  onOpenHost: (host: string) => void;
}) {
  const [hosts, setHosts] = React.useState<AssetHostRow[]>([]);
  const [icons, setIcons] = React.useState<AssetIconItem[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let alive = true;
    Promise.all([
      api.hostAssets("", "", 6, 0).catch(() => ({ hosts: [], total: 0 })),
      api.assetIcons().catch(() => ({ items: [], scanning: false })),
    ]).then(([hostPage, iconPage]) => {
      if (!alive) return;
      setHosts(hostPage.hosts);
      setIcons(iconPage.items);
      setLoading(false);
    });
    return () => {
      alive = false;
    };
  }, []);

  const totalAssets = Object.values(counts).reduce((sum, n) => sum + n, 0);
  const coveredIcons = icons.filter((item) => item.has_icon).length;
  const withIcons = icons.slice(0, 8);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi
          icon={LayersIcon}
          label="资产总量"
          value={totalAssets}
          hint="接口 / 服务 / 域名 / IP 合计"
          tone="bg-sky-500/10 text-sky-600 dark:text-sky-300"
          onClick={() => onView("inventory")}
        />
        <Kpi
          icon={Globe2Icon}
          label="站点 / 主机"
          value={icons.length}
          hint="出现过根域名或主机的资产"
          tone="bg-violet-500/10 text-violet-600 dark:text-violet-300"
          onClick={() => onView("icons")}
        />
        <Kpi
          icon={BuildingIcon}
          label="归属企业"
          value={companies.length}
          hint="已登记的企业范围"
          tone="bg-amber-500/10 text-amber-600 dark:text-amber-300"
          onClick={() => onView("companies")}
        />
        <Kpi
          icon={ImageIcon}
          label="图标覆盖"
          value={`${coveredIcons}/${icons.length}`}
          hint={icons.length ? `${Math.round((coveredIcons / icons.length) * 100)}% 站点已抓到 favicon` : "尚未扫描"}
          tone="bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
          onClick={() => onView("icons")}
        />
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">资产构成</CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-4">
            {segments.length ? (
              <DistributionBar segments={segments} title="按类型" onSelect={() => onView("inventory")} />
            ) : (
              <p className="py-6 text-center text-muted-foreground text-xs">还没有资产数据。</p>
            )}
          </CardContent>
        </Card>

        <Card className="flex min-h-0 flex-col">
          <CardHeader className="flex items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ImageIcon className="size-4 text-muted-foreground" />
              站点图标
            </CardTitle>
            <Button size="xs" variant="ghost" onClick={() => onView("icons")}>
              查看全部
            </Button>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-center px-4 pb-4">
            {withIcons.length ? (
              <div className="grid grid-cols-4 gap-2">
                {withIcons.map((item) => (
                  <button
                    key={item.host}
                    type="button"
                    onClick={() => onOpenHost(item.host)}
                    className="flex min-w-0 flex-col items-center gap-1 rounded-lg border p-2 transition-colors hover:border-primary/40 hover:bg-accent/40"
                    title={item.host}
                  >
                    <span className="flex size-8 items-center justify-center overflow-hidden rounded-md border bg-white/90">
                      {item.has_icon ? (
                        /* eslint-disable-next-line @next/next/no-img-element */
                        <img
                          src={item.signed_url || api.assetIconUrl(item.host, item.fetched_at)}
                          alt=""
                          className="size-6 object-contain"
                        />
                      ) : (
                        <Globe2Icon className="size-4 text-muted-foreground" />
                      )}
                    </span>
                    <span className="w-full truncate text-center text-[10px] text-muted-foreground">{item.host}</span>
                  </button>
                ))}
              </div>
            ) : (
              <p className="py-6 text-center text-muted-foreground text-xs">
                还没有站点图标，进入「站点图标」触发扫描。
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-3 xl:grid-cols-2">
        <Card>
          <CardHeader className="flex items-center justify-between pb-2">
            <CardTitle className="text-sm">资产最多的站点</CardTitle>
            <Button size="xs" variant="ghost" onClick={() => onView("inventory")}>
              查看清单
            </Button>
          </CardHeader>
          <CardContent className="px-4 pb-4">
            {hosts.length ? (
              <div className="flex flex-col divide-y">
                {hosts.map((host) => {
                  const name = host.root_domain || host.ip || host.key;
                  return (
                    <button
                      key={host.key}
                      type="button"
                      onClick={() => onOpenHost(name)}
                      className="flex min-w-0 items-center gap-2 py-2 text-left hover:text-link"
                    >
                      <NetworkIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      <span className="min-w-0 flex-1 truncate text-xs">{name}</span>
                      <span className="shrink-0 text-[10px] text-muted-foreground tabular-nums">
                        {host.services.length} 服务 · {host.asset_ids.length} 资产
                      </span>
                    </button>
                  );
                })}
              </div>
            ) : (
              <p className="py-4 text-center text-muted-foreground text-xs">{loading ? "加载中…" : "暂无站点。"}</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex items-center justify-between pb-2">
            <CardTitle className="text-sm">企业</CardTitle>
            <Button size="xs" variant="ghost" onClick={() => onView("companies")}>
              查看全部
            </Button>
          </CardHeader>
          <CardContent className="px-4 pb-4">
            {companies.length ? (
              <div className="flex flex-col divide-y">
                {companies.slice(0, 6).map((company) => (
                  <div key={company.id} className="flex items-center gap-2 py-2 text-xs">
                    <BuildingIcon className="size-3.5 shrink-0 text-muted-foreground" />
                    <span className="min-w-0 flex-1 truncate">{company.name}</span>
                    <span className="shrink-0 text-[10px] text-muted-foreground tabular-nums">
                      {company.asset_count ?? 0} 资产
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="py-4 text-center text-muted-foreground text-xs">还没有企业。</p>
            )}
          </CardContent>
        </Card>
      </div>

      {loading && (
        <span className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
          <Loader2Icon className="size-3 animate-spin" />
          正在加载概览…
        </span>
      )}
    </div>
  );
}
