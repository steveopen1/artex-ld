/**
 * host-assets.tsx：宿主标签页的资产表格，按企业分组展示主域名/子域名/IP/服务，选中行联动其发现列表。
 * 主要函数/类型：
 *   - HostAssets：表格主体，选中行后经 api.findingsPage 拉取该宿主资产下的发现
 */
"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { ChevronRight, Globe, Loader2 } from "lucide-react";

import { InlineCopy } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { AssetHostRow, AssetIconItem, Finding, Severity } from "@/lib/types";
import { vulnClassLabel } from "@/lib/vulnclass";
import { cn } from "@/lib/utils";

const severityText: Record<Severity, string> = { critical: "严重", high: "高危", medium: "中危", low: "低危" };
const severityClass: Record<Severity, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-500 text-black",
  low: "bg-slate-500 text-white",
};

function HostFavicon({ host, icon }: { host?: string; icon?: AssetIconItem }) {
  const [failed, setFailed] = useState(false);
  if (!host) return null;
  if (icon?.has_icon && !failed) {
    return (
      // eslint-disable-next-line @next/next/no-img-element
      <img
        src={icon.signed_url || api.assetIconUrl(icon.host, icon.fetched_at)}
        alt=""
        className="size-4 shrink-0 rounded-sm"
        loading="lazy"
        onError={() => setFailed(true)}
      />
    );
  }
  return <Globe className="size-3.5 shrink-0 text-muted-foreground/60" />;
}

export function HostAssets({
  rows,
  selectedKey,
  onSelect,
}: {
  rows: AssetHostRow[];
  selectedKey: string | null;
  onSelect: (key: string | null) => void;
}) {
  const selected = rows.find((row) => row.key === selectedKey) ?? null;
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingTotal, setFindingTotal] = useState(0);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [error, setError] = useState("");
  const [icons, setIcons] = useState<Record<string, AssetIconItem>>({});

  useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .assetIcons()
        .then((r) => {
          if (!alive) return;
          setIcons(Object.fromEntries(r.items.map((item) => [item.host.toLowerCase(), item])));
        })
        .catch(() => {
          // 图标只是装饰；失败不影响资产表格。
        });
    void load();
    const timer = setInterval(load, 20000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!selected) {
      setFindings([]);
      setFindingTotal(0);
      return;
    }
    let cancelled = false;
    setLoadingFindings(true);
    setError("");
    api
      .findingsPage({ page: 1, pageSize: 50, sort: "severity", assetIDs: selected.asset_ids })
      .then((result) => {
        if (cancelled) return;
        setFindings(result.items ?? []);
        setFindingTotal(result.total ?? 0);
      })
      .catch((err) => !cancelled && setError(err instanceof Error ? err.message : String(err)))
      .finally(() => !cancelled && setLoadingFindings(false));
    return () => {
      cancelled = true;
    };
  }, [selected]);

  let previousCompany = "";

  return (
    <div className="space-y-2">
      {/* 紧凑单行清单：一行 = 一个 host。参考 NextAssets 的资产中心，
          只保留「能决定要不要点进去」的信息：图标 + 域名、IP、服务数、
          漏洞分布；其余细节放进右侧抽屉。 */}
      <div className="overflow-hidden rounded-lg border">
        <div className="hidden items-center gap-3 border-b bg-muted/30 px-3 py-2 text-[11px] font-medium text-muted-foreground md:grid md:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_auto] xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1.1fr)_auto]">
          <span>站点</span>
          <span>IP</span>
          <span className="hidden xl:block">服务 / 接口</span>
          <span className="text-right">漏洞</span>
        </div>
        <div className="divide-y">
          {rows.map((row) => {
            const company = row.company_name || "未归属";
            const showCompany = company !== previousCompany;
            previousCompany = company;
            const primarySubdomain = row.subdomains[0] ?? "";
            const active = selectedKey === row.key;
            return (
              <button
                key={row.key}
                type="button"
                onClick={() => onSelect(active ? null : row.key)}
                aria-pressed={active}
                className={cn(
                  "grid w-full min-w-0 grid-cols-1 items-center gap-x-3 gap-y-1 px-3 py-2 text-left transition-colors md:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_auto] xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1.1fr)_auto]",
                  active ? "bg-primary/[0.06]" : "hover:bg-accent/40",
                )}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <HostFavicon
                    host={row.root_domain || row.ip}
                    icon={icons[(row.root_domain || row.ip || "").toLowerCase()]}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex min-w-0 items-baseline gap-1.5">
                      <span className="truncate font-medium text-sm">{row.root_domain || row.ip || "—"}</span>
                      {showCompany && company !== "未归属" && (
                        <span className="shrink-0 rounded bg-muted px-1 text-[10px] text-muted-foreground">
                          {company}
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 flex items-center gap-1.5 text-[10px] text-muted-foreground">
                      {primarySubdomain && <span className="truncate">{primarySubdomain}</span>}
                      {row.subdomains.length > 1 && <span className="shrink-0">+{row.subdomains.length - 1}</span>}
                    </span>
                  </span>
                </span>

                <span className="min-w-0 truncate font-mono text-xs text-muted-foreground md:text-foreground/80">
                  {row.ip || "—"}
                </span>

                <span className="hidden min-w-0 flex-wrap items-center gap-1 xl:flex">
                  {row.services.slice(0, 2).map((service) => (
                    <span
                      key={service.asset_id}
                      className="max-w-[16rem] truncate rounded border border-border/60 bg-background/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                      title={service.label}
                    >
                      {service.label}
                    </span>
                  ))}
                  {row.services.length > 2 && (
                    <span className="shrink-0 text-[10px] text-muted-foreground tabular-nums">
                      +{row.services.length - 2}
                    </span>
                  )}
                  {row.services.length === 0 && <span className="text-[10px] text-muted-foreground">—</span>}
                </span>

                <span className="flex shrink-0 items-center justify-end gap-1">
                  {row.critical > 0 && (
                    <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-medium text-[10px] text-rose-500">
                      严 {row.critical}
                    </span>
                  )}
                  {row.high > 0 && (
                    <span className="rounded bg-orange-500/15 px-1.5 py-0.5 font-medium text-[10px] text-orange-500">
                      高 {row.high}
                    </span>
                  )}
                  {row.medium > 0 && (
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-medium text-[10px] text-amber-500">
                      中 {row.medium}
                    </span>
                  )}
                  {row.low > 0 && (
                    <span className="rounded bg-slate-500/15 px-1.5 py-0.5 font-medium text-[10px] text-slate-400">
                      低 {row.low}
                    </span>
                  )}
                  <ChevronRight className={cn("size-3.5 text-muted-foreground/50", active && "text-link")} />
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 宿主发现：改为右侧抽屉。
          之前是内嵌在表格下方的一段，三列 grid 在窄容器里会把正文列压成 0
          （任务描述常是一整条 URL，auto 列按 max-content 撑到上千像素），
          表现就是正文逐字竖排。抽屉里单列堆叠，不存在列宽竞争。 */}
      <Sheet open={selected !== null} onOpenChange={(open) => !open && onSelect(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-xl">
          {selected && (
            <>
              <SheetHeader className="border-b p-4 pr-12">
                <SheetTitle className="flex items-center gap-2 text-sm">
                  <Globe className="size-4 shrink-0" />
                  <span className="min-w-0 truncate">{selected.ip} 的发现</span>
                  <span className="shrink-0 font-normal text-muted-foreground text-xs tabular-nums">
                    {findingTotal} 条
                  </span>
                </SheetTitle>
                <SheetDescription className="truncate text-xs">{selected.root_domain || "裸 IP"}</SheetDescription>
              </SheetHeader>

              <ScrollArea className="min-h-0 flex-1">
                {loadingFindings ? (
                  <div className="flex items-center gap-2 p-6 text-muted-foreground text-sm">
                    <Loader2 className="size-4 animate-spin" />
                    加载发现…
                  </div>
                ) : error ? (
                  <div className="p-4 text-destructive text-sm">{error}</div>
                ) : findings.length === 0 ? (
                  <div className="p-6 text-muted-foreground text-sm">该宿主暂无发现。</div>
                ) : (
                  <div className="flex flex-col gap-2 p-3">
                    {findings.map((finding) => (
                      <article key={finding.id} className="rounded-md border px-3 py-2.5">
                        <div className="flex items-start gap-2">
                          <Badge
                            className={cn("shrink-0 self-start whitespace-nowrap", severityClass[finding.severity])}
                          >
                            {severityText[finding.severity]}
                          </Badge>
                          <Link
                            href={`/function/findings/detail/?id=${finding.id}`}
                            className="min-w-0 flex-1 font-medium text-sm leading-snug [overflow-wrap:anywhere] hover:text-link hover:underline"
                            title={finding.name || vulnClassLabel(finding.vulnclass ?? "")}
                          >
                            {finding.name || vulnClassLabel(finding.vulnclass ?? "")}
                          </Link>
                        </div>
                        {/* 摘要里常带长 URL：anywhere 才能在抽屉宽度内正常折行 */}
                        <p className="mt-1 line-clamp-4 text-muted-foreground text-xs leading-relaxed [overflow-wrap:anywhere]">
                          {finding.summary || "暂无摘要"}
                        </p>
                        <div className="mt-1.5 flex items-center gap-2 text-[10px] text-muted-foreground/70">
                          <span className="shrink-0 rounded bg-muted px-1 py-0.5">{vulnClassLabel(finding.vulnclass ?? "")}</span>
                          <span className="min-w-0 flex-1 truncate">
                            {finding.task_description || `任务 #${finding.task_id || "—"}`}
                          </span>
                        </div>
                      </article>
                    ))}
                    {findingTotal > findings.length && (
                      <p className="py-1 text-center text-[11px] text-muted-foreground">
                        仅显示前 {findings.length} 条，共 {findingTotal} 条
                      </p>
                    )}
                  </div>
                )}
              </ScrollArea>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
