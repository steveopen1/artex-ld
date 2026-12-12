/**
 * site-icons.tsx：资产模块的「站点图标」视图。
 *
 * 从后端缓存的 favicon 列表读数据，支持：
 *   - 触发后台扫描（只扫描资产库里出现过的 host，不会变成任意 SSRF）；
 *   - 网格展示图标 + 资产数 + 抓取状态；
 *   - 点卡片回到资产清单，按该 host 过滤。
 */
"use client";

import * as React from "react";

import { ImageIcon, Loader2Icon, RefreshCwIcon, SearchIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { AssetIconItem } from "@/lib/types";
import { cn } from "@/lib/utils";

function hostTone(host: string): string {
  let hash = 0;
  for (let i = 0; i < host.length; i++) hash = (hash * 31 + host.charCodeAt(i)) >>> 0;
  const hue = hash % 360;
  return `hsl(${hue} 55% 42%)`;
}

function SiteFavicon({ item }: { item: AssetIconItem }) {
  const [failed, setFailed] = React.useState(false);
  const letter = (item.host || "?")
    .replace(/^www\./, "")
    .slice(0, 1)
    .toUpperCase();
  if (item.has_icon && !failed) {
    return (
      <span className="flex size-10 shrink-0 items-center justify-center overflow-hidden rounded-lg border bg-white/90">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img
          src={item.signed_url || api.assetIconUrl(item.host, item.fetched_at)}
          alt={`${item.host} 图标`}
          className="size-7 object-contain"
          loading="lazy"
          onError={() => setFailed(true)}
        />
      </span>
    );
  }
  return (
    <span
      className="flex size-10 shrink-0 items-center justify-center rounded-lg border font-semibold text-sm text-white"
      style={{ backgroundColor: hostTone(item.host) }}
      aria-hidden="true"
    >
      {letter}
    </span>
  );
}

function statusMeta(item: AssetIconItem) {
  if (item.has_icon) return { label: "已抓取", tone: "text-emerald-600 dark:text-emerald-400" };
  if (item.status === "fetching") return { label: "抓取中", tone: "text-blue-600 dark:text-blue-400" };
  if (item.status === "error") return { label: "失败", tone: "text-rose-600 dark:text-rose-400" };
  return { label: "待扫描", tone: "text-muted-foreground" };
}

export function SiteIcons({ onOpenHost }: { onOpenHost: (host: string) => void }) {
  const [items, setItems] = React.useState<AssetIconItem[]>([]);
  const [scanning, setScanning] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [starting, setStarting] = React.useState(false);
  const [q, setQ] = React.useState("");

  const load = React.useCallback(() => {
    return api
      .assetIcons()
      .then((r) => {
        setItems(r.items);
        setScanning(r.scanning);
      })
      .catch(() => {
        // 保留上一次结果；轮询会重试。
      })
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), scanning ? 3000 : 15000);
    return () => clearInterval(timer);
  }, [load, scanning]);

  const scanned = items.filter((item) => item.has_icon).length;
  const failed = items.filter((item) => item.status === "error").length;

  const startScan = async () => {
    setStarting(true);
    try {
      const r = await api.scanAssetIcons();
      if (r.started) {
        setScanning(true);
        toast.success("已开始后台扫描站点图标");
      } else {
        toast.info("已有一轮扫描在进行中");
      }
      await load();
    } catch (e) {
      toast.error(`启动扫描失败：${(e as Error).message}`);
    } finally {
      setStarting(false);
    }
  };

  const keyword = q.trim().toLowerCase();
  const filtered = keyword ? items.filter((item) => item.host.toLowerCase().includes(keyword)) : items;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="过滤站点域名…"
            className="h-8 pl-8 text-xs"
          />
        </div>
        <span className="text-muted-foreground text-xs tabular-nums">
          已抓取 {scanned}/{items.length}
          {failed > 0 && <span className="ml-2 text-rose-500">失败 {failed}</span>}
        </span>
        <Button size="sm" onClick={() => void startScan()} disabled={starting || scanning}>
          {starting || scanning ? (
            <Loader2Icon className="size-3.5 animate-spin" />
          ) : (
            <RefreshCwIcon className="size-3.5" />
          )}
          {scanning ? "扫描中…" : "扫描缺失图标"}
        </Button>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 p-6 text-muted-foreground text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          加载站点图标…
        </div>
      ) : filtered.length === 0 ? (
        <div className="flex flex-col items-center gap-2 rounded-xl border border-dashed p-12 text-center">
          <ImageIcon className="size-6 text-muted-foreground" />
          <p className="text-muted-foreground text-sm">{keyword ? "没有匹配的站点" : "还没有可扫描的站点"}</p>
          {!keyword && <p className="text-muted-foreground/70 text-xs">资产库中出现过的根域名/主机都会列在这里。</p>}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
          {filtered.map((item) => {
            const meta = statusMeta(item);
            return (
              <button
                key={item.host}
                type="button"
                onClick={() => onOpenHost(item.host)}
                className="group flex min-w-0 items-center gap-3 rounded-xl border bg-card/60 px-3 py-2.5 text-left transition-colors hover:border-primary/40 hover:bg-accent/40"
                title={item.error || item.page_url || item.host}
              >
                <SiteFavicon item={item} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-sm">{item.host}</span>
                  <span className="mt-0.5 flex items-center gap-2 text-[11px] text-muted-foreground">
                    <span className="tabular-nums">{item.assets} 项资产</span>
                    <span className={meta.tone}>{meta.label}</span>
                  </span>
                </span>
                {item.status === "error" && <TriangleAlertIcon className="size-3.5 shrink-0 text-rose-500" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
