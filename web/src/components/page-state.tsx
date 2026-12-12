/**
 * page-state.tsx：页面三态的统一封装（加载 / 空 / 错误）。
 *
 * 为什么需要它：
 *   现在 31 个页面的"加载中"和"没有数据"各写各的 ——
 *   · 只有 2 个 tab 写了骨架屏，其余页面加载时是**整片空白**，
 *     甲方演示时"点进去白一秒"是最掉价的观感；
 *   · 空态有的用 Empty（插画+标题+说明），有的只有一行灰字，密度不齐。
 *
 *   三态本身没有业务差异，差异只在**骨架的形状**和**空态文案**。
 *   所以这里抽掉三态的外壳与节奏，只把这两样留给调用方。
 *
 * 设计约束：
 *   · 骨架形状要贴近真实内容（表格就画行、卡片就画卡），否则加载完会"跳一下"，
 *     比直接空白更晃眼。用 `Skeleton` 的变体（rows/cards/list/text）覆盖常见形态。
 *   · 空态必须有**下一步动作**（action），只写"暂无数据"等于把用户丢在原地。
 *   · 错误态保留重试入口，不让人只能刷新整页。
 */
"use client";

import * as React from "react";

import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { FilteredEmptyState } from "@/components/filtered-empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

/** 骨架形状：贴近真实内容的排布，减少"加载完跳一下"。 */
export type SkeletonShape = "table" | "cards" | "list" | "text";

export function PageSkeleton({
  shape = "list",
  rows = 6,
  className,
}: {
  shape?: SkeletonShape;
  rows?: number;
  className?: string;
}) {
  if (shape === "table") {
    return (
      <div className={cn("flex flex-col gap-2", className)} aria-hidden>
        {/* 表头 */}
        <div className="flex gap-3 border-b pb-2">
          {[12, 24, 28, 20, 16].map((w, i) => (
            <Skeleton key={i} className="h-3 shrink-0" style={{ width: `${w}%` }} />
          ))}
        </div>
        {Array.from({ length: rows }).map((_, r) => (
          <div key={r} className="flex items-center gap-3 py-1.5">
            {[12, 24, 28, 20, 16].map((w, i) => (
              <Skeleton key={i} className="h-3.5 shrink-0" style={{ width: `${w}%` }} />
            ))}
          </div>
        ))}
      </div>
    );
  }

  if (shape === "cards") {
    return (
      <div className={cn("grid gap-3 sm:grid-cols-2 lg:grid-cols-3", className)} aria-hidden>
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="flex flex-col gap-2 rounded-xl border p-4">
            <div className="flex items-center gap-2">
              <Skeleton className="size-8 rounded-lg" />
              <Skeleton className="h-4 w-24" />
            </div>
            <Skeleton className="h-3 w-full" />
            <Skeleton className="h-3 w-4/5" />
            <div className="mt-1 flex gap-2">
              <Skeleton className="h-4 w-14 rounded" />
              <Skeleton className="h-4 w-14 rounded" />
            </div>
          </div>
        ))}
      </div>
    );
  }

  if (shape === "text") {
    return (
      <div className={cn("flex flex-col gap-2", className)} aria-hidden>
        <Skeleton className="h-5 w-1/3" />
        {Array.from({ length: rows }).map((_, i) => (
          <Skeleton key={i} className="h-3.5" style={{ width: `${88 - (i % 3) * 12}%` }} />
        ))}
      </div>
    );
  }

  // list：最通用的一行一条
  return (
    <div className={cn("flex flex-col gap-2", className)} aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-3 rounded-lg border px-3 py-2.5">
          <Skeleton className="size-7 shrink-0 rounded" />
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <Skeleton className="h-3.5" style={{ width: `${60 - (i % 4) * 8}%` }} />
            <Skeleton className="h-3 w-1/3" />
          </div>
          <Skeleton className="h-6 w-16 shrink-0 rounded" />
        </div>
      ))}
    </div>
  );
}

/**
 * PageEmpty：统一的空态。
 *   icon    —— 用页面自己的图标（让空态也能"认出"是哪一页）
 *   title   —— 说清"这里本该有什么"
 *   hint    —— 为什么空（可选；比 title 更具体的一句）
 *   action  —— 下一步动作（**必须有**，否则用户不知道能干嘛）
 */
export function PageEmpty({
  icon,
  title,
  hint,
  action,
  /** true = 嵌在已有 Card 内，不再画外边框（避免双层描边）。 */
  bare = false,
  className,
}: {
  icon?: React.ReactNode;
  title: string;
  hint?: string;
  action?: React.ReactNode;
  bare?: boolean;
  className?: string;
}) {
  return (
    <Empty className={cn(bare ? "py-10" : "border py-14", className)}>
      <EmptyHeader>
        {icon ? <EmptyMedia variant="icon">{icon}</EmptyMedia> : null}
        <EmptyTitle>{title}</EmptyTitle>
        {hint ? <EmptyDescription>{hint}</EmptyDescription> : null}
      </EmptyHeader>
      {action ? <EmptyContent>{action}</EmptyContent> : null}
    </Empty>
  );
}

/**
 * PageError：统一的错误态。保留重试入口 —— 不给重试，用户只能刷新整页。
 */
export function PageError({
  message,
  onRetry,
  className,
}: {
  message: string;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <Empty className={cn("border border-destructive/40 py-14", className)}>
      <EmptyHeader>
        <EmptyTitle className="text-destructive">加载失败</EmptyTitle>
        <EmptyDescription>{message}</EmptyDescription>
      </EmptyHeader>
      {onRetry ? (
        <EmptyContent>
          <button
            type="button"
            onClick={onRetry}
            className="text-sm underline underline-offset-4 hover:text-foreground"
          >
            重试
          </button>
        </EmptyContent>
      ) : null}
    </Empty>
  );
}

/**
 * PageState：按三态之一渲染。
 * 用一个组件把"if (loading) ... if (error) ... if (!items.length) ..." 三连
 * 收成一次调用 —— 各页面自己写这三连时，顺序和样式必然漂移。
 */
export function PageState({
  loading,
  error,
  empty,
  rows,
  filtered = false,
  onClearFilters,
  onRetry,
  skeleton = "list",
  skeletonRows = 6,
  emptyProps,
  children,
}: {
  loading: boolean;
  error?: string | null;
  empty?: boolean;
  /** true = 空结果是筛选造成的：走 FilteredEmptyState（带「清除筛选」）。 */
  filtered?: boolean;
  rows?: readonly unknown[];
  onClearFilters?: () => void;
  onRetry?: () => void;
  skeleton?: SkeletonShape;
  skeletonRows?: number;
  emptyProps: { icon?: React.ReactNode; title: string; hint?: string; action?: React.ReactNode; bare?: boolean };
  children: React.ReactNode;
}) {
  if (loading) return <PageSkeleton shape={skeleton} rows={skeletonRows} />;
  if (error) return <PageError message={error} onRetry={onRetry} />;
  const isEmpty = rows ? rows.length === 0 : Boolean(empty);
  if (isEmpty) {
    // 筛选导致为空与数据本身为空是两件事：前者要给「清除筛选」的出口，
    // 后者要说明「数据产生后会出现在这里」。混成一句会让用户反复清筛选。
    if (filtered) {
      return (
        <FilteredEmptyState
          title={emptyProps.title}
          description={emptyProps.hint}
          hasFilters
          onClearFilters={onClearFilters}
        />
      );
    }
    return <PageEmpty {...emptyProps} />;
  }
  return <>{children}</>;
}
