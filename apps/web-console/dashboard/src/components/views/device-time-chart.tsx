"use client";

import { useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Card, CardAction, CardDescription, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import {
  ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig,
} from "@/components/ui/chart";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { unitSymbol } from "./device-ui";

export type TimePoint = { at: number; value: number | null };
export type TimeSeries = { id: string; label: string; unit: string; points: TimePoint[] };

const timeTick = new Intl.DateTimeFormat("en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" });

const HOUR = 3_600_000;
const ranges = [["7d", "Last 7 days", 168 * HOUR], ["24h", "Last 24 hours", 24 * HOUR], ["6h", "Last 6 hours", 6 * HOUR], ["1h", "Last hour", HOUR]] as const;

// dashboard-01 ChartAreaInteractive for one page of measurements. Series that
// share a unit are drawn together; a unit selector appears only when the page
// holds more than one. Null points are skipped, never plotted as zero.
export function DeviceTimeChart({ title, description, series, selector, probability = false }: {
  title: string;
  description?: string;
  series: TimeSeries[];
  selector: string;
  probability?: boolean;
}) {
  const [unit, setUnit] = useState("");
  const [range, setRange] = useState("all");
  const units = useMemo(() => Array.from(new Set(series.map((item) => item.unit))), [series]);
  const activeUnit = units.includes(unit) ? unit : units[0];
  const shown = useMemo(() => series.filter((item) => item.unit === activeUnit), [series, activeUnit]);

  const { data, config, span, newest } = useMemo(() => {
    const rows = new Map<number, Record<string, number>>();
    const config: ChartConfig = {};
    let oldest = Infinity;
    let newest = -Infinity;
    shown.forEach((item, index) => {
      config[`s${index}`] = { label: item.label, color: `var(--chart-${(index % 5) + 1})` };
      for (const point of item.points) {
        if (point.value === null) continue;
        oldest = Math.min(oldest, point.at);
        newest = Math.max(newest, point.at);
        rows.set(point.at, { ...rows.get(point.at), at: point.at, [`s${index}`]: point.value });
      }
    });
    return { data: Array.from(rows.values()).sort((a, b) => a.at - b.at), config, span: newest - oldest, newest };
  }, [shown]);

  if (!shown.length || !data.length) return null;

  const options = ranges.filter(([, , length]) => length < span);
  const window = ranges.find(([key]) => key === range);
  const visible = window && options.includes(window) ? data.filter((row) => row.at >= newest - window[2]) : data;
  const symbol = unitSymbol(activeUnit).trim();
  const zeroBased = probability || activeUnit === "percent" || activeUnit === "%";
  const singleLabel = shown.length === 1 ? shown[0]?.label : undefined;
  const metaLabel = description
    ?? (singleLabel
      ? `${singleLabel}${symbol ? ` (${symbol})` : ""} · UTC`
      : `${symbol ? `${symbol} · ` : ""}UTC`);

  return <Card className="@container/card min-w-0 gap-2 py-3.5">
    <CardHeader className="items-center">
      <CardTitle className="text-sm font-semibold"><h2>{title}</h2></CardTitle>
      <CardDescription className="text-xs">{metaLabel}</CardDescription>
      <CardAction className="flex items-center gap-2">
        {units.length > 1 && <Select value={activeUnit} onValueChange={setUnit}>
          <SelectTrigger size="sm" className="w-36" aria-label={selector}><SelectValue /></SelectTrigger>
          <SelectContent>{units.map((item) => <SelectItem key={item} value={item}>{item || "No unit"}</SelectItem>)}</SelectContent>
        </Select>}
        {options.length > 0 && <>
          <ToggleGroup type="single" value={window && options.includes(window) ? range : "all"} onValueChange={(value) => value && setRange(value)}
            variant="outline" className="hidden *:data-[slot=toggle-group-item]:px-4! @[767px]/card:flex" aria-label="Time range">
            <ToggleGroupItem value="all">All</ToggleGroupItem>
            {options.map(([key, label]) => <ToggleGroupItem key={key} value={key}>{label.replace("Last ", "")}</ToggleGroupItem>)}
          </ToggleGroup>
          <Select value={window && options.includes(window) ? range : "all"} onValueChange={setRange}>
            <SelectTrigger size="sm" className="w-36 @[767px]/card:hidden" aria-label="Time range"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All</SelectItem>
              {options.map(([key, label]) => <SelectItem key={key} value={key}>{label}</SelectItem>)}
            </SelectContent>
          </Select>
        </>}
      </CardAction>
    </CardHeader>
    <CardContent>
      <ChartContainer aria-label={`${title}. ${shown.map((item) => item.label).join(", ")}${symbol ? ` (${symbol})` : ""}.`} className="aspect-auto h-[250px] w-full" config={config}>
        <AreaChart accessibilityLayer data={visible} margin={{ left: 0, right: 12 }}>
          <defs>
            {shown.map((_, index) => <linearGradient key={index} id={`fill-s${index}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={`var(--color-s${index})`} stopOpacity={0.6} />
              <stop offset="95%" stopColor={`var(--color-s${index})`} stopOpacity={0.05} />
            </linearGradient>)}
          </defs>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="at" type="number" scale="time" domain={["dataMin", "dataMax"]} tickFormatter={(at: number) => timeTick.format(at)} minTickGap={32} tickLine={false} axisLine={false} tickMargin={8} />
          <YAxis type="number" width={42} tickLine={false} axisLine={false} domain={zeroBased ? [0, 100] : ["auto", "auto"]} tickFormatter={(value: number) => `${value}`} />
          <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="dot"
            labelFormatter={(_, entries) => {
              const at: unknown = entries[0]?.payload?.at;
              return typeof at === "number" ? new Date(at).toISOString() : undefined;
            }}
            formatter={(value, name) => <span className="flex w-full items-center justify-between gap-4">
              <span className="text-muted-foreground">{config[String(name)]?.label ?? name}</span>
              <span className="font-mono font-medium tabular-nums">{value}{symbol && (symbol === "%" ? "%" : ` ${symbol}`)}</span>
            </span>}
          />} />
          {shown.map((_, index) => <Area key={index} dataKey={`s${index}`} type="linear" fill={`url(#fill-s${index})`} stroke={`var(--color-s${index})`}
            strokeWidth={2} dot={{ r: 3 }} connectNulls isAnimationActive={false} />)}
          {shown.length > 1 && <ChartLegend content={<ChartLegendContent />} />}
        </AreaChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}
