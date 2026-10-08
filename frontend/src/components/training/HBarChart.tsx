import { Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { AXIS, seriesColor, useIsDark } from "../../lib/charts";

interface Props {
  data: { name: string; value: number; note?: string }[];
  /** Upper end of the axis (1 for scores and shares); omit for automatic. */
  max?: number;
  format: (v: number) => string;
  valueLabel: string;
  labelWidth?: number;
}

/** One series of horizontal bars with the value printed at each bar's end (no legend needed). */
export function HBarChart({ data, max, format, valueLabel, labelWidth = 150 }: Props) {
  const dark = useIsDark();
  const height = Math.max(120, data.length * 30 + 40);
  return (
    <div style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ left: 4, right: 56 }} barCategoryGap={4}>
          <CartesianGrid horizontal={false} stroke="#94a3b8" strokeOpacity={0.25} />
          <XAxis type="number" domain={[0, max ?? "auto"]} tickFormatter={format} {...AXIS} />
          <YAxis type="category" dataKey="name" width={labelWidth} interval={0} {...AXIS} />
          <Tooltip
            cursor={{ fill: "#94a3b8", fillOpacity: 0.12 }}
            formatter={(v, _n, item) => [
              `${format(Number(v))}${(item.payload as { note?: string }).note ? ` (${(item.payload as { note?: string }).note})` : ""}`,
              valueLabel,
            ]}
            contentStyle={{ fontSize: 12, borderRadius: 8 }}
          />
          <Bar dataKey="value" fill={seriesColor(0, dark)} radius={[0, 4, 4, 0]} maxBarSize={22} isAnimationActive={false}>
            <LabelList dataKey="value" position="right" formatter={(v) => format(Number(v))} style={{ fontSize: 11, fill: "#64748b" }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
