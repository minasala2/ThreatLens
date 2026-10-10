import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import type { CurvePoint, SplitMetrics } from "../../api/types";
import { AXIS, fmt3, legendText, seriesColor, useIsDark } from "../../lib/charts";

interface Props {
  metrics: SplitMetrics;
  kind: "roc" | "pr";
  /** Every class of the run, so a class keeps its colour slot even if its curve is missing. */
  classes: string[];
}

const TEXT = {
  roc: { x: "False-positive rate", y: "True-positive rate", auc: "roc_auc" as const },
  pr: { x: "Recall", y: "Precision", auc: "pr_auc" as const },
};

/**
 * ROC or precision-recall curves, one line per class (one-vs-rest). The ROC chance line is the
 * diagonal. For PR, "chance" is the class's share of rows, which is why PR is the honest view
 * for rare classes: a PortScan curve near the top-right corner is hard to get by luck.
 */
export function CurveChart({ metrics, kind, classes }: Props) {
  const dark = useIsDark();
  const curves = metrics.curves ?? {};
  const text = TEXT[kind];
  const auc = (c: string) => metrics.per_class.find((p) => p.class === c)?.[text.auc] ?? null;

  return (
    <div style={{ height: 300 }}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart margin={{ left: 8, right: 16, bottom: 18 }}>
          <CartesianGrid stroke="#5a5a5a" strokeOpacity={0.25} />
          <XAxis
            type="number"
            dataKey="x"
            domain={[0, 1]}
            ticks={[0, 0.2, 0.4, 0.6, 0.8, 1]}
            {...AXIS}
            label={{ value: text.x, position: "insideBottom", offset: -10, fontSize: 12, fill: "#A3A3A3" }}
          />
          <YAxis
            type="number"
            domain={[0, 1]}
            ticks={[0, 0.2, 0.4, 0.6, 0.8, 1]}
            width={52}
            {...AXIS}
            label={{ value: text.y, angle: -90, position: "insideLeft", fontSize: 12, fill: "#A3A3A3", style: { textAnchor: "middle" } }}
          />
          <Tooltip
            formatter={(v, name) => [Number(v).toFixed(3), name]}
            labelFormatter={(x) => `${text.x}: ${Number(x).toFixed(3)}`}
            contentStyle={{ fontSize: 12, borderRadius: 8 }}
          />
          <Legend verticalAlign="top" height={28} wrapperStyle={{ fontSize: 12 }} formatter={legendText} />
          {kind === "roc" && (
            <Line
              data={[{ x: 0, y: 0 }, { x: 1, y: 1 }]}
              dataKey="y"
              name="chance"
              stroke="#5a5a5a"
              strokeDasharray="4 4"
              strokeWidth={1}
              dot={false}
              activeDot={false}
              isAnimationActive={false}
              legendType="none"
              tooltipType="none"
            />
          )}
          {classes.map((c, i) => {
            const curve = curves[c];
            if (!curve) return null;
            return (
              <Line
                key={c}
                data={toPoints(curve[kind])}
                dataKey="y"
                name={`${c} (AUC ${fmt3(auc(c))})`}
                stroke={seriesColor(i, dark)}
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
            );
          })}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

function toPoints(points: CurvePoint[]) {
  return points.map(([x, y]) => ({ x, y }));
}
