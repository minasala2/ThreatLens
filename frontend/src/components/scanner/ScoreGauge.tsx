/**
 * Half-circle gauge for P(phishing). The three coloured bands are the REAL verdict bands of the
 * active model (green < safe_cutoff <= amber < threshold <= red), so moving the threshold on the
 * Models page visibly moves the red zone here.
 */
interface Props {
  probability: number;
  safeCutoff: number;
  threshold: number;
}

const R = 80;
const CX = 100;
const CY = 95;

/** Point on the half circle for a value 0..1 (0 = left end, 1 = right end). */
function point(value: number, radius = R): [number, number] {
  const angle = Math.PI * (1 - value);
  return [CX + radius * Math.cos(angle), CY - radius * Math.sin(angle)];
}

function arc(from: number, to: number): string {
  const [x1, y1] = point(from);
  const [x2, y2] = point(to);
  return `M ${x1} ${y1} A ${R} ${R} 0 0 1 ${x2} ${y2}`;
}

export function ScoreGauge({ probability, safeCutoff, threshold }: Props) {
  const [nx, ny] = point(probability, R - 18);
  const bands = [
    { from: 0, to: safeCutoff, cls: "stroke-emerald-500" },
    { from: safeCutoff, to: threshold, cls: "stroke-amber-400" },
    { from: threshold, to: 1, cls: "stroke-red-500" },
  ].filter((b) => b.to - b.from > 0.0005);
  return (
    <svg viewBox="0 0 200 115" className="w-full max-w-[240px]" role="img" aria-label={`Phishing score ${(probability * 100).toFixed(0)} percent`}>
      {bands.map((b) => (
        <path key={b.cls} d={arc(b.from, b.to)} className={b.cls} strokeWidth={16} fill="none" />
      ))}
      <line x1={CX} y1={CY} x2={nx} y2={ny} className="stroke-slate-800 dark:stroke-slate-100" strokeWidth={3} strokeLinecap="round" />
      <circle cx={CX} cy={CY} r={5} className="fill-slate-800 dark:fill-slate-100" />
      <text x={CX} y={CY + 18} textAnchor="middle" className="fill-slate-700 text-[13px] font-semibold dark:fill-slate-200">
        {(probability * 100).toFixed(1)}%
      </text>
    </svg>
  );
}
