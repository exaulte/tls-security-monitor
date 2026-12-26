import type { GradeLetter } from "@/lib/types";

const STYLES: Record<GradeLetter, string> = {
  "A+": "bg-emerald-400/15 text-emerald-300 ring-emerald-400/30",
  A: "bg-emerald-400/15 text-emerald-300 ring-emerald-400/30",
  B: "bg-sky-400/15 text-sky-300 ring-sky-400/30",
  C: "bg-amber-400/15 text-amber-300 ring-amber-400/30",
  D: "bg-orange-400/15 text-orange-300 ring-orange-400/30",
  F: "bg-rose-400/15 text-rose-300 ring-rose-400/30",
};

export function GradeBadge({
  letter,
  score,
}: {
  letter: GradeLetter;
  score?: number;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ring-1 ${STYLES[letter]}`}
    >
      <span>{letter}</span>
      {score != null ? <span className="font-mono text-[11px] opacity-80">{score}</span> : null}
    </span>
  );
}
