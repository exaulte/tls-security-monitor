import type { ExpiryStatus } from "@/lib/types";

const BAR: Record<ExpiryStatus, string> = {
  Healthy: "bg-emerald-400",
  "Expiring Soon": "bg-amber-400",
  Critical: "bg-orange-400",
  Expired: "bg-rose-400",
  Unknown: "bg-slate-500",
};

export function ExpiryBar({
  daysRemaining,
  status,
}: {
  daysRemaining: number | null;
  status: ExpiryStatus;
}) {
  const width =
    daysRemaining == null
      ? 8
      : daysRemaining < 0
        ? 100
        : Math.max(8, Math.min(100, (daysRemaining / 90) * 100));

  return (
    <div className="min-w-[120px]">
      <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-slate-400">
        <span>{status}</span>
        <span className="font-mono text-slate-300">
          {daysRemaining == null ? "—" : `${daysRemaining}d`}
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full rounded-full ${BAR[status]}`} style={{ width: `${width}%` }} />
      </div>
    </div>
  );
}
