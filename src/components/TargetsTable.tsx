"use client";

import { GradeBadge } from "@/components/GradeBadge";
import { ExpiryBar } from "@/components/ExpiryBar";
import type { GradeLetter, ScanResult } from "@/lib/types";

export type SortKey = "hostname" | "grade" | "expiry" | "latency" | "scannedAt";
export type GradeFilter = "all" | "A" | "B" | "C" | "D" | "F";
export type StatusFilter = "all" | "expiring" | "headers" | "failed";

export function TargetsTable({
  results,
  selectedId,
  query,
  gradeFilter,
  statusFilter,
  sortKey,
  sortDir,
  onQuery,
  onGradeFilter,
  onStatusFilter,
  onSort,
  onSelect,
}: {
  results: ScanResult[];
  selectedId: string | null;
  query: string;
  gradeFilter: GradeFilter;
  statusFilter: StatusFilter;
  sortKey: SortKey;
  sortDir: "asc" | "desc";
  onQuery: (value: string) => void;
  onGradeFilter: (value: GradeFilter) => void;
  onStatusFilter: (value: StatusFilter) => void;
  onSort: (key: SortKey) => void;
  onSelect: (id: string) => void;
}) {
  return (
    <section className="overflow-hidden rounded-2xl border border-[#1e2a44] bg-[#0f1728]/90">
      <div className="flex flex-col gap-3 border-b border-[#1e2a44] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-white">Monitored targets</h2>
          <p className="text-xs text-slate-500">Sort, filter, and open a row for the full report.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={query}
            onChange={(event) => onQuery(event.target.value)}
            placeholder="Filter hostname"
            className="h-9 rounded-lg border border-[#243352] bg-[#0b1220] px-3 text-sm text-white outline-none placeholder:text-slate-500"
          />
          <select
            value={gradeFilter}
            onChange={(event) => onGradeFilter(event.target.value as GradeFilter)}
            className="h-9 rounded-lg border border-[#243352] bg-[#0b1220] px-2 text-sm text-white"
          >
            <option value="all">All grades</option>
            <option value="A">A+ / A</option>
            <option value="B">B</option>
            <option value="C">C</option>
            <option value="D">D</option>
            <option value="F">F</option>
          </select>
          <select
            value={statusFilter}
            onChange={(event) => onStatusFilter(event.target.value as StatusFilter)}
            className="h-9 rounded-lg border border-[#243352] bg-[#0b1220] px-2 text-sm text-white"
          >
            <option value="all">All statuses</option>
            <option value="expiring">Expiring &lt;30d</option>
            <option value="headers">Missing critical headers</option>
            <option value="failed">Failed / unreachable</option>
          </select>
        </div>
      </div>

      {results.length === 0 ? (
        <div className="px-4 py-12 text-center text-sm text-slate-400">
          No targets match this view. Adjust the filters, load the sample fleet, or scan a public domain.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-[#0b1220] text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <SortHeader label="Target" active={sortKey === "hostname"} dir={sortDir} onClick={() => onSort("hostname")} />
                <SortHeader label="Grade" active={sortKey === "grade"} dir={sortDir} onClick={() => onSort("grade")} />
                <SortHeader label="Certificate" active={sortKey === "expiry"} dir={sortDir} onClick={() => onSort("expiry")} />
                <SortHeader label="Latency" active={sortKey === "latency"} dir={sortDir} onClick={() => onSort("latency")} />
                <th className="px-4 py-3 font-medium">HTTP</th>
                <SortHeader label="Scanned" active={sortKey === "scannedAt"} dir={sortDir} onClick={() => onSort("scannedAt")} />
              </tr>
            </thead>
            <tbody>
              {results.map((result) => (
                <tr
                  key={result.id}
                  onClick={() => onSelect(result.id)}
                  className={`cursor-pointer border-t border-[#1e2a44] transition hover:bg-white/[0.03] ${
                    selectedId === result.id ? "bg-teal-400/5" : ""
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="font-medium text-white">{result.hostname}</div>
                    <div className="text-xs text-slate-500">
                      {result.source === "demo" ? "Sample fleet" : "Live scan"}
                      {result.error ? ` · ${result.error}` : ""}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <GradeBadge letter={result.grade.letter} score={result.grade.score} />
                  </td>
                  <td className="px-4 py-3">
                    <ExpiryBar
                      daysRemaining={result.certificate?.daysRemaining ?? null}
                      status={result.certificate?.expiryStatus ?? "Unknown"}
                    />
                  </td>
                  <td className="px-4 py-3">
                    <LatencyPill latencyMs={result.http?.latencyMs ?? null} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {result.http?.statusCode ?? "—"}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {formatTime(result.scannedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function filterAndSortResults(
  results: ScanResult[],
  query: string,
  gradeFilter: GradeFilter,
  statusFilter: StatusFilter,
  sortKey: SortKey,
  sortDir: "asc" | "desc",
): ScanResult[] {
  const filtered = results.filter((result) => {
    if (query && !result.hostname.toLowerCase().includes(query.toLowerCase())) return false;
    if (gradeFilter !== "all" && !matchesGrade(result.grade.letter, gradeFilter)) return false;
    if (statusFilter === "expiring") {
      const days = result.certificate?.daysRemaining;
      if (days == null || days >= 30) return false;
    }
    if (statusFilter === "headers") {
      const missing = result.headers.some(
        (header) =>
          !header.passed && (header.severity === "critical" || header.severity === "high"),
      );
      if (!missing) return false;
    }
    if (statusFilter === "failed" && result.ok) return false;
    return true;
  });

  const direction = sortDir === "asc" ? 1 : -1;
  return [...filtered].sort((a, b) => direction * compare(a, b, sortKey));
}

function matchesGrade(letter: GradeLetter, filter: GradeFilter): boolean {
  if (filter === "A") return letter === "A+" || letter === "A";
  return letter === filter;
}

function compare(a: ScanResult, b: ScanResult, key: SortKey): number {
  switch (key) {
    case "hostname":
      return a.hostname.localeCompare(b.hostname);
    case "grade":
      return a.grade.score - b.grade.score;
    case "expiry":
      return (a.certificate?.daysRemaining ?? -9999) - (b.certificate?.daysRemaining ?? -9999);
    case "latency":
      return (a.http?.latencyMs ?? 99999) - (b.http?.latencyMs ?? 99999);
    case "scannedAt":
      return a.scannedAt.localeCompare(b.scannedAt);
  }
}

function SortHeader({
  label,
  active,
  dir,
  onClick,
}: {
  label: string;
  active: boolean;
  dir: "asc" | "desc";
  onClick: () => void;
}) {
  return (
    <th className="px-4 py-3 font-medium">
      <button type="button" onClick={onClick} className="inline-flex items-center gap-1 hover:text-slate-200">
        {label}
        {active ? <span>{dir === "asc" ? "↑" : "↓"}</span> : null}
      </button>
    </th>
  );
}

function LatencyPill({ latencyMs }: { latencyMs: number | null }) {
  if (latencyMs == null) {
    return <span className="text-slate-500">—</span>;
  }
  const tone =
    latencyMs < 200
      ? "bg-emerald-400/10 text-emerald-300"
      : latencyMs < 500
        ? "bg-amber-400/10 text-amber-300"
        : "bg-rose-400/10 text-rose-300";
  return (
    <span className={`rounded-full px-2 py-1 font-mono text-xs ${tone}`}>{latencyMs} ms</span>
  );
}

function formatTime(iso: string): string {
  return new Date(iso).toLocaleString();
}
