"use client";

import { useMemo, useState } from "react";
import { DetailDrawer } from "@/components/DetailDrawer";
import { KpiStrip } from "@/components/KpiStrip";
import { ScanBar } from "@/components/ScanBar";
import {
  filterAndSortResults,
  type GradeFilter,
  type SortKey,
  type StatusFilter,
  TargetsTable,
} from "@/components/TargetsTable";
import { getSampleFleet, LIVE_EXAMPLE_DOMAINS } from "@/lib/demoData";
import { computeKpis } from "@/lib/kpis";
import type { ScanResponseBody, ScanResult } from "@/lib/types";

export function Dashboard() {
  const [results, setResults] = useState<ScanResult[]>(() => getSampleFleet());
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [gradeFilter, setGradeFilter] = useState<GradeFilter>("all");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [sortKey, setSortKey] = useState<SortKey>("grade");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const visible = useMemo(
    () => filterAndSortResults(results, query, gradeFilter, statusFilter, sortKey, sortDir),
    [results, query, gradeFilter, statusFilter, sortKey, sortDir],
  );
  const kpis = useMemo(() => computeKpis(results), [results]);
  const selected = results.find((result) => result.id === selectedId) ?? null;

  function upsert(next: ScanResult[]) {
    setResults((current) => {
      const map = new Map(current.map((item) => [item.id, item]));
      for (const item of next) map.set(item.id, item);
      return [...map.values()];
    });
  }

  async function scan(targets: string[]) {
    setScanning(true);
    setError(null);
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets }),
      });
      const payload = (await response.json()) as ScanResponseBody & { error?: string };
      if (!response.ok) {
        throw new Error(payload.error || "Scan failed.");
      }
      upsert(payload.results);
      if (payload.results[0]) setSelectedId(payload.results[0].id);
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "Scan failed.");
    } finally {
      setScanning(false);
    }
  }

  function handleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDir((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(key);
    setSortDir(key === "hostname" || key === "grade" ? "asc" : "desc");
  }

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-5 px-4 py-6 sm:px-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-teal-300">TLS Sentinel</p>
          <h1 className="mt-1 text-3xl font-semibold tracking-tight text-white">
            Certificate & HTTP security monitor
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
            Inspect TLS certificates, HTTPS latency, redirect upgrades, and browser security headers.
            Load the sample fleet for an offline walkthrough, or scan a public domain live.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            setResults([]);
            setSelectedId(null);
          }}
          className="self-start rounded-lg border border-[#243352] px-3 py-1.5 text-xs text-slate-400 hover:bg-white/5"
        >
          Clear dashboard
        </button>
      </header>

      <ScanBar
        value={target}
        scanning={scanning}
        onChange={setTarget}
        onScan={() => scan([target])}
        onLoadSample={() => {
          setResults(getSampleFleet());
          setSelectedId(null);
          setError(null);
        }}
        onScanExamples={() => scan(LIVE_EXAMPLE_DOMAINS)}
      />

      {error ? (
        <div className="rounded-xl border border-rose-400/30 bg-rose-400/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      ) : null}

      <KpiStrip kpis={kpis} />

      <TargetsTable
        results={visible}
        selectedId={selectedId}
        query={query}
        gradeFilter={gradeFilter}
        statusFilter={statusFilter}
        sortKey={sortKey}
        sortDir={sortDir}
        onQuery={setQuery}
        onGradeFilter={setGradeFilter}
        onStatusFilter={setStatusFilter}
        onSort={handleSort}
        onSelect={setSelectedId}
      />

      <footer className="pb-4 text-xs text-slate-600">
        Scans run on the server with SSRF protections. Private, loopback, link-local, and metadata
        addresses are blocked. No API keys or database required.
      </footer>

      <DetailDrawer result={selected} onClose={() => setSelectedId(null)} />
    </div>
  );
}
