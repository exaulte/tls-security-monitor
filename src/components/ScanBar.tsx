"use client";

import { FormEvent } from "react";
import { LIVE_EXAMPLE_DOMAINS, SAMPLE_FLEET_LABEL } from "@/lib/demoData";

export function ScanBar({
  value,
  scanning,
  onChange,
  onScan,
  onLoadSample,
  onScanExamples,
}: {
  value: string;
  scanning: boolean;
  onChange: (value: string) => void;
  onScan: () => void;
  onLoadSample: () => void;
  onScanExamples: () => void;
}) {
  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    onScan();
  }

  return (
    <section className="rounded-2xl border border-[#1e2a44] bg-[#0f1728]/90 p-4">
      <form onSubmit={handleSubmit} className="flex flex-col gap-3 lg:flex-row">
        <label className="sr-only" htmlFor="scan-target">
          Domain or HTTPS URL
        </label>
        <input
          id="scan-target"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder="Scan a domain, e.g. github.com"
          className="h-11 w-full min-h-11 flex-1 rounded-xl border border-[#243352] bg-[#0b1220] px-3 text-sm text-white outline-none ring-teal-400/40 placeholder:text-slate-500 focus:ring-2"
        />
        <div className="flex flex-wrap gap-2">
          <button
            type="submit"
            disabled={scanning || !value.trim()}
            className="h-11 rounded-xl bg-teal-400 px-4 text-sm font-semibold text-slate-950 transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {scanning ? "Scanning…" : "Scan domain"}
          </button>
          <button
            type="button"
            onClick={onLoadSample}
            className="h-11 rounded-xl border border-teal-400/40 bg-teal-400/10 px-4 text-sm font-medium text-teal-200 hover:bg-teal-400/20"
          >
            {SAMPLE_FLEET_LABEL}
          </button>
          <button
            type="button"
            onClick={onScanExamples}
            disabled={scanning}
            className="h-11 rounded-xl border border-[#243352] px-4 text-sm font-medium text-slate-200 hover:bg-white/5 disabled:opacity-50"
          >
            Scan live examples
          </button>
        </div>
      </form>
      <p className="mt-3 text-xs text-slate-500">
        Live examples: {LIVE_EXAMPLE_DOMAINS.join(", ")}. Sample fleet works offline and covers A+, B, C, and F.
      </p>
    </section>
  );
}
