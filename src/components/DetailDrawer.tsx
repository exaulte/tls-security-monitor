"use client";

import { useState, type ReactNode } from "react";
import { GradeBadge } from "@/components/GradeBadge";
import { downloadText, toJsonReport, toMarkdownReport } from "@/lib/exportReport";
import type { ScanResult } from "@/lib/types";

export function DetailDrawer({
  result,
  onClose,
}: {
  result: ScanResult | null;
  onClose: () => void;
}) {
  if (!result) return null;

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={onClose}>
      <aside
        className="h-full w-full max-w-xl overflow-y-auto border-l border-[#1e2a44] bg-[#0b1220] p-5 shadow-2xl"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-xs uppercase tracking-[0.16em] text-slate-500">Target detail</p>
            <h2 className="mt-1 text-xl font-semibold text-white">{result.hostname}</h2>
            <p className="mt-1 text-xs text-slate-500">{result.url}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-[#243352] px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5"
          >
            Close
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <GradeBadge letter={result.grade.letter} score={result.grade.score} />
          <span className="text-xs text-slate-500">
            {result.source === "demo" ? "Sample data" : "Live scan"} · {new Date(result.scannedAt).toLocaleString()}
          </span>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <ExportButton
            label="Export JSON"
            onClick={() =>
              downloadText(`${result.hostname}-report.json`, toJsonReport(result), "application/json")
            }
          />
          <ExportButton
            label="Export Markdown"
            onClick={() =>
              downloadText(`${result.hostname}-report.md`, toMarkdownReport(result), "text/markdown")
            }
          />
        </div>

        <Section title="Grade breakdown">
          {result.grade.deductions.length === 0 ? (
            <p className="text-sm text-emerald-300">No deductions. Every scored check passed.</p>
          ) : (
            <ul className="space-y-2">
              {result.grade.deductions.map((deduction) => (
                <li
                  key={`${deduction.reason}-${deduction.points}`}
                  className="flex items-start justify-between gap-3 rounded-xl bg-white/[0.03] px-3 py-2 text-sm"
                >
                  <span className="text-slate-300">{deduction.reason}</span>
                  <span className="font-mono text-rose-300">−{deduction.points}</span>
                </li>
              ))}
            </ul>
          )}
          {result.grade.notes.map((note) => (
            <p key={note} className="mt-2 text-xs text-slate-500">
              {note}
            </p>
          ))}
        </Section>

        <Section title="Certificate">
          {result.certificate ? (
            <dl className="grid grid-cols-1 gap-2 text-sm sm:grid-cols-2">
              <Meta label="Subject CN" value={result.certificate.subjectCN} />
              <Meta label="Issuer" value={result.certificate.issuer} />
              <Meta label="Valid from" value={formatDate(result.certificate.validFrom)} />
              <Meta label="Valid to" value={formatDate(result.certificate.validTo)} />
              <Meta
                label="Days remaining"
                value={
                  result.certificate.daysRemaining == null
                    ? null
                    : String(result.certificate.daysRemaining)
                }
              />
              <Meta label="Protocol" value={result.certificate.protocol} />
              <Meta label="Expiry status" value={result.certificate.expiryStatus} />
              <Meta label="Trusted" value={result.certificate.authorized ? "Yes" : "No"} />
              <div className="sm:col-span-2">
                <Meta
                  label="SANs"
                  value={result.certificate.subjectAltNames.join(", ") || null}
                />
              </div>
            </dl>
          ) : (
            <p className="text-sm text-slate-400">Certificate details were not available.</p>
          )}
        </Section>

        <Section title="HTTP probe">
          {result.http ? (
            <div className="space-y-2 text-sm text-slate-300">
              <p>Status: {result.http.statusCode ?? "—"}</p>
              <p>Latency: {result.http.latencyMs != null ? `${result.http.latencyMs} ms` : "—"}</p>
              <p>
                HTTP→HTTPS upgrade:{" "}
                {result.http.httpsUpgrade == null
                  ? "unknown"
                  : result.http.httpsUpgrade
                    ? "yes"
                    : "no"}
              </p>
              <p>Final URL: {result.http.finalUrl ?? "—"}</p>
              {result.http.redirectChain.length > 0 ? (
                <ol className="list-decimal space-y-1 pl-5 text-xs text-slate-400">
                  {result.http.redirectChain.map((hop) => (
                    <li key={`${hop.status}-${hop.url}`}>
                      {hop.status} {hop.url}
                    </li>
                  ))}
                </ol>
              ) : null}
            </div>
          ) : (
            <p className="text-sm text-slate-400">HTTP probe did not complete.</p>
          )}
        </Section>

        <Section title="Security headers">
          <div className="space-y-3">
            {result.headers.map((header) => (
              <article key={header.name} className="rounded-xl border border-[#1e2a44] p-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-medium text-white">{header.name}</h3>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                      header.passed
                        ? "bg-emerald-400/10 text-emerald-300"
                        : "bg-rose-400/10 text-rose-300"
                    }`}
                  >
                    {header.passed ? "PASS" : "FAIL"}
                  </span>
                </div>
                <p className="mt-2 break-all font-mono text-xs text-slate-400">
                  {header.value ?? "Header not present"}
                </p>
                <p className="mt-2 text-xs leading-5 text-slate-400">{header.whyItMatters}</p>
                {!header.passed ? (
                  <div className="mt-3 space-y-2">
                    <p className="text-xs text-amber-200">{header.recommendation}</p>
                    <Snippet label="Nginx" value={header.nginxSnippet} />
                    <Snippet label="Next.js" value={header.nextjsSnippet} />
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        </Section>
      </aside>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-6">
      <h3 className="mb-3 text-xs uppercase tracking-[0.16em] text-slate-500">{title}</h3>
      {children}
    </section>
  );
}

function Meta({ label, value }: { label: string; value: string | null }) {
  return (
    <div className="rounded-xl bg-white/[0.03] px-3 py-2">
      <dt className="text-[11px] uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 break-all text-slate-200">{value ?? "—"}</dd>
    </div>
  );
}

function ExportButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="rounded-lg border border-[#243352] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/5"
    >
      {label}
    </button>
  );
}

function Snippet({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="rounded-lg bg-[#070b14] p-2">
      <div className="mb-1 flex items-center justify-between">
        <span className="text-[11px] uppercase tracking-wide text-slate-500">{label}</span>
        <button type="button" onClick={copy} className="text-[11px] text-teal-300 hover:text-teal-200">
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap font-mono text-[11px] text-slate-300">{value}</pre>
    </div>
  );
}

function formatDate(value: string | null): string | null {
  if (!value) return null;
  return new Date(value).toUTCString();
}
