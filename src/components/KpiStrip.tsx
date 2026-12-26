import type { DashboardKpis } from "@/lib/kpis";

export function KpiStrip({ kpis }: { kpis: DashboardKpis }) {
  const cards = [
    {
      label: "Domains Monitored",
      value: String(kpis.domainsMonitored),
      hint: "Live scans and sample fleet",
    },
    {
      label: "Average Grade",
      value: kpis.averageGrade ?? "—",
      hint: kpis.averageScore == null ? "No scores yet" : `${kpis.averageScore}/100 average`,
    },
    {
      label: "Certs Expiring <30d",
      value: String(kpis.certsExpiringSoon),
      hint: "Includes already expired certificates",
    },
    {
      label: "Missing Critical Headers",
      value: String(kpis.missingCriticalHeaders),
      hint: "HSTS or CSP missing / invalid",
    },
  ];

  return (
    <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => (
        <article
          key={card.label}
          className="rounded-2xl border border-[#1e2a44] bg-[#0f1728]/90 p-4 shadow-[0_0_0_1px_rgba(255,255,255,0.02)]"
        >
          <p className="text-xs uppercase tracking-[0.16em] text-slate-400">{card.label}</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-white">{card.value}</p>
          <p className="mt-1 text-xs text-slate-500">{card.hint}</p>
        </article>
      ))}
    </section>
  );
}
