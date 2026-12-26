# TLS Sentinel

[![Live Demo](https://img.shields.io/badge/Live_Demo-Open_App-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://tls-security-monitor.vercel.app)

**Live Demo:** [https://tls-security-monitor.vercel.app](https://tls-security-monitor.vercel.app)

Portfolio-ready SSL/TLS certificate and HTTP security header monitor. Built with Next.js App Router, TypeScript, and Tailwind CSS. No API keys or database required.

## What it does

- Scans one or more public HTTPS domains for certificate metadata, expiry, TLS version, HTTP status, latency, and redirect upgrades.
- Audits `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- Grades each target from **A+ to F** with a transparent deduction list.
- Includes a **Load Sample Fleet** preset so the dashboard is useful offline, plus live scans of public domains such as `github.com`.

## Architecture

```
src/app/page.tsx              Dashboard shell
src/app/api/scan/route.ts     POST /api/scan (Node.js runtime)
src/components/               Scan bar, KPIs, table, detail drawer
src/lib/scanner.ts            TLS + HTTP inspection
src/lib/ssrf.ts               URL parsing and SSRF guards
src/lib/headers.ts            Header checklist and remediation copy
src/lib/grading.ts            Score and letter grade
src/lib/demoData.ts           Offline sample fleet
src/lib/exportReport.ts       JSON / Markdown export
```

Live scans resolve the hostname, reject private addresses, then pin the outbound TLS/HTTP connection to the resolved public IP. That reduces DNS-rebinding risk. Redirects are re-validated the same way.

## Grading rubric

Every target starts at **100**. Deductions:

| Check | Points |
| --- | --- |
| Certificate expired | −40 |
| Certificate expires in <7 days | −25 |
| Certificate expires in <30 days | −12 |
| Untrusted / self-signed certificate | −15 |
| TLS certificate unreadable | −30 |
| TLS 1.0 / 1.1 | −20 |
| HTTPS unreachable | −20 |
| HTTP status ≥ 400 | −10 |
| HTTP does not redirect to HTTPS | −8 |
| Missing or invalid HSTS | −15 |
| Missing CSP | −12 |
| Missing `X-Content-Type-Options: nosniff` | −5 |
| Missing frame protection | −5 |
| Missing `Referrer-Policy` | −4 |
| Missing `Permissions-Policy` | −5 |

Letter bands: **A** 90–100, **B** 80–89, **C** 70–79, **D** 60–69, **F** 0–59.

**A+** requires a score of at least 97 **and** HSTS, CSP, TLS 1.2 or 1.3, a healthy trusted certificate, and a working HTTP→HTTPS upgrade.

## SSRF safety

`POST /api/scan` only accepts `http` and `https` on ports 80 and 443. It blocks:

- loopback, private, CGNAT, link-local, multicast, and documentation ranges
- cloud metadata addresses such as `169.254.169.254`
- localhost / `.internal` / `.local` hostnames
- URLs with credentials
- redirect hops that resolve to a blocked address

The scanner is intended for public internet hosts you are authorized to inspect.

## Local setup

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

```bash
npm test
npm run lint
npm run build
```

## Deploy on Vercel

1. Push this repository to GitHub.
2. Import the project in Vercel. The default Next.js settings are enough.
3. No environment variables are required.

The scan route uses the Node.js runtime because it opens TLS sockets. Keep `maxDuration` in mind on serverless plans if you scan several domains in one request.
