import type { HeaderCheck } from "./types";

const HEADER_SPECS: Array<{
  name: string;
  severity: HeaderCheck["severity"];
  whyItMatters: string;
  recommendation: string;
  nginxSnippet: string;
  nextjsSnippet: string;
  evaluate: (value: string | null, all: Record<string, string>) => boolean;
}> = [
  {
    name: "Strict-Transport-Security",
    severity: "critical",
    whyItMatters:
      "HSTS tells browsers to use HTTPS only, which blocks protocol-downgrade and cookie-stripping attacks.",
    recommendation:
      "Send Strict-Transport-Security with a max-age of at least 31536000 seconds. Add includeSubDomains once every subdomain is on HTTPS.",
    nginxSnippet:
      'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
    nextjsSnippet:
      '{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains; preload" }',
    evaluate: (value) => {
      if (!value) return false;
      const match = value.match(/max-age\s*=\s*(\d+)/i);
      return Boolean(match && Number(match[1]) > 0);
    },
  },
  {
    name: "Content-Security-Policy",
    severity: "high",
    whyItMatters:
      "CSP limits which scripts, styles, and frames a page can load, which is the main browser defense against XSS.",
    recommendation:
      "Start with a restrictive policy such as default-src 'self' and tighten script-src. Prefer nonces or hashes over 'unsafe-inline'.",
    nginxSnippet:
      "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\" always;",
    nextjsSnippet:
      '{ key: "Content-Security-Policy", value: "default-src \'self\'; frame-ancestors \'none\'; base-uri \'self\'; form-action \'self\'" }',
    evaluate: (value) => Boolean(value && value.trim().length > 0),
  },
  {
    name: "X-Content-Type-Options",
    severity: "medium",
    whyItMatters:
      "nosniff stops browsers from guessing a different MIME type, which can turn an uploaded file into executable script.",
    recommendation: "Always send X-Content-Type-Options: nosniff.",
    nginxSnippet: 'add_header X-Content-Type-Options "nosniff" always;',
    nextjsSnippet: '{ key: "X-Content-Type-Options", value: "nosniff" }',
    evaluate: (value) => Boolean(value && value.toLowerCase().includes("nosniff")),
  },
  {
    name: "X-Frame-Options",
    severity: "medium",
    whyItMatters:
      "This header (or CSP frame-ancestors) prevents clickjacking by blocking other sites from framing your pages.",
    recommendation:
      "Send X-Frame-Options: DENY, or set Content-Security-Policy: frame-ancestors 'none'.",
    nginxSnippet: 'add_header X-Frame-Options "DENY" always;',
    nextjsSnippet: '{ key: "X-Frame-Options", value: "DENY" }',
    evaluate: (value, all) => {
      const csp = all["content-security-policy"] ?? "";
      if (/frame-ancestors/i.test(csp)) return true;
      if (!value) return false;
      const normalized = value.trim().toUpperCase();
      return normalized === "DENY" || normalized === "SAMEORIGIN";
    },
  },
  {
    name: "Referrer-Policy",
    severity: "medium",
    whyItMatters:
      "Referrer-Policy controls how much URL data is sent to other origins, which protects tokens and private paths.",
    recommendation:
      "Use strict-origin-when-cross-origin, or no-referrer if you do not need referrer data.",
    nginxSnippet:
      'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    nextjsSnippet:
      '{ key: "Referrer-Policy", value: "strict-origin-when-cross-origin" }',
    evaluate: (value) => Boolean(value && value.trim().length > 0),
  },
  {
    name: "Permissions-Policy",
    severity: "medium",
    whyItMatters:
      "Permissions-Policy disables powerful browser features such as camera, microphone, and geolocation unless the page needs them.",
    recommendation:
      "Deny unused features, for example camera=(), microphone=(), geolocation=().",
    nginxSnippet:
      'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
    nextjsSnippet:
      '{ key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" }',
    evaluate: (value) => Boolean(value && value.trim().length > 0),
  },
];

export const CRITICAL_HEADER_NAMES = HEADER_SPECS.filter(
  (spec) => spec.severity === "critical" || spec.severity === "high",
).map((spec) => spec.name);

export function auditHeaders(rawHeaders: Record<string, string | string[] | undefined>): HeaderCheck[] {
  const normalized = normalizeHeaders(rawHeaders);

  return HEADER_SPECS.map((spec) => {
    const value = normalized[spec.name.toLowerCase()] ?? null;
    const passed = spec.evaluate(value, normalized);
    return {
      name: spec.name,
      present: Boolean(value),
      value,
      passed,
      severity: spec.severity,
      whyItMatters: spec.whyItMatters,
      recommendation: spec.recommendation,
      nginxSnippet: spec.nginxSnippet,
      nextjsSnippet: spec.nextjsSnippet,
    };
  });
}

export function missingCriticalHeaders(headers: HeaderCheck[]): HeaderCheck[] {
  return headers.filter(
    (header) =>
      !header.passed && (header.severity === "critical" || header.severity === "high"),
  );
}

function normalizeHeaders(
  rawHeaders: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value == null) continue;
    normalized[key.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
  }
  return normalized;
}
