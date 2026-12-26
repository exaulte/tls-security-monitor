import { computeGrade } from "./grading";
import { auditHeaders } from "./headers";
import type { CertificateInfo, HttpProbe, ScanResult } from "./types";

const SAMPLE_SCANNED_AT = "2026-12-20T15:00:00.000Z";

export const SAMPLE_FLEET_LABEL = "Load Sample Fleet";

export const LIVE_EXAMPLE_DOMAINS = ["github.com", "cloudflare.com", "example.com"];

export function getSampleFleet(): ScanResult[] {
  return [
    buildSample({
      hostname: "vault.northstar.example",
      certificate: cert({
        cn: "vault.northstar.example",
        sans: ["vault.northstar.example", "www.vault.northstar.example"],
        issuer: "Let's Encrypt",
        daysRemaining: 74,
        protocol: "TLSv1.3",
      }),
      http: probe({
        statusCode: 200,
        latencyMs: 86,
        httpsUpgrade: true,
        hops: [
          { url: "https://vault.northstar.example/", status: 200 },
        ],
      }),
      headers: {
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
        "content-security-policy":
          "default-src 'self'; frame-ancestors 'none'; base-uri 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
      },
    }),
    buildSample({
      hostname: "docs.harbor.example",
      certificate: cert({
        cn: "docs.harbor.example",
        sans: ["docs.harbor.example"],
        issuer: "Google Trust Services",
        daysRemaining: 51,
        protocol: "TLSv1.3",
      }),
      http: probe({
        statusCode: 200,
        latencyMs: 142,
        httpsUpgrade: true,
        hops: [{ url: "https://docs.harbor.example/", status: 200 }],
      }),
      headers: {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "strict-origin-when-cross-origin",
      },
    }),
    buildSample({
      hostname: "shop.lumen.example",
      certificate: cert({
        cn: "shop.lumen.example",
        sans: ["shop.lumen.example", "www.shop.lumen.example"],
        issuer: "DigiCert Inc",
        daysRemaining: 12,
        protocol: "TLSv1.2",
      }),
      http: probe({
        statusCode: 200,
        latencyMs: 218,
        httpsUpgrade: true,
        hops: [{ url: "https://shop.lumen.example/", status: 200 }],
      }),
      headers: {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=(), microphone=()",
      },
    }),
    buildSample({
      hostname: "legacy.orbit.example",
      certificate: cert({
        cn: "legacy.orbit.example",
        sans: ["legacy.orbit.example"],
        issuer: "Legacy Orbit CA",
        daysRemaining: -18,
        protocol: "TLSv1.1",
        authorized: false,
        authorizationError: "CERT_HAS_EXPIRED",
      }),
      http: probe({
        statusCode: 200,
        latencyMs: 640,
        httpsUpgrade: false,
        hops: [{ url: "https://legacy.orbit.example/", status: 200 }],
      }),
      headers: {
        "x-content-type-options": "nosniff",
      },
    }),
  ];
}

function buildSample(input: {
  hostname: string;
  certificate: CertificateInfo;
  http: HttpProbe;
  headers: Record<string, string>;
}): ScanResult {
  const headers = auditHeaders(input.headers);
  const grade = computeGrade({
    certificate: input.certificate,
    http: input.http,
    headers,
  });

  return {
    id: input.hostname,
    input: input.hostname,
    hostname: input.hostname,
    url: `https://${input.hostname}/`,
    scannedAt: SAMPLE_SCANNED_AT,
    source: "demo",
    ok: true,
    error: null,
    certificate: input.certificate,
    http: input.http,
    headers,
    grade,
  };
}

function cert(input: {
  cn: string;
  sans: string[];
  issuer: string;
  daysRemaining: number;
  protocol: string;
  authorized?: boolean;
  authorizationError?: string | null;
}): CertificateInfo {
  const validTo = shiftDays(input.daysRemaining);
  const validFrom = shiftDays(input.daysRemaining - 90);
  const expiryStatus =
    input.daysRemaining < 0
      ? "Expired"
      : input.daysRemaining < 7
        ? "Critical"
        : input.daysRemaining < 30
          ? "Expiring Soon"
          : "Healthy";

  return {
    subjectCN: input.cn,
    subjectAltNames: input.sans,
    issuer: input.issuer,
    validFrom,
    validTo,
    daysRemaining: input.daysRemaining,
    protocol: input.protocol,
    expiryStatus,
    authorized: input.authorized ?? true,
    authorizationError: input.authorizationError ?? null,
  };
}

function probe(input: {
  statusCode: number;
  latencyMs: number;
  httpsUpgrade: boolean;
  hops: HttpProbe["redirectChain"];
}): HttpProbe {
  return {
    reachable: true,
    statusCode: input.statusCode,
    latencyMs: input.latencyMs,
    finalUrl: input.hops.at(-1)?.url ?? null,
    redirectChain: input.hops,
    httpsUpgrade: input.httpsUpgrade,
    error: null,
  };
}

function shiftDays(days: number): string {
  const date = new Date(SAMPLE_SCANNED_AT);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString();
}
