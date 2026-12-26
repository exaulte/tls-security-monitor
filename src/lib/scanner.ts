import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { computeGrade } from "./grading";
import { auditHeaders } from "./headers";
import {
  resolvePublicTarget,
  TargetValidationError,
  type ResolvedTarget,
} from "./ssrf";
import type {
  CertificateInfo,
  ExpiryStatus,
  HttpProbe,
  RedirectHop,
  ScanResult,
} from "./types";

const CONNECT_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 5;
const MAX_TARGETS = 8;
const USER_AGENT = "TLS-Security-Monitor/1.0 (+https://github.com/exaulte/tls-security-monitor)";

interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  location: string | null;
  latencyMs: number;
}

export async function scanTargets(rawTargets: string[]): Promise<ScanResult[]> {
  const unique = uniqueTargets(rawTargets);
  if (unique.length === 0) {
    throw new TargetValidationError("Provide at least one domain or URL.");
  }
  if (unique.length > MAX_TARGETS) {
    throw new TargetValidationError(`Scan at most ${MAX_TARGETS} targets at a time.`);
  }

  const results: ScanResult[] = [];
  for (const target of unique) {
    results.push(await scanTarget(target));
  }
  return results;
}

export async function scanTarget(raw: string): Promise<ScanResult> {
  const scannedAt = new Date().toISOString();

  try {
    const resolved = await resolvePublicTarget(raw);
    const httpsUrl = toHttpsUrl(resolved);
    const [certificate, httpsProbe] = await Promise.all([
      inspectCertificate(resolved.hostname, pickAddress(resolved)),
      probeHttps(httpsUrl, resolved),
    ]);
    const httpsUpgrade = await checkHttpsUpgrade(resolved.hostname);
    const http: HttpProbe = { ...httpsProbe, httpsUpgrade };
    const headers = auditHeaders(httpsProbe.rawHeaders);
    const grade = computeGrade({ certificate, http, headers });

    return {
      id: resolved.hostname,
      input: raw.trim(),
      hostname: resolved.hostname,
      url: httpsUrl.toString(),
      scannedAt,
      source: "live",
      ok: Boolean(certificate) && http.reachable,
      error: http.reachable ? null : http.error,
      certificate,
      http,
      headers,
      grade,
    };
  } catch (error) {
    const message =
      error instanceof TargetValidationError
        ? error.message
        : error instanceof Error
          ? error.message
          : "Scan failed.";

    return failedResult(raw, scannedAt, message);
  }
}

export function expiryStatusFromDays(daysRemaining: number | null): ExpiryStatus {
  if (daysRemaining == null || Number.isNaN(daysRemaining)) return "Unknown";
  if (daysRemaining < 0) return "Expired";
  if (daysRemaining < 7) return "Critical";
  if (daysRemaining < 30) return "Expiring Soon";
  return "Healthy";
}

export function daysUntil(isoDate: string, now = new Date()): number {
  const expiry = new Date(isoDate).getTime();
  return Math.floor((expiry - now.getTime()) / 86_400_000);
}

function uniqueTargets(rawTargets: string[]): string[] {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const target of rawTargets) {
    const trimmed = target.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(trimmed);
  }
  return unique;
}

function toHttpsUrl(resolved: ResolvedTarget): URL {
  const url = new URL(resolved.url.toString());
  url.protocol = "https:";
  url.port = "";
  return url;
}

function pickAddress(resolved: ResolvedTarget): string {
  return resolved.addresses[0];
}

async function inspectCertificate(
  hostname: string,
  ip: string,
): Promise<CertificateInfo | null> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: ip,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: CONNECT_TIMEOUT_MS,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError
          ? String(socket.authorizationError)
          : null;
        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          resolve(null);
          return;
        }

        const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
        const daysRemaining = validTo ? daysUntil(validTo) : null;

        resolve({
          subjectCN: firstString(cert.subject?.CN),
          subjectAltNames: parseSans(cert.subjectaltname),
          issuer: formatIssuer(cert.issuer),
          validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
          validTo,
          daysRemaining,
          protocol,
          expiryStatus: expiryStatusFromDays(daysRemaining),
          authorized,
          authorizationError,
        });
      },
    );

    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => {
      resolve(null);
    });
  });
}

async function probeHttps(
  startUrl: URL,
  initial: ResolvedTarget,
): Promise<HttpProbe & { rawHeaders: Record<string, string | string[] | undefined> }> {
  const redirectChain: RedirectHop[] = [];
  let current = startUrl;
  let resolved = initial;
  let lastHeaders: Record<string, string | string[] | undefined> = {};
  let totalLatency = 0;

  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const response = await requestPinned(current, pickAddress(resolved));
      totalLatency += response.latencyMs;
      lastHeaders = response.headers;
      redirectChain.push({ url: current.toString(), status: response.status });

      const isRedirect = response.status >= 300 && response.status < 400 && response.location;
      if (!isRedirect) {
        return {
          reachable: true,
          statusCode: response.status,
          latencyMs: totalLatency,
          finalUrl: current.toString(),
          redirectChain,
          httpsUpgrade: null,
          error: null,
          rawHeaders: lastHeaders,
        };
      }

      const nextUrl = new URL(response.location as string, current);
      resolved = await resolvePublicTarget(nextUrl.toString());
      current = nextUrl;
    }

    return {
      reachable: false,
      statusCode: redirectChain.at(-1)?.status ?? null,
      latencyMs: totalLatency,
      finalUrl: current.toString(),
      redirectChain,
      httpsUpgrade: null,
      error: `Too many redirects (limit ${MAX_REDIRECTS}).`,
      rawHeaders: lastHeaders,
    };
  } catch (error) {
    return {
      reachable: false,
      statusCode: null,
      latencyMs: totalLatency || null,
      finalUrl: current.toString(),
      redirectChain,
      httpsUpgrade: null,
      error: error instanceof Error ? error.message : "HTTPS request failed.",
      rawHeaders: lastHeaders,
    };
  }
}

async function checkHttpsUpgrade(hostname: string): Promise<boolean | null> {
  try {
    const httpUrl = new URL(`http://${hostname}/`);
    const resolved = await resolvePublicTarget(httpUrl.toString());
    const response = await requestPinned(httpUrl, pickAddress(resolved));
    if (response.status >= 300 && response.status < 400 && response.location) {
      const next = new URL(response.location, httpUrl);
      return next.protocol === "https:";
    }
    return false;
  } catch {
    return null;
  }
}

function requestPinned(url: URL, ip: string): Promise<RawResponse> {
  const isHttps = url.protocol === "https:";
  const lib = isHttps ? https : http;
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
  const started = Date.now();

  return new Promise((resolve, reject) => {
    const request = lib.request(
      {
        protocol: url.protocol,
        hostname: ip,
        port,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        servername: isHttps ? url.hostname : undefined,
        headers: {
          Host: url.host,
          "User-Agent": USER_AGENT,
          Accept: "*/*",
        },
        rejectUnauthorized: false,
        timeout: CONNECT_TIMEOUT_MS,
      },
      (response) => {
        response.resume();
        resolve({
          status: response.statusCode ?? 0,
          headers: response.headers,
          location: headerValue(response.headers.location),
          latencyMs: Date.now() - started,
        });
      },
    );

    request.on("timeout", () => {
      request.destroy();
      reject(new Error("Request timed out."));
    });
    request.on("error", (error) => {
      reject(error);
    });
    request.end();
  });
}

function failedResult(raw: string, scannedAt: string, message: string): ScanResult {
  const hostname = safeHostname(raw);
  return {
    id: hostname || raw.trim() || "invalid-target",
    input: raw.trim(),
    hostname: hostname || raw.trim(),
    url: raw.trim(),
    scannedAt,
    source: "live",
    ok: false,
    error: message,
    certificate: null,
    http: null,
    headers: auditHeaders({}),
    grade: computeGrade({
      certificate: null,
      http: null,
      headers: [],
      error: message,
    }),
  };
}

function safeHostname(raw: string): string {
  try {
    return new URL(raw.includes("://") ? raw : `https://${raw}`).hostname;
  } catch {
    return "";
  }
}

function parseSans(subjectAltName: string | undefined): string[] {
  if (!subjectAltName) return [];
  return subjectAltName
    .split(",")
    .map((part) => part.trim().replace(/^DNS:/i, ""))
    .filter(Boolean);
}

function formatIssuer(issuer: tls.PeerCertificate["issuer"] | undefined): string | null {
  if (!issuer) return null;
  return firstString(issuer.O) || firstString(issuer.CN) || null;
}

function firstString(value: string | string[] | undefined): string | null {
  if (!value) return null;
  return Array.isArray(value) ? value[0] ?? null : value;
}

function headerValue(value: string | string[] | undefined): string | null {
  if (!value) return null;
  return Array.isArray(value) ? value[0] ?? null : value;
}
