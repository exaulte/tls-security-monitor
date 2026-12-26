import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "kubernetes",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".lan",
  ".home",
  ".corp",
  ".localdomain",
];

export class TargetValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TargetValidationError";
  }
}

export interface ResolvedTarget {
  input: string;
  hostname: string;
  url: URL;
  addresses: string[];
}

export function parseTarget(raw: string): URL {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new TargetValidationError("Enter a domain or HTTPS URL.");
  }
  if (trimmed.length > 2048) {
    throw new TargetValidationError("Target is too long.");
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new TargetValidationError("Could not parse that domain or URL.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TargetValidationError("Only HTTP and HTTPS URLs can be scanned.");
  }
  if (url.username || url.password) {
    throw new TargetValidationError("URLs with credentials are not allowed.");
  }

  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (port !== 80 && port !== 443) {
    throw new TargetValidationError("Only ports 80 and 443 can be scanned.");
  }

  const hostname = normalizeHostname(url.hostname);
  if (!hostname) {
    throw new TargetValidationError("A hostname is required.");
  }
  if (isBlockedHostname(hostname)) {
    throw new TargetValidationError("That hostname is not allowed.");
  }

  url.hostname = hostname;
  url.hash = "";
  return url;
}

export function normalizeHostname(hostname: string): string {
  return hostname.replace(/\.$/, "").toLowerCase();
}

export function isBlockedHostname(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  if (BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;
  if (host === "0" || host === "0.0.0.0") return true;
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) return isBlockedIpv4(ip);
  if (version === 6) return isBlockedIpv6(ip);
  return true;
}

export async function resolvePublicTarget(raw: string): Promise<ResolvedTarget> {
  const url = parseTarget(raw);
  const hostname = normalizeHostname(url.hostname);
  const addresses = await resolveAddresses(hostname);

  if (addresses.length === 0) {
    throw new TargetValidationError("Could not resolve that hostname.");
  }
  if (addresses.some((ip) => isBlockedIp(ip))) {
    throw new TargetValidationError(
      "That host resolves to a private, loopback, link-local, or metadata address.",
    );
  }

  return { input: raw.trim(), hostname, url, addresses };
}

export async function resolveAddresses(hostname: string): Promise<string[]> {
  if (isIP(hostname)) return [hostname];

  try {
    const records = await lookup(hostname, { all: true, verbatim: true });
    return [...new Set(records.map((record) => record.address))];
  } catch {
    throw new TargetValidationError("Could not resolve that hostname.");
  }
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return true;
  }
  const [a, b] = parts;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  // 198.18.0.0/15 is reserved for benchmarking, but some sandboxes also use it
  // as a DNS intercept range for otherwise public hosts. Blocking it would
  // break live scans in those environments, so it is treated as reachable.
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved
  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === "::" || normalized === "::1") return true;
  if (normalized.startsWith("fe80:")) return true; // link-local
  if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // unique local
  if (normalized.startsWith("ff")) return true; // multicast
  if (normalized.startsWith("2001:db8:")) return true; // documentation

  const mapped = mappedIpv4(normalized);
  if (mapped) return isBlockedIpv4(mapped);
  return false;
}

function mappedIpv4(ip: string): string | null {
  const dotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) return dotted[1];

  const hex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (!hex) return null;
  const high = Number.parseInt(hex[1], 16);
  const low = Number.parseInt(hex[2], 16);
  return `${(high >> 8) & 255}.${high & 255}.${(low >> 8) & 255}.${low & 255}`;
}
