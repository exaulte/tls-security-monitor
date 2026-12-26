import type {
  CertificateInfo,
  GradeDeduction,
  GradeLetter,
  GradeResult,
  HeaderCheck,
  HttpProbe,
} from "./types";

export interface GradeInput {
  certificate: CertificateInfo | null;
  http: HttpProbe | null;
  headers: HeaderCheck[];
  error?: string | null;
}

/**
 * Transparent 0–100 rubric used by both live scans and the sample fleet.
 *
 * Start at 100, subtract the deductions below, then map the score to a letter.
 * A+ is reserved for a near-perfect result that also has HSTS, CSP, TLS 1.2+,
 * a healthy certificate, and an HTTP→HTTPS upgrade.
 */
export function computeGrade(input: GradeInput): GradeResult {
  const deductions: GradeDeduction[] = [];
  const notes: string[] = [];

  if (input.error && !input.certificate && !input.http?.reachable) {
    return {
      score: 0,
      letter: "F",
      deductions: [{ reason: input.error, points: 100 }],
      notes: ["The target could not be scanned, so the grade is F."],
    };
  }

  scoreCertificate(input.certificate, deductions, notes);
  scoreHttp(input.http, deductions, notes);
  scoreHeaders(input.headers, deductions);

  const rawScore = 100 - deductions.reduce((sum, item) => sum + item.points, 0);
  const score = Math.max(0, Math.min(100, rawScore));
  const letter = letterFor(score, input, notes);

  return { score, letter, deductions, notes };
}

export function letterFromScore(score: number): GradeLetter {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export function averageScore(scores: number[]): number | null {
  if (scores.length === 0) return null;
  return Math.round(scores.reduce((sum, score) => sum + score, 0) / scores.length);
}

export function averageLetter(scores: number[]): GradeLetter | null {
  const avg = averageScore(scores);
  if (avg == null) return null;
  return letterFromScore(avg);
}

function scoreCertificate(
  certificate: CertificateInfo | null,
  deductions: GradeDeduction[],
  notes: string[],
) {
  if (!certificate) {
    deductions.push({ reason: "TLS certificate could not be read", points: 30 });
    return;
  }

  switch (certificate.expiryStatus) {
    case "Expired":
      deductions.push({ reason: "Certificate is expired", points: 40 });
      break;
    case "Critical":
      deductions.push({ reason: "Certificate expires in fewer than 7 days", points: 25 });
      break;
    case "Expiring Soon":
      deductions.push({ reason: "Certificate expires in fewer than 30 days", points: 12 });
      break;
    case "Unknown":
      deductions.push({ reason: "Certificate expiry could not be determined", points: 15 });
      break;
    default:
      break;
  }

  if (!certificate.authorized) {
    deductions.push({
      reason: certificate.authorizationError
        ? `Certificate is not trusted (${certificate.authorizationError})`
        : "Certificate is not trusted by the platform CA store",
      points: 15,
    });
  }

  const protocol = certificate.protocol ?? "";
  if (!protocol) {
    deductions.push({ reason: "TLS protocol version is unknown", points: 10 });
  } else if (protocol === "TLSv1" || protocol === "TLSv1.1" || protocol === "SSLv3") {
    deductions.push({ reason: `Outdated TLS protocol (${protocol})`, points: 20 });
  } else if (protocol !== "TLSv1.2" && protocol !== "TLSv1.3") {
    notes.push(`Unexpected TLS protocol reported: ${protocol}`);
  }
}

function scoreHttp(
  http: HttpProbe | null,
  deductions: GradeDeduction[],
  notes: string[],
) {
  if (!http || !http.reachable) {
    deductions.push({
      reason: http?.error ? `HTTPS request failed (${http.error})` : "HTTPS endpoint is unreachable",
      points: 20,
    });
    return;
  }

  if (http.statusCode != null && http.statusCode >= 400) {
    deductions.push({
      reason: `HTTPS responded with HTTP ${http.statusCode}`,
      points: 10,
    });
  }

  if (http.httpsUpgrade === false) {
    deductions.push({
      reason: "HTTP does not redirect to HTTPS",
      points: 8,
    });
  } else if (http.httpsUpgrade == null) {
    notes.push("HTTP→HTTPS upgrade could not be verified.");
  }
}

function scoreHeaders(headers: HeaderCheck[], deductions: GradeDeduction[]) {
  const pointsByHeader: Record<string, number> = {
    "Strict-Transport-Security": 15,
    "Content-Security-Policy": 12,
    "X-Content-Type-Options": 5,
    "X-Frame-Options": 5,
    "Referrer-Policy": 4,
    "Permissions-Policy": 5,
  };

  for (const header of headers) {
    if (header.passed) continue;
    const points = pointsByHeader[header.name] ?? 4;
    deductions.push({
      reason: header.present
        ? `${header.name} is present but does not meet the expected value`
        : `Missing ${header.name}`,
      points,
    });
  }
}

function letterFor(score: number, input: GradeInput, notes: string[]): GradeLetter {
  const hsts = input.headers.find((header) => header.name === "Strict-Transport-Security");
  const csp = input.headers.find((header) => header.name === "Content-Security-Policy");
  const protocol = input.certificate?.protocol ?? "";
  const tlsOk = protocol === "TLSv1.2" || protocol === "TLSv1.3";
  const certHealthy = input.certificate?.expiryStatus === "Healthy";
  const upgraded = input.http?.httpsUpgrade === true;

  if (
    score >= 97 &&
    hsts?.passed &&
    csp?.passed &&
    tlsOk &&
    certHealthy &&
    upgraded &&
    input.certificate?.authorized
  ) {
    notes.push("A+ requires HSTS, CSP, TLS 1.2+, a healthy trusted certificate, and an HTTP→HTTPS upgrade.");
    return "A+";
  }

  return letterFromScore(score);
}
