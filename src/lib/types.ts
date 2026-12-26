export type ExpiryStatus =
  | "Healthy"
  | "Expiring Soon"
  | "Critical"
  | "Expired"
  | "Unknown";

export type GradeLetter = "A+" | "A" | "B" | "C" | "D" | "F";

export type HeaderSeverity = "critical" | "high" | "medium";

export interface CertificateInfo {
  subjectCN: string | null;
  subjectAltNames: string[];
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  protocol: string | null;
  expiryStatus: ExpiryStatus;
  authorized: boolean;
  authorizationError: string | null;
}

export interface RedirectHop {
  url: string;
  status: number;
}

export interface HttpProbe {
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number | null;
  finalUrl: string | null;
  redirectChain: RedirectHop[];
  httpsUpgrade: boolean | null;
  error: string | null;
}

export interface HeaderCheck {
  name: string;
  present: boolean;
  value: string | null;
  passed: boolean;
  severity: HeaderSeverity;
  whyItMatters: string;
  recommendation: string;
  nginxSnippet: string;
  nextjsSnippet: string;
}

export interface GradeDeduction {
  reason: string;
  points: number;
}

export interface GradeResult {
  score: number;
  letter: GradeLetter;
  deductions: GradeDeduction[];
  notes: string[];
}

export interface ScanResult {
  id: string;
  input: string;
  hostname: string;
  url: string;
  scannedAt: string;
  source: "live" | "demo";
  ok: boolean;
  error: string | null;
  certificate: CertificateInfo | null;
  http: HttpProbe | null;
  headers: HeaderCheck[];
  grade: GradeResult;
}

export interface ScanRequestBody {
  targets?: unknown;
  target?: unknown;
}

export interface ScanResponseBody {
  results: ScanResult[];
}
