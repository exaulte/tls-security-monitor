import type { ScanResult } from "./types";

export function toJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

export function toMarkdownReport(result: ScanResult): string {
  const cert = result.certificate;
  const http = result.http;
  const lines = [
    `# TLS & Header Report: ${result.hostname}`,
    "",
    `- Scanned at: ${result.scannedAt}`,
    `- Source: ${result.source}`,
    `- Grade: **${result.grade.letter}** (${result.grade.score}/100)`,
    `- URL: ${result.url}`,
    "",
    "## Grade breakdown",
    "",
  ];

  if (result.grade.deductions.length === 0) {
    lines.push("No deductions. This target met every scored check.");
  } else {
    for (const deduction of result.grade.deductions) {
      lines.push(`- −${deduction.points}: ${deduction.reason}`);
    }
  }

  lines.push("", "## Certificate", "");
  if (!cert) {
    lines.push("Certificate details were not available.");
  } else {
    lines.push(`- Subject CN: ${cert.subjectCN ?? "—"}`);
    lines.push(`- SANs: ${cert.subjectAltNames.join(", ") || "—"}`);
    lines.push(`- Issuer: ${cert.issuer ?? "—"}`);
    lines.push(`- Valid from: ${cert.validFrom ?? "—"}`);
    lines.push(`- Valid to: ${cert.validTo ?? "—"}`);
    lines.push(`- Days remaining: ${cert.daysRemaining ?? "—"}`);
    lines.push(`- Protocol: ${cert.protocol ?? "—"}`);
    lines.push(`- Expiry status: ${cert.expiryStatus}`);
    lines.push(`- Trusted: ${cert.authorized ? "yes" : "no"}`);
  }

  lines.push("", "## HTTP", "");
  if (!http) {
    lines.push("HTTP probe did not complete.");
  } else {
    lines.push(`- Reachable: ${http.reachable ? "yes" : "no"}`);
    lines.push(`- Status: ${http.statusCode ?? "—"}`);
    lines.push(`- Latency: ${http.latencyMs != null ? `${http.latencyMs} ms` : "—"}`);
    lines.push(`- Final URL: ${http.finalUrl ?? "—"}`);
    lines.push(
      `- HTTP→HTTPS upgrade: ${
        http.httpsUpgrade == null ? "unknown" : http.httpsUpgrade ? "yes" : "no"
      }`,
    );
    if (http.redirectChain.length > 0) {
      lines.push("- Redirect chain:");
      for (const hop of http.redirectChain) {
        lines.push(`  - ${hop.status} ${hop.url}`);
      }
    }
  }

  lines.push("", "## Security headers", "");
  for (const header of result.headers) {
    lines.push(
      `- ${header.passed ? "PASS" : "FAIL"} ${header.name}: ${header.value ?? "missing"}`,
    );
    if (!header.passed) {
      lines.push(`  - ${header.recommendation}`);
    }
  }

  if (result.error) {
    lines.push("", `Scan error: ${result.error}`);
  }

  return lines.join("\n");
}

export function downloadText(filename: string, contents: string, mime: string) {
  const blob = new Blob([contents], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
