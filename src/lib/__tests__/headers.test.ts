import { describe, expect, it } from "vitest";
import { auditHeaders, missingCriticalHeaders } from "../headers";

describe("auditHeaders", () => {
  it("passes a complete hardened header set", () => {
    const checks = auditHeaders({
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "Content-Security-Policy": "default-src 'self'",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Permissions-Policy": "camera=()",
    });
    expect(checks.every((check) => check.passed)).toBe(true);
    expect(missingCriticalHeaders(checks)).toHaveLength(0);
  });

  it("accepts CSP frame-ancestors in place of X-Frame-Options", () => {
    const checks = auditHeaders({
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    });
    const frame = checks.find((check) => check.name === "X-Frame-Options");
    expect(frame?.passed).toBe(true);
  });

  it("fails HSTS without a positive max-age", () => {
    const checks = auditHeaders({
      "strict-transport-security": "includeSubDomains",
    });
    const hsts = checks.find((check) => check.name === "Strict-Transport-Security");
    expect(hsts?.passed).toBe(false);
  });
});
