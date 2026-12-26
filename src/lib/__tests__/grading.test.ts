import { describe, expect, it } from "vitest";
import { getSampleFleet } from "../demoData";
import { computeGrade, letterFromScore } from "../grading";
import { auditHeaders } from "../headers";

describe("letterFromScore", () => {
  it("maps score bands to letters", () => {
    expect(letterFromScore(95)).toBe("A");
    expect(letterFromScore(84)).toBe("B");
    expect(letterFromScore(72)).toBe("C");
    expect(letterFromScore(61)).toBe("D");
    expect(letterFromScore(40)).toBe("F");
  });
});

describe("sample fleet grades", () => {
  it("covers A+, B, C, and F so the dashboard is demoable offline", () => {
    const fleet = getSampleFleet();
    const letters = fleet.map((item) => item.grade.letter);
    expect(letters).toEqual(["A+", "B", "C", "F"]);
    expect(fleet[2].certificate?.daysRemaining).toBe(12);
    expect(fleet[1].headers.find((header) => header.name === "Content-Security-Policy")?.passed).toBe(
      false,
    );
  });
});

describe("computeGrade", () => {
  it("awards A+ only when the hardened checks pass", () => {
    const headers = auditHeaders({
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "content-security-policy": "default-src 'self'",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "permissions-policy": "camera=()",
    });

    const grade = computeGrade({
      certificate: {
        subjectCN: "example.com",
        subjectAltNames: ["example.com"],
        issuer: "Test CA",
        validFrom: "2026-01-01T00:00:00.000Z",
        validTo: "2027-01-01T00:00:00.000Z",
        daysRemaining: 80,
        protocol: "TLSv1.3",
        expiryStatus: "Healthy",
        authorized: true,
        authorizationError: null,
      },
      http: {
        reachable: true,
        statusCode: 200,
        latencyMs: 90,
        finalUrl: "https://example.com/",
        redirectChain: [{ url: "https://example.com/", status: 200 }],
        httpsUpgrade: true,
        error: null,
      },
      headers,
    });

    expect(grade.score).toBe(100);
    expect(grade.letter).toBe("A+");
    expect(grade.deductions).toHaveLength(0);
  });

  it("deducts for a missing CSP and records the reason", () => {
    const headers = auditHeaders({
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "permissions-policy": "camera=()",
    });

    const grade = computeGrade({
      certificate: {
        subjectCN: "example.com",
        subjectAltNames: ["example.com"],
        issuer: "Test CA",
        validFrom: "2026-01-01T00:00:00.000Z",
        validTo: "2027-01-01T00:00:00.000Z",
        daysRemaining: 80,
        protocol: "TLSv1.3",
        expiryStatus: "Healthy",
        authorized: true,
        authorizationError: null,
      },
      http: {
        reachable: true,
        statusCode: 200,
        latencyMs: 90,
        finalUrl: "https://example.com/",
        redirectChain: [],
        httpsUpgrade: true,
        error: null,
      },
      headers,
    });

    expect(grade.deductions.some((item) => item.reason.includes("Content-Security-Policy"))).toBe(
      true,
    );
    expect(grade.score).toBe(88);
    expect(grade.letter).toBe("B");
  });
});
