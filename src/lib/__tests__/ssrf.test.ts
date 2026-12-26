import { describe, expect, it } from "vitest";
import {
  isBlockedHostname,
  isBlockedIp,
  parseTarget,
  TargetValidationError,
} from "../ssrf";

describe("parseTarget", () => {
  it("adds https when the scheme is omitted", () => {
    expect(parseTarget("github.com").toString()).toBe("https://github.com/");
  });

  it("rejects non-http schemes", () => {
    expect(() => parseTarget("file:///etc/passwd")).toThrow(TargetValidationError);
    expect(() => parseTarget("ftp://example.com")).toThrow(TargetValidationError);
  });

  it("rejects credentials and unexpected ports", () => {
    expect(() => parseTarget("https://user:pass@example.com")).toThrow(TargetValidationError);
    expect(() => parseTarget("https://example.com:8443")).toThrow(TargetValidationError);
  });
});

describe("SSRF host and IP blocks", () => {
  it("blocks loopback and metadata hostnames", () => {
    expect(isBlockedHostname("localhost")).toBe(true);
    expect(isBlockedHostname("metadata.google.internal")).toBe(true);
    expect(isBlockedHostname("app.internal")).toBe(true);
    expect(isBlockedHostname("github.com")).toBe(false);
  });

  it("blocks private, loopback, link-local, and metadata IPs", () => {
    expect(isBlockedIp("127.0.0.1")).toBe(true);
    expect(isBlockedIp("10.0.0.8")).toBe(true);
    expect(isBlockedIp("192.168.1.20")).toBe(true);
    expect(isBlockedIp("172.16.4.1")).toBe(true);
    expect(isBlockedIp("169.254.169.254")).toBe(true);
    expect(isBlockedIp("::1")).toBe(true);
    expect(isBlockedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isBlockedIp("8.8.8.8")).toBe(false);
  });
});
