import { scanTargets } from "@/lib/scanner";
import { TargetValidationError } from "@/lib/ssrf";
import type { ScanRequestBody } from "@/lib/types";

export const maxDuration = 60;

export async function POST(request: Request) {
  let body: ScanRequestBody;
  try {
    body = (await request.json()) as ScanRequestBody;
  } catch {
    return Response.json({ error: "Request body must be JSON." }, { status: 400 });
  }

  const targets = collectTargets(body);
  if (targets.length === 0) {
    return Response.json(
      { error: "Provide a target string or a targets array." },
      { status: 400 },
    );
  }

  try {
    const results = await scanTargets(targets);
    return Response.json({ results });
  } catch (error) {
    const message =
      error instanceof TargetValidationError
        ? error.message
        : "Scan failed.";
    const status = error instanceof TargetValidationError ? 400 : 500;
    return Response.json({ error: message }, { status });
  }
}

function collectTargets(body: ScanRequestBody): string[] {
  if (typeof body.target === "string") return [body.target];
  if (Array.isArray(body.targets)) {
    return body.targets.filter((item): item is string => typeof item === "string");
  }
  return [];
}
