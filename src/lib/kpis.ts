import { averageLetter, averageScore } from "./grading";
import { missingCriticalHeaders } from "./headers";
import type { GradeLetter, ScanResult } from "./types";

export interface DashboardKpis {
  domainsMonitored: number;
  averageScore: number | null;
  averageGrade: GradeLetter | null;
  certsExpiringSoon: number;
  missingCriticalHeaders: number;
}

export function computeKpis(results: ScanResult[]): DashboardKpis {
  const scores = results.map((result) => result.grade.score);
  return {
    domainsMonitored: results.length,
    averageScore: averageScore(scores),
    averageGrade: averageLetter(scores),
    certsExpiringSoon: results.filter((result) => {
      const days = result.certificate?.daysRemaining;
      return days != null && days < 30;
    }).length,
    missingCriticalHeaders: results.filter(
      (result) => missingCriticalHeaders(result.headers).length > 0,
    ).length,
  };
}
