import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { RobustnessReport } from '../core/models';

/** Serializes a robustness report as pretty-printed JSON. */
export function formatJsonReport(report: RobustnessReport): string {
  return JSON.stringify(report, null, 2) + '\n';
}

/** Serializes a baseline-vs-hardened comparison as JSON. */
export function formatComparisonJson(
  vulnerable: RobustnessReport,
  hardened: RobustnessReport,
): string {
  return (
    JSON.stringify(
      {
        vulnerable,
        hardened,
        improvement: {
          robustnessDelta: Number(
            (hardened.robustnessScore - vulnerable.robustnessScore).toFixed(1),
          ),
          failuresRemediated: vulnerable.failedCases - hardened.failedCases,
        },
      },
      null,
      2,
    ) + '\n'
  );
}

/** Writes report text to disk, creating parent directories as needed. */
export function writeReportFile(content: string, filePath: string): void {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, 'utf8');
}
