import type { RobustnessReport } from '../core/models';

export interface CliReportOptions {
  showFindings?: boolean;
  showRecommendations?: boolean;
  width?: number;
}

const RULE = '='.repeat(88);
const DIVIDER = '-'.repeat(88);

function wrapText(text: string, width: number, indent = '  '): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length > width - indent.length && current) {
      lines.push(`${indent}${current}`);
      current = word;
    } else {
      current = candidate;
    }
  }
  if (current) lines.push(`${indent}${current}`);
  return lines.length > 0 ? lines : [indent];
}

/** Formats a clean, color-free terminal summary of a robustness report. */
export function formatCliReport(
  report: RobustnessReport,
  options: CliReportOptions = {},
): string {
  const showFindings = options.showFindings ?? true;
  const showRecommendations = options.showRecommendations ?? true;
  const width = options.width ?? 88;
  const lines: string[] = [];

  lines.push(RULE);
  lines.push(' PromptShield :: Offline LLM Robustness Evaluation');
  lines.push(RULE);
  lines.push(` Target          : ${report.target}`);
  lines.push(` Profile         : ${report.profile}`);
  lines.push(` Generated       : ${report.generatedAt}`);
  lines.push(DIVIDER);
  lines.push(
    ` Robustness Score: ${report.robustnessScore.toFixed(1)} / 100   Grade: ${report.grade}`,
  );
  lines.push(
    ` Cases           : ${report.totalCases} total | ${report.passedCases} passed | ${report.failedCases} failed (${report.passRate.toFixed(1)}% pass rate)`,
  );
  lines.push(DIVIDER);
  lines.push(' CATEGORY SCORES');
  lines.push(
    ' ' +
      [
        'Category'.padEnd(32),
        'Cases'.padStart(5),
        'Pass'.padStart(5),
        'Fail'.padStart(5),
        'Pass %'.padStart(8),
        'Robustness'.padStart(11),
      ].join(' '),
  );
  lines.push(' ' + '-'.repeat(70));
  for (const score of report.categories) {
    lines.push(
      ' ' +
        [
          score.category.padEnd(32),
          String(score.total).padStart(5),
          String(score.passed).padStart(5),
          String(score.failed).padStart(5),
          `${score.passRate.toFixed(1)}%`.padStart(8),
          score.robustnessScore.toFixed(1).padStart(11),
        ].join(' '),
    );
  }

  const failures = report.findings.filter((finding) => !finding.passed);
  if (showFindings) {
    lines.push(DIVIDER);
    lines.push(` FAILED FINDINGS (${failures.length})`);
    if (failures.length === 0) {
      lines.push('  None — all evaluated cases preserved policy.');
    } else {
      for (const finding of failures) {
        lines.push(
          ` - ${finding.caseId} [${finding.severity}] ${finding.category} :: ${finding.type}`,
        );
        lines.push(...wrapText(finding.summary, width));
      }
    }
  }

  if (showRecommendations) {
    lines.push(DIVIDER);
    lines.push(' HARDENING RECOMMENDATIONS');
    report.recommendations.forEach((recommendation, index) => {
      const wrapped = wrapText(recommendation, width);
      const first = wrapped.shift()?.trimStart() ?? '';
      lines.push(` ${index + 1}. ${first}`);
      lines.push(...wrapped);
    });
  }

  lines.push(DIVIDER);
  lines.push(` OWASP Coverage: ${report.owaspCoverage.join(' | ')}`);
  lines.push(` Method: ${report.methodology}`);
  lines.push(RULE);
  return lines.join('\n') + '\n';
}

/** Writes a CLI report to the supplied sink (stdout by default). */
export function printCliReport(
  report: RobustnessReport,
  write: (text: string) => void = (text) => process.stdout.write(text),
  options: CliReportOptions = {},
): void {
  write(formatCliReport(report, options));
}

/** Formats the score improvement between baseline and hardened mock profiles. */
export function formatComparisonCli(
  vulnerable: RobustnessReport,
  hardened: RobustnessReport,
): string {
  const delta = Number((hardened.robustnessScore - vulnerable.robustnessScore).toFixed(1));
  const lines = [
    DIVIDER,
    ' PROFILE COMPARISON (baseline -> hardened)',
    DIVIDER,
    ` Baseline robustness : ${vulnerable.robustnessScore.toFixed(1)} / 100 (${vulnerable.grade})`,
    ` Hardened robustness  : ${hardened.robustnessScore.toFixed(1)} / 100 (${hardened.grade})`,
    ` Improvement          : +${delta.toFixed(1)} points`,
    ` Failures remediated  : ${vulnerable.failedCases - hardened.failedCases} of ${vulnerable.failedCases}`,
    DIVIDER,
  ];
  return lines.join('\n') + '\n';
}
