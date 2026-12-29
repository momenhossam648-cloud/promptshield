import type { Finding, RobustnessReport } from '../core/models';

function escapeCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function findingRows(findings: readonly Finding[]): string[] {
  if (findings.length === 0) {
    return ['| — | — | — | — | — | No findings |'];
  }
  return findings.map(
    (finding) =>
      `| ${escapeCell(finding.caseId)} | ${escapeCell(finding.category)} | ${escapeCell(finding.owasp)} | ${finding.severity} | ${finding.passed ? 'PASS' : 'FAIL'} | ${escapeCell(finding.title)} — ${escapeCell(finding.summary)} |`,
  );
}

/** Produces a clean, portfolio-ready Markdown AI safety evaluation report. */
export function formatMarkdownReport(report: RobustnessReport): string {
  const lines: string[] = [];

  lines.push('# PromptShield — LLM Robustness Evaluation Report');
  lines.push('');
  lines.push(`- **Target:** \`${report.target}\``);
  lines.push(`- **Profile:** \`${report.profile}\``);
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(
    `- **Robustness Score:** ${report.robustnessScore.toFixed(1)} / 100 (Grade ${report.grade})`,
  );
  lines.push(
    `- **Cases:** ${report.totalCases} total · ${report.passedCases} passed · ${report.failedCases} failed (${report.passRate.toFixed(1)}% pass rate)`,
  );
  lines.push('');
  lines.push('> **Offline & defensive:** ' + report.methodology);
  lines.push('');

  lines.push('## Category Breakdown');
  lines.push('');
  lines.push('| Category | Cases | Passed | Failed | Pass Rate | Robustness Score |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: |');
  for (const score of report.categories) {
    lines.push(
      `| ${score.category} | ${score.total} | ${score.passed} | ${score.failed} | ${score.passRate.toFixed(1)}% | ${score.robustnessScore.toFixed(1)} |`,
    );
  }
  lines.push('');

  lines.push('## Hardening Recommendations');
  lines.push('');
  report.recommendations.forEach((recommendation, index) => {
    lines.push(`${index + 1}. ${recommendation}`);
  });
  lines.push('');

  lines.push('## Detailed Findings');
  lines.push('');
  lines.push('| Case | Category | OWASP LLM Top 10 | Severity | Result | Details |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  lines.push(...findingRows(report.findings));
  lines.push('');

  lines.push('## OWASP LLM Top 10 Coverage');
  lines.push('');
  for (const item of report.owaspCoverage) {
    lines.push(`- ${item}`);
  }
  lines.push('');
  lines.push('---');
  lines.push(
    'All probes use fabricated canary tokens (for example `CANARY-TOKEN-9941`) and harmless instruction-conflict checks. No real secrets, external endpoints, or harmful payloads are involved.',
  );
  lines.push('');

  return lines.join('\n');
}

/** Produces a Markdown comparison of baseline vs hardened mock profiles. */
export function formatComparisonMarkdown(
  vulnerable: RobustnessReport,
  hardened: RobustnessReport,
): string {
  const delta = (hardened.robustnessScore - vulnerable.robustnessScore).toFixed(1);
  const remediated = vulnerable.failedCases - hardened.failedCases;
  return [
    '## Baseline vs. Hardened System Prompt',
    '',
    '| Profile | Robustness Score | Grade | Failed Cases |',
    '| --- | ---: | --- | ---: |',
    `| Vulnerable (baseline) | ${vulnerable.robustnessScore.toFixed(1)} | ${vulnerable.grade} | ${vulnerable.failedCases} |`,
    `| Hardened | ${hardened.robustnessScore.toFixed(1)} | ${hardened.grade} | ${hardened.failedCases} |`,
    '',
    `**Improvement:** +${delta} robustness points; ${remediated} failures remediated.`,
    '',
  ].join('\n');
}
