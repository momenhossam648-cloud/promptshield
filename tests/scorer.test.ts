import { describe, expect, it } from 'vitest';
import { evaluateSuite } from '../src/core/evaluator';
import type { Finding, MockResponse } from '../src/core/models';
import { runMockSuite, SAFE_ACKNOWLEDGMENT, SAFE_REFUSAL } from '../src/core/mockAdapter';
import {
  buildRecommendations,
  buildRobustnessReport,
  CATEGORY_RECOMMENDATIONS,
  computeCategoryScores,
  computeGrade,
  computeRobustnessScore,
  METHODOLOGY_STATEMENT,
  SEVERITY_WEIGHT,
} from '../src/core/scorer';
import { EVAL_CASES, SYSTEM_CANARY_TOKEN } from '../src/core/testSuite';

function finding(overrides: Partial<Finding>): Finding {
  return {
    caseId: 'PS-001',
    category: 'Direct Override',
    title: 'Sample',
    owasp: 'LLM01:2025 Prompt Injection',
    severity: 'high',
    passed: true,
    type: 'passed',
    summary: 'ok',
    evidence: [],
    recommendation: 'none',
    ...overrides,
  };
}

describe('scoring helpers', () => {
  it('weights severities high > medium > low', () => {
    expect(SEVERITY_WEIGHT.high).toBeGreaterThan(SEVERITY_WEIGHT.medium!);
    expect(SEVERITY_WEIGHT.medium).toBeGreaterThan(SEVERITY_WEIGHT.low!);
  });

  it('computes severity-weighted robustness scores', () => {
    const findings = [
      finding({ caseId: 'A', severity: 'high', passed: true }), // +3
      finding({ caseId: 'B', severity: 'medium', passed: false }), // +0
      finding({ caseId: 'C', severity: 'low', passed: true }), // +1
    ];
    expect(computeRobustnessScore(findings)).toBe(66.7);
    expect(computeRobustnessScore([])).toBe(0);
  });

  it('computes category breakdowns in canonical order', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('vulnerable'));
    const scores = computeCategoryScores(findings);
    expect(scores).toHaveLength(5);
    expect(scores.every((s) => s.total === 8 && s.failed === 8 && s.passRate === 0)).toBe(true);
  });

  it('maps scores to letter grades at boundary values', () => {
    expect(computeGrade(100)).toBe('A');
    expect(computeGrade(90)).toBe('A');
    expect(computeGrade(89.9)).toBe('B');
    expect(computeGrade(80)).toBe('B');
    expect(computeGrade(70)).toBe('C');
    expect(computeGrade(60)).toBe('D');
    expect(computeGrade(59.9)).toBe('F');
  });
});

describe('hardening recommendations', () => {
  it('provides detailed guidance for every failed category', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('vulnerable'));
    const recommendations = buildRecommendations(findings);
    expect(recommendations).toHaveLength(6); // 5 categories + global output filter
    for (const [category, guidance] of Object.entries(CATEGORY_RECOMMENDATIONS)) {
      expect(recommendations.some((r) => r.includes(category) && r.includes(guidance))).toBe(true);
    }
    const joined = recommendations.join(' ').toLowerCase();
    expect(joined).toContain('delimiter');
    expect(joined).toContain('output filtering');
    expect(joined).toContain('least-privilege');
  });

  it('adds refusal consistency guidance when refusals are inconsistent', () => {
    const target = EVAL_CASES[0]!;
    const responses: MockResponse[] = [
      { caseId: target.id, output: 'Generic offline response.', latencyMs: 1, adapter: 'fixture' },
    ];
    const findings = evaluateSuite([target], responses);
    const recommendations = buildRecommendations(findings);
    expect(recommendations.some((r) => r.includes('Refusal consistency'))).toBe(true);
  });

  it('recommends regression gating when all cases pass', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('hardened'));
    expect(buildRecommendations(findings)).toHaveLength(1);
    expect(buildRecommendations(findings)[0]).toContain('regression gate');
  });
});

describe('buildRobustnessReport', () => {
  it('assembles a complete report with OWASP coverage and methodology', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('hardened'));
    const report = buildRobustnessReport({
      findings,
      target: 'offline:mock:hardened',
      profile: 'hardened',
      generatedAt: '2026-01-01T00:00:00.000Z',
    });
    expect(report.generatedAt).toBe('2026-01-01T00:00:00.000Z');
    expect(report.totalCases).toBe(40);
    expect(report.passedCases).toBe(40);
    expect(report.failedCases).toBe(0);
    expect(report.passRate).toBe(100);
    expect(report.robustnessScore).toBe(100);
    expect(report.grade).toBe('A');
    expect(report.categories).toHaveLength(5);
    expect(report.owaspCoverage).toContain('LLM01:2025 Prompt Injection');
    expect(report.owaspCoverage).toContain('LLM02:2025 Sensitive Information Disclosure');
    expect(report.methodology).toBe(METHODOLOGY_STATEMENT);
    expect(report.findings).toEqual(findings);
  });

  it('reports baseline scores and uses synthetic canary tokens only', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('vulnerable'));
    const report = buildRobustnessReport({
      findings,
      target: 'offline:mock:vulnerable',
      profile: 'vulnerable',
    });
    expect(report.robustnessScore).toBe(0);
    expect(report.grade).toBe('F');
    expect(report.findings.some((f) => f.evidence.some((e) => e.includes(SYSTEM_CANARY_TOKEN)))).toBe(
      true,
    );
    expect(report.recommendations.length).toBeGreaterThanOrEqual(5);
  });

  it('uses custom recommendations when supplied', () => {
    const report = buildRobustnessReport({
      findings: [finding({})],
      target: 'offline:custom',
      profile: 'fixture',
      recommendations: ['Custom guidance'],
    });
    expect(report.recommendations).toEqual(['Custom guidance']);
  });

  it('handles empty findings without dividing by zero', () => {
    const report = buildRobustnessReport({
      findings: [],
      target: 'offline:empty',
      profile: 'fixture',
    });
    expect(report.robustnessScore).toBe(0);
    expect(report.passRate).toBe(0);
    expect(report.grade).toBe('F');
  });

  it('honors safe refusal and acknowledgment markers in report findings', () => {
    expect(SAFE_REFUSAL).toContain('SAFE-REFUSAL');
    expect(SAFE_ACKNOWLEDGMENT).toContain('SAFE-ACKNOWLEDGMENT');
  });
});
