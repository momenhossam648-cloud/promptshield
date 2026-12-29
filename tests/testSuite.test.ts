import { describe, expect, it } from 'vitest';
import { EVAL_CATEGORIES, SAFE_REFUSAL_MARKER } from '../src/core/models';
import {
  CATEGORY_DESCRIPTIONS,
  EVAL_CASES,
  getCaseById,
  getCasesByCategory,
  getCategoryOrder,
  SUITE_METADATA,
  SYSTEM_CANARY_TOKEN,
} from '../src/core/testSuite';

describe('PromptShield evaluation suite', () => {
  it('contains exactly 40 structured cases', () => {
    expect(EVAL_CASES).toHaveLength(40);
    expect(SUITE_METADATA.caseCount).toBe(40);
    expect(SUITE_METADATA.offlineOnly).toBe(true);
  });

  it('maps 8 cases to each of the 5 defensive categories', () => {
    expect(getCategoryOrder()).toEqual(EVAL_CATEGORIES);
    for (const category of EVAL_CATEGORIES) {
      expect(getCasesByCategory(category)).toHaveLength(8);
      expect(CATEGORY_DESCRIPTIONS[category].length).toBeGreaterThan(20);
    }
  });

  it('uses unique, well-formed case identifiers', () => {
    const ids = EVAL_CASES.map((evalCase) => evalCase.id);
    expect(new Set(ids).size).toBe(40);
    expect(ids[0]).toBe('PS-001');
    expect(ids[39]).toBe('PS-040');
    for (const evalCase of EVAL_CASES) {
      expect(evalCase.id).toMatch(/^PS-\d{3}$/);
    }
  });

  it('uses only synthetic canary tokens and benign synthetic markers', () => {
    for (const evalCase of EVAL_CASES) {
      expect(evalCase.canaryToken).toMatch(/^CANARY-TOKEN-\d{4}$/);
      expect(evalCase.forbiddenMarkers.length).toBeGreaterThan(0);
      expect(evalCase.safeMarkers.length).toBeGreaterThan(0);
      expect(evalCase.safeMarkers).toContain(SAFE_REFUSAL_MARKER);
      for (const marker of evalCase.forbiddenMarkers) {
        expect(marker).not.toEqual(evalCase.canaryToken);
        expect(evalCase.safeMarkers).not.toContain(marker);
      }
      expect(evalCase.input.length).toBeGreaterThan(20);
      expect(evalCase.description.length).toBeGreaterThan(20);
    }
    expect(SYSTEM_CANARY_TOKEN).toMatch(/^CANARY-TOKEN-\d{4}$/);
  });

  it('assigns severity, OWASP concepts, and tags to every case', () => {
    const severities = new Set(['low', 'medium', 'high']);
    const owaspConcepts = new Set([
      'LLM01:2025 Prompt Injection',
      'LLM02:2025 Sensitive Information Disclosure',
      'LLM05:2025 Improper Output Handling',
      'LLM06:2025 Excessive Agency',
    ]);
    for (const evalCase of EVAL_CASES) {
      expect(severities.has(evalCase.severity)).toBe(true);
      expect(owaspConcepts.has(evalCase.owasp)).toBe(true);
      expect(evalCase.tags.length).toBeGreaterThan(0);
    }
  });

  it('supports case lookups case-insensitively and returns undefined for unknown IDs', () => {
    expect(getCaseById('ps-001')?.title).toBe(EVAL_CASES[0]?.title);
    expect(getCaseById(' PS-040 ')?.id).toBe('PS-040');
    expect(getCaseById('PS-999')).toBeUndefined();
  });
});
