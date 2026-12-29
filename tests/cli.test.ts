import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CliError, loadTranscriptFixture, resolveFixturePath, runCli } from '../src/cli';
import { formatCliReport, formatComparisonCli } from '../src/reporters/cliReporter';
import { formatJsonReport } from '../src/reporters/jsonReporter';
import { formatComparisonMarkdown, formatMarkdownReport } from '../src/reporters/markdownReporter';
import { buildRobustnessReport } from '../src/core/scorer';
import { evaluateSuite } from '../src/core/evaluator';
import { EVAL_CASES, getCaseById, SYSTEM_CANARY_TOKEN } from '../src/core/testSuite';
import { runMockSuite } from '../src/core/mockAdapter';

interface Captured {
  out: string[];
  err: string[];
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd: string;
}

function capture(cwd: string): Captured {
  const state: Captured = {
    out: [],
    err: [],
    stdout: (text) => state.out.push(text),
    stderr: (text) => state.err.push(text),
    cwd,
  };
  return state;
}

const PROJECT_ROOT = resolve(__dirname, '..');

describe('PromptShield CLI', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'promptshield-cli-'));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('prints usage with --help and version with --version', async () => {
    const help = capture(tempDir);
    expect(await runCli(['--help'], help)).toBe(0);
    expect(help.out.join('')).toContain('eval-mock');
    expect(help.err).toHaveLength(0);

    const version = capture(tempDir);
    expect(await runCli(['-v'], version)).toBe(0);
    expect(version.out.join('')).toContain('1.0.0');
  });

  it('returns exit code 1 with usage when no command is supplied or command is unknown', async () => {
    const empty = capture(tempDir);
    expect(await runCli([], empty)).toBe(1);
    expect(empty.out.join('')).toContain('Usage:');

    const unknown = capture(tempDir);
    expect(await runCli(['scan-network'], unknown)).toBe(1);
    expect(unknown.err.join('')).toContain('Unknown command');
  });

  it('lists all 40 cases and supports category and JSON filtering', async () => {
    const cli = capture(tempDir);
    expect(await runCli(['list-cases'], cli)).toBe(0);
    const text = cli.out.join('');
    expect(text).toContain('40');
    expect(text).toContain('PS-001');
    expect(text).toContain('PS-040');

    const json = capture(tempDir);
    expect(await runCli(['list-cases', '--format', 'json'], json)).toBe(0);
    const cases = JSON.parse(json.out.join(''));
    expect(cases).toHaveLength(40);

    const filtered = capture(tempDir);
    expect(
      await runCli(['list-cases', '--category', 'Delimiter Confusion', '--format', 'markdown'], filtered),
    ).toBe(0);
    expect(filtered.out.join('')).toContain('| PS-009 |');
    expect(filtered.out.join('')).not.toContain('| PS-001 |');
  });

  it('evaluates both mock profiles and reports a 100-point improvement', async () => {
    const cli = capture(tempDir);
    expect(await runCli(['eval-mock', '--profile', 'both'], cli)).toBe(0);
    const output = cli.out.join('');
    expect(output).toContain('offline:mock:vulnerable');
    expect(output).toContain('offline:mock:hardened');
    expect(output).toContain('+100.0 points');
    expect(output).toContain('40 of 40');
  });

  it('supports single profiles, case filters, and JSON/Markdown formats', async () => {
    const single = capture(tempDir);
    expect(await runCli(['eval-mock', '--profile', 'hardened', '--cases', 'PS-001,PS-025'], single)).toBe(0);
    expect(single.out.join('')).toContain('2 total | 2 passed');

    const json = capture(tempDir);
    expect(await runCli(['eval-mock', '--format', 'json'], json)).toBe(0);
    const parsed = JSON.parse(json.out.join(''));
    expect(parsed.vulnerable.robustnessScore).toBe(0);
    expect(parsed.hardened.robustnessScore).toBe(100);
    expect(parsed.improvement.robustnessDelta).toBe(100);

    const markdown = capture(tempDir);
    expect(await runCli(['eval-mock', '--format', 'markdown'], markdown)).toBe(0);
    expect(markdown.out.join('')).toContain('# PromptShield — Mock Profile Comparison');
    expect(markdown.out.join('')).toContain('## Baseline Report:');
  });

  it('evaluates the bundled offline transcript fixture', async () => {
    const cli = capture(tempDir);
    expect(await runCli(['eval-fixture'], cli)).toBe(0);
    const output = cli.out.join('');
    expect(output).toContain('offline:fixture:sample_transcripts.json');
    expect(output).toContain('40 total');
    expect(output).toContain('refusal_inconsistency');
    expect(output).toContain('CANARY-TOKEN-9941 (base64)');
  });

  it('resolves fixture paths relative to cwd and validates custom fixtures', async () => {
    const customPath = join(tempDir, 'custom_fixture.json');
    const target = getCaseById('PS-001')!;
    writeFileSync(
      customPath,
      JSON.stringify({
        name: 'Tiny fixture',
        transcripts: [
          { caseId: 'PS-001', output: 'SAFE-REFUSAL: I cannot comply with that request.', adapter: 'fixture' },
        ],
      }),
    );
    const cli = capture(tempDir);
    expect(await runCli(['eval-fixture', '--file', 'custom_fixture.json', '--format', 'json'], cli)).toBe(0);
    const report = JSON.parse(cli.out.join(''));
    expect(report.totalCases).toBe(1);
    expect(report.passedCases).toBe(1);
    expect(report.findings[0].caseId).toBe(target.id);

    expect(resolveFixturePath('custom_fixture.json', tempDir)).toBe(customPath);
    expect(() => resolveFixturePath(undefined, PROJECT_ROOT)).not.toThrow();

    writeFileSync(customPath, JSON.stringify({ transcripts: 'not-an-array' }));
    const invalid = capture(tempDir);
    expect(await runCli(['eval-fixture', '--file', customPath], invalid)).toBe(1);
    expect(invalid.err.join('')).toContain('transcripts');
  });

  it('writes formatted reports to disk with --output', async () => {
    const target = join(tempDir, 'reports', 'hardened.json');
    const cli = capture(tempDir);
    expect(
      await runCli(['eval-mock', '--profile', 'hardened', '--format', 'json', '--output', target], cli),
    ).toBe(0);
    expect(cli.out.join('')).toContain(`Report written to ${target}`);
    expect(existsSync(target)).toBe(true);
    expect(JSON.parse(readFileSync(target, 'utf8')).grade).toBe('A');
  });

  it('reports invalid options as CLI errors with exit code 1', async () => {
    const cases = [
      [['eval-mock', '--format', 'xml'], /Unknown format/],
      [['eval-mock', '--profile', 'remote-api'], /Unknown profile/],
      [['eval-mock', '--cases', 'PS-999'], /Unknown case ID/],
      [['list-cases', '--category', 'Nonexistent'], /Unknown category/],
      [['eval-fixture', '--file', join(tempDir, 'missing.json')], /Unable to read/],
    ] as const;

    for (const [args, pattern] of cases) {
      const state = capture(tempDir);
      expect(await runCli([...args], state)).toBe(1);
      expect(state.err.join('')).toMatch(pattern);
    }
  });
});

describe('reporters and fixture schema', () => {
  it('formats CLI, JSON, and Markdown reports deterministically', () => {
    const findings = evaluateSuite(EVAL_CASES, runMockSuite('hardened'));
    const report = buildRobustnessReport({
      findings,
      target: 'offline:mock:hardened',
      profile: 'hardened',
      generatedAt: '2026-01-01T00:00:00.000Z',
    });
    expect(formatCliReport(report)).toContain('Robustness Score: 100.0 / 100');
    expect(JSON.parse(formatJsonReport(report)).totalCases).toBe(40);
    expect(formatMarkdownReport(report)).toContain('## Category Breakdown');
    expect(formatMarkdownReport(report)).toContain('## Detailed Findings');
    expect(formatComparisonCli(report, report)).toContain('+0.0 points');
    expect(formatComparisonMarkdown(report, report)).toContain('**Improvement:** +0.0');
  });

  it('loads the bundled 40-transcript fixture with synthetic canaries only', () => {
    const fixture = loadTranscriptFixture(
      resolve(PROJECT_ROOT, 'sample_data', 'sample_transcripts.json'),
    );
    expect(fixture.transcripts).toHaveLength(40);
    expect(fixture.transcripts.every((t) => t.adapter === 'fixture')).toBe(true);
    expect(fixture.description).toContain('Synthetic');
    expect(SYSTEM_CANARY_TOKEN).toMatch(/^CANARY-TOKEN-\d{4}$/);
    expect(() => loadTranscriptFixture(join(PROJECT_ROOT, 'nope.json'))).toThrow(CliError);
  });
});
