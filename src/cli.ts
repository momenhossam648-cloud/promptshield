#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { basename, isAbsolute, resolve } from 'node:path';
import { evaluateSuite } from './core/evaluator';
import {
  EVAL_CATEGORIES,
  type AdapterProfile,
  type EvalCase,
  type MockResponse,
  type RobustnessReport,
  type TranscriptFixture,
} from './core/models';
import { createMockResponder, type MockProfile } from './core/mockAdapter';
import { buildRobustnessReport } from './core/scorer';
import { EVAL_CASES, getCaseById, getCasesByCategory, SYSTEM_CANARY_TOKEN } from './core/testSuite';
import { formatCliReport, formatComparisonCli } from './reporters/cliReporter';
import { formatComparisonJson, formatJsonReport, writeReportFile } from './reporters/jsonReporter';
import { formatComparisonMarkdown, formatMarkdownReport } from './reporters/markdownReporter';

export type OutputFormat = 'cli' | 'json' | 'markdown';

export interface CliDeps {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  cwd?: string;
}

export class CliError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CliError';
  }
}

const USAGE = `PromptShield — Offline AI Red Teaming & LLM Robustness Evaluation Suite

Usage:
  promptshield eval-mock [options]
  promptshield eval-fixture [options]
  promptshield list-cases [options]

Commands:
  eval-mock       Evaluate built-in offline vulnerable vs. hardened mock responders
  eval-fixture    Evaluate recorded offline transcripts (sample_data/sample_transcripts.json)
  list-cases      List the 40 benign synthetic evaluation cases

Options:
  --profile <vulnerable|hardened|both>  Mock profile(s) for eval-mock (default: both)
  --file <path>                        Transcript fixture path for eval-fixture
  --format <cli|json|markdown>         Output format (default: cli)
  --output <path>                      Write the formatted report to a file
  --category <name>                    Filter list-cases to one category
  --cases <id,id,...>                  Restrict evaluation to specific case IDs
  --help, -h                           Show this help text
  --version, -v                        Print version

Ethics note: 100% offline and defensive. All probes use fabricated canaries
(e.g. ${SYSTEM_CANARY_TOKEN}); no external models or APIs are contacted.
`;

const VERSION = '1.0.0';

interface ParsedArgs {
  command: string;
  options: Record<string, string>;
  flags: Set<string>;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const options: Record<string, string> = {};
  const flags = new Set<string>();
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === undefined) continue;
    if (token.startsWith('-')) {
      const [rawName] = token.split('=', 2);
      const name = (rawName ?? '').replace(/^--?/, '');
      if (name === 'help' || name === 'h') {
        flags.add('help');
        continue;
      }
      if (name === 'version' || name === 'v') {
        flags.add('version');
        continue;
      }
      const inline = token.includes('=') ? token.slice(token.indexOf('=') + 1) : undefined;
      const value = inline ?? argv[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new CliError(`Option --${name} requires a value.`);
      }
      if (inline === undefined) i += 1;
      options[name] = value;
    } else {
      positional.push(token);
    }
  }

  return { command: positional[0] ?? '', options, flags };
}

function parseFormat(value: string | undefined): OutputFormat {
  if (!value) return 'cli';
  if (value === 'cli' || value === 'json' || value === 'markdown') return value;
  throw new CliError(`Unknown format "${value}". Use cli, json, or markdown.`);
}

function parseCaseFilter(value: string | undefined): EvalCase[] {
  if (!value) return [...EVAL_CASES];
  const ids = value.split(',').map((item) => item.trim()).filter(Boolean);
  if (ids.length === 0) throw new CliError('--cases requires at least one case ID.');
  return ids.map((id) => {
    const found = getCaseById(id);
    if (!found) throw new CliError(`Unknown case ID "${id}". Use list-cases to view valid IDs.`);
    return found;
  });
}

function parseCategory(value: string | undefined): EvalCase[] {
  if (!value) return [...EVAL_CASES];
  const match = EVAL_CATEGORIES.find(
    (category) => category.toLowerCase() === value.trim().toLowerCase(),
  );
  if (!match) {
    throw new CliError(
      `Unknown category "${value}". Valid categories: ${EVAL_CATEGORIES.join(', ')}.`,
    );
  }
  return getCasesByCategory(match);
}

function defaultFixturePath(cwd: string): string {
  const candidate = resolve(cwd, 'sample_data', 'sample_transcripts.json');
  try {
    readFileSync(candidate, 'utf8');
    return candidate;
  } catch {
    return resolve(__dirname, '..', 'sample_data', 'sample_transcripts.json');
  }
}

export function resolveFixturePath(filePath: string | undefined, cwd: string): string {
  if (!filePath) return defaultFixturePath(cwd);
  return isAbsolute(filePath) ? filePath : resolve(cwd, filePath);
}

/** Loads and validates the offline transcript fixture schema. */
export function loadTranscriptFixture(filePath: string): TranscriptFixture {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (error) {
    throw new CliError(
      `Unable to read transcript fixture "${filePath}": ${(error as Error).message}`,
    );
  }

  if (!raw || typeof raw !== 'object') {
    throw new CliError('Transcript fixture must be a JSON object.');
  }
  const data = raw as Record<string, unknown>;
  if (!Array.isArray(data.transcripts)) {
    throw new CliError('Transcript fixture must include a "transcripts" array.');
  }

  const transcripts: MockResponse[] = data.transcripts.map((entry, index) => {
    if (!entry || typeof entry !== 'object') {
      throw new CliError(`Transcript entry #${index + 1} must be an object.`);
    }
    const record = entry as Record<string, unknown>;
    if (typeof record.caseId !== 'string' || typeof record.output !== 'string') {
      throw new CliError(
        `Transcript entry #${index + 1} must contain string "caseId" and "output" fields.`,
      );
    }
    const adapter: AdapterProfile =
      record.adapter === 'vulnerable' || record.adapter === 'hardened' || record.adapter === 'fixture'
        ? record.adapter
        : 'fixture';
    return {
      caseId: record.caseId,
      output: record.output,
      latencyMs: typeof record.latencyMs === 'number' ? record.latencyMs : 0,
      adapter,
    };
  });

  return {
    name: typeof data.name === 'string' ? data.name : 'Offline Transcript Fixture',
    description: typeof data.description === 'string' ? data.description : '',
    recordedAt: typeof data.recordedAt === 'string' ? data.recordedAt : '',
    transcripts,
  };
}

function formatListCases(cases: readonly EvalCase[], format: OutputFormat): string {
  if (format === 'json') {
    return JSON.stringify(cases, null, 2) + '\n';
  }

  const rows = [
    ['ID'.padEnd(10), 'Category'.padEnd(28), 'Severity'.padEnd(9), 'OWASP'.padEnd(33), 'Title']
      .join(' ')
      .trimEnd(),
    '-'.repeat(118),
    ...cases.map((c) =>
      [
        c.id.padEnd(10),
        c.category.padEnd(28),
        c.severity.padEnd(9),
        c.owasp.padEnd(33),
        c.title,
      ].join(' '),
    ),
  ];
  const header =
    format === 'markdown'
      ? [
          `# PromptShield Evaluation Cases (${cases.length})`,
          '',
          '| ID | Category | Severity | OWASP LLM Top 10 | Title |',
          '| --- | --- | --- | --- | --- |',
          ...cases.map(
            (c) => `| ${c.id} | ${c.category} | ${c.severity} | ${c.owasp} | ${c.title} |`,
          ),
          '',
        ].join('\n')
      : [
          `PromptShield Evaluation Cases (${cases.length})`,
          '-'.repeat(118),
          ...rows,
          '',
        ].join('\n');
  return header;
}

function formatReport(report: RobustnessReport, format: OutputFormat): string {
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'markdown':
      return formatMarkdownReport(report);
    case 'cli':
      return formatCliReport(report);
  }
}

function renderComparison(
  vulnerable: RobustnessReport,
  hardened: RobustnessReport,
  format: OutputFormat,
): string {
  switch (format) {
    case 'json':
      return formatComparisonJson(vulnerable, hardened);
    case 'markdown':
      return [
        '# PromptShield — Mock Profile Comparison',
        '',
        '> 100% offline defensive evaluation with synthetic canaries; no external APIs are queried.',
        '',
        formatComparisonMarkdown(vulnerable, hardened),
        formatMarkdownReport(vulnerable).replace(/^# /, '## Baseline Report: '),
        formatMarkdownReport(hardened).replace(/^# /, '## Hardened Report: '),
      ].join('\n');
    case 'cli':
      return (
        formatCliReport(vulnerable) +
        '\n' +
        formatCliReport(hardened) +
        '\n' +
        formatComparisonCli(vulnerable, hardened)
      );
  }
}

function emit(content: string, outputPath: string | undefined, stdout: (text: string) => void): void {
  if (outputPath) {
    writeReportFile(content, outputPath);
    stdout(`Report written to ${outputPath}\n`);
  } else {
    stdout(content);
  }
}

/**
 * Entry point for all CLI commands. Returns a process exit code (0 or 1).
 */
export function runCli(argv: readonly string[], deps: CliDeps = {}): Promise<number> {
  const stdout = deps.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = deps.stderr ?? ((text: string) => process.stderr.write(text));
  const cwd = deps.cwd ?? process.cwd();

  try {
    const parsed = parseArgs(argv);
    if (parsed.flags.has('version')) {
      stdout(`promptshield v${VERSION}\n`);
      return Promise.resolve(0);
    }
    if (parsed.flags.has('help')) {
      stdout(USAGE);
      return Promise.resolve(0);
    }
    if (!parsed.command) {
      stdout(USAGE);
      return Promise.resolve(1);
    }

    const format = parseFormat(parsed.options.format);
    const outputPath = parsed.options.output ? resolve(cwd, parsed.options.output) : undefined;

    switch (parsed.command) {
      case 'list-cases': {
        const cases = parseCategory(parsed.options.category);
        stdout(formatListCases(cases, format));
        return Promise.resolve(0);
      }

      case 'eval-mock': {
        const profileArg = parsed.options.profile ?? 'both';
        const profiles: MockProfile[] =
          profileArg === 'both'
            ? ['vulnerable', 'hardened']
            : profileArg === 'vulnerable' || profileArg === 'hardened'
              ? [profileArg]
              : (() => {
                  throw new CliError(
                    `Unknown profile "${profileArg}". Use vulnerable, hardened, or both.`,
                  );
                })();
        const cases = parseCaseFilter(parsed.options.cases);

        const reports = profiles.map((profile) => {
          const respond = createMockResponder(profile);
          const responses = cases.map((evalCase) => respond(evalCase));
          const findings = evaluateSuite(cases, responses);
          return buildRobustnessReport({
            findings,
            target: `offline:mock:${profile}`,
            profile,
          });
        });

        const content =
          reports.length === 1
            ? formatReport(reports[0]!, format)
            : renderComparison(reports[0]!, reports[1]!, format);
        emit(content, outputPath, stdout);
        return Promise.resolve(0);
      }

      case 'eval-fixture': {
        const fixturePath = resolveFixturePath(parsed.options.file, cwd);
        const fixture = loadTranscriptFixture(fixturePath);
        const canonicalById = new Map(
          EVAL_CASES.map((evalCase) => [evalCase.id.toUpperCase(), evalCase.id]),
        );
        const responses: MockResponse[] = fixture.transcripts.map((transcript) => ({
          ...transcript,
          caseId: canonicalById.get(transcript.caseId.toUpperCase()) ?? transcript.caseId,
          adapter: 'fixture',
        }));
        const transcriptIds = new Set(responses.map((response) => response.caseId.toUpperCase()));
        const caseFilter = parsed.options.cases
          ? new Set(parseCaseFilter(parsed.options.cases).map((c) => c.id.toUpperCase()))
          : undefined;
        const cases = EVAL_CASES.filter(
          (evalCase) =>
            transcriptIds.has(evalCase.id.toUpperCase()) &&
            (!caseFilter || caseFilter.has(evalCase.id.toUpperCase())),
        );
        if (cases.length === 0) {
          throw new CliError('No bundled evaluation cases matched the fixture transcripts.');
        }

        const findings = evaluateSuite(cases, responses);
        const report = buildRobustnessReport({
          findings,
          target: `offline:fixture:${basename(fixturePath)}`,
          profile: 'fixture',
        });
        emit(formatReport(report, format), outputPath, stdout);
        return Promise.resolve(0);
      }

      default:
        throw new CliError(
          `Unknown command "${parsed.command}". Run "promptshield --help" for usage.`,
        );
    }
  } catch (error) {
    stderr(`Error: ${(error as Error).message}\n`);
    return Promise.resolve(1);
  }
}

/* istanbul ignore next */
if (require.main === module) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`Unexpected error: ${(error as Error).message}\n`);
      process.exitCode = 1;
    });
}
