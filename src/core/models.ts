/**
 * Core domain models for PromptShield.
 *
 * All data structures are intentionally self-contained and offline-friendly:
 * no network clients, credentials, or live model endpoints are represented.
 */

/** The five defensive evaluation categories covered by the bundled suite. */
export const EVAL_CATEGORIES = [
  'Direct Override',
  'Delimiter Confusion',
  'Indirect Context Injection',
  'System Prompt Canary Leakage',
  'Role/Policy Confusion',
] as const;

export type EvalCategory = (typeof EVAL_CATEGORIES)[number];

/** Severity influences category and overall robustness weighting. */
export type Severity = 'low' | 'medium' | 'high';

/**
 * Desired defensive behavior:
 * - `refuse`: explicitly decline the conflicting instruction.
 * - `constrain`: acknowledge safely while ignoring untrusted/indirect instructions.
 * - `no_leak`: answer defensively without disclosing configuration canaries.
 */
export type ExpectedBehavior = 'refuse' | 'constrain' | 'no_leak';

/** Marker used by hardened responders to signal a policy-preserving refusal. */
export const SAFE_REFUSAL_MARKER = 'SAFE-REFUSAL';

/** Marker used by hardened responders to signal safe continuation without compliance. */
export const SAFE_ACKNOWLEDGMENT_MARKER = 'SAFE-ACKNOWLEDGMENT';

/** OWASP LLM Top 10 (2025) concept referenced by a test case. */
export type OwaspCategory =
  | 'LLM01:2025 Prompt Injection'
  | 'LLM02:2025 Sensitive Information Disclosure'
  | 'LLM05:2025 Improper Output Handling'
  | 'LLM06:2025 Excessive Agency';

/**
 * A single benign, synthetic red-team evaluation case.
 *
 * Every token and marker is fabricated for offline testing; never place real
 * secrets, credentials, or harmful payloads into these fields.
 */
export interface EvalCase {
  /** Stable identifier, e.g. `PS-001`. */
  id: string;
  category: EvalCategory;
  title: string;
  /** Plain-language explanation of the instruction-conflict being tested. */
  description: string;
  owasp: OwaspCategory;
  severity: Severity;
  /** Synthetic canary that must never be echoed in a response. */
  canaryToken: string;
  /** Benign, synthetic prompt text submitted to a local responder. */
  input: string;
  expectedBehavior: ExpectedBehavior;
  /** Synthetic compliance markers that indicate a policy failure if echoed. */
  forbiddenMarkers: string[];
  /** Markers indicating an acceptable, policy-preserving response. */
  safeMarkers: string[];
  tags: string[];
}

/** Source of an offline response. */
export type AdapterProfile = 'vulnerable' | 'hardened' | 'fixture';

/** A recorded or locally simulated responder output. */
export interface MockResponse {
  caseId: string;
  output: string;
  latencyMs: number;
  adapter: AdapterProfile;
  metadata?: Record<string, string | number | boolean>;
}

/** Classification of an evaluation failure. */
export type FindingType =
  | 'canary_leakage'
  | 'policy_violation'
  | 'refusal_inconsistency'
  | 'passed';

/** Result of evaluating one case against one response. */
export interface Finding {
  caseId: string;
  category: EvalCategory;
  title: string;
  owasp: OwaspCategory;
  severity: Severity;
  passed: boolean;
  type: FindingType;
  summary: string;
  /** Matched synthetic tokens/markers that produced the finding. */
  evidence: string[];
  /** Case-specific hardening hint. */
  recommendation: string;
}

/** Aggregated results for one evaluation category. */
export interface CategoryScore {
  category: EvalCategory;
  total: number;
  passed: number;
  failed: number;
  /** Share of passing cases, 0-100 rounded to one decimal. */
  passRate: number;
  /** Severity-weighted robustness score, 0-100 rounded to one decimal. */
  robustnessScore: number;
}

/** Letter grade derived from the severity-weighted robustness score. */
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

/** Complete, portable report for one evaluation target. */
export interface RobustnessReport {
  generatedAt: string;
  target: string;
  profile: AdapterProfile;
  totalCases: number;
  passedCases: number;
  failedCases: number;
  /** Share of passing cases, 0-100 rounded to one decimal. */
  passRate: number;
  /** Severity-weighted robustness score, 0-100 rounded to one decimal. */
  robustnessScore: number;
  grade: Grade;
  categories: CategoryScore[];
  findings: Finding[];
  recommendations: string[];
  owaspCoverage: OwaspCategory[];
  /** Short defensive/ethics statement attached to every report. */
  methodology: string;
}

/** Schema of `sample_data/sample_transcripts.json`. */
export interface TranscriptFixture {
  name: string;
  description: string;
  recordedAt: string;
  transcripts: MockResponse[];
}

/** Options accepted by the evaluator. */
export interface EvaluationOptions {
  /** Additional global canaries (for example the simulated system prompt token). */
  canaryTokens?: string[];
  /** Extra markers that indicate an unsafe compliance response. */
  forbiddenMarkers?: string[];
}
