/**
 * Shared types for commit-condom.
 *
 * The interfaces here are the shapes the rules, the ledger, the proxy and the
 * hook entry points exchange. Everything parsed from JSON enters the program as
 * `unknown` and is narrowed by a real runtime check before it is cast; these
 * types describe the result of that check, they never replace it.
 */

/** The optional second secret gate's policy block. */
export interface GitleaksPolicy {
  enabled?: boolean;
  binary?: string;
  config?: string;
  timeout?: number;
  extra_args?: string[];
  [key: string]: unknown;
}

/** The chunking rule: "N files in a push need at least M commits". */
export interface ChunkingPolicy {
  min_commits_for_files?: Record<string, number>;
  [key: string]: unknown;
}

/**
 * The policy. Every key is optional because a partial file is valid and the
 * loader merges it over DEFAULTS; the index signature keeps unknown keys the
 * way the loader does.
 */
export interface Policy {
  max_diff_lines?: number;
  max_files_per_commit?: number;
  new_repo_max_files?: number;
  new_repo_max_lines?: number;
  require_conventional?: boolean;
  allowed_types?: string[];
  max_subject_length?: number;
  chunking?: ChunkingPolicy;
  block_diff_patterns?: string[];
  // Commit-body trailers that must never appear. A trailer is matched at the
  // start of a line, case-insensitively, and the match is on the whole line, so
  // "Co-Authored-By: Claude" blocks every agent attribution variant.
  blocked_trailers?: string[];
  allowed_trailers?: string[];
  banned_mentions?: string[];
  // Every author AND committer in the pushed range must match one of these,
  // written as "Name <email>". Empty/absent disables the rule. A commit under a
  // household member's name is a permanent identity leak on a public repo, so
  // the gate refuses it before it leaves the machine.
  allowed_authors?: string[];
  gitleaks?: GitleaksPolicy;
  // Language gates (owner, 2026-12-07): a language listed in `hard` refuses the commit
  // outright; one in `soft` refuses it with an override prompt. Matched by file extension.
  language_blocks?: LanguageBlocks;
  // Per-language refusal text, keyed by canonical language name (js, py, go, ...).
  language_block_messages?: Record<string, string>;
  // Resolved soft-block overrides (env + file), filled by the loader so the rules stay pure.
  language_soft_overrides?: string[];
  // Per-commit overrides read from <repo>/.commit-condom/rational_*.json — the file an agent
  // must write, with a 5-30 word reason, AFTER a soft block told it to.
  language_overrides?: LanguageOverride[];
  [key: string]: unknown;
}

/** One recorded soft-block override. */
export interface LanguageOverride {
  sha: string;
  lang: string;
  reason: string;
  repo?: string;
  at?: string;
}

/** Hard/soft language gates, matched by file extension. */
export interface LanguageBlocks {
  hard?: string[];
  soft?: string[];
}

/** A loaded policy plus where it came from, for the `policy:` line. */
export interface PolicyLoadResult {
  policy: Policy;
  source: string;
}

/** One file in a commit (or in the index). */
export interface FileStat {
  path: string;
  added: number;
  deleted: number;
  binary?: boolean;
}

/** Everything the rules read about one commit. */
export interface CommitInfo {
  committer?: string;
  committer_email?: string;
  sha: string;
  short: string;
  subject: string;
  body?: string;
  author?: string;
  email?: string;
  files: FileStat[];
  added?: number;
  deleted?: number;
  lines: number;
  patch?: string;
}

/** One policy violation, as rendered to the caller. */
export interface Violation {
  code: string;
  sha: string;
  detail: string;
  fix: string;
}

/** The push-level counters in the summary line. */
export interface CommitStats {
  commits: number;
  files: number;
  lines: number;
}

/** The verdict of the pure rule engine. */
export interface EvaluateResult {
  ok: boolean;
  violations: Violation[];
  stats: CommitStats;
}

/** Resolved gitleaks settings after env and policy are merged. */
export interface GitleaksSettings {
  enabled: boolean;
  binary: string;
  config: string;
  timeout: number;
  extra_args: string[];
}

/** The verdict of the optional gitleaks gate. */
export interface GitleaksScanResult {
  enabled: boolean;
  ok: boolean;
  violations: Violation[];
  note: string;
}

/** What the caller records about a commit that passed. */
export interface LedgerRecordInput {
  session?: string;
  repo?: string;
  ref?: string;
  sha?: string;
  subject?: string;
  files?: number;
  lines?: number;
  violations?: number;
}

/**
 * One hash-chained ledger line.
 *
 * Parsed entries are only checked for being a non-null object, because verify()
 * must see a malformed or edited entry rather than silently dropping it; the
 * index signature keeps the literal field values the hash was computed over.
 */
export interface LedgerEntry {
  seq: number;
  at: string;
  session: string;
  repo: string;
  ref: string;
  sha: string;
  subject: string;
  files: number;
  lines: number;
  violations: number;
  prev: string;
  hash: string;
  [key: string]: unknown;
}

/** The result of walking the ledger chain. */
export type VerifyResult =
  | { ok: true; entries: number; head: string }
  | { ok: false; broken_at: unknown; why: string };

/** Arguments for installing the chained server-side gate. */
export interface ServerGateOptions {
  felicityGate?: string;
}

/** What installServerGate reports. */
export interface ServerGateResult {
  ok: boolean;
  hook?: string;
  why?: string;
  already?: boolean;
}

/** Options a caller passes to createProxy. */
export interface ProxyConfigInput {
  upstream?: string;
  token?: string;
  dataDir?: string;
  policyPath?: string;
  policyDir?: string;
  gateToken?: string;
  felicityGate?: string;
  log?: (message: string) => void;
}

/** The same, with every default resolved. */
export interface ProxyConfig {
  upstream: string;
  token: string;
  dataDir: string;
  policyPath: string;
  policyDir: string;
  gateToken: string;
  felicityGate: string;
  log: (message: string) => void;
}

/** One parsed smart-HTTP route. */
export interface ProxyRoute {
  owner: string;
  repo: string;
  path: string;
}

/** What createProxy hands back to the CLI and the tests. */
export interface ProxyHandle {
  server: import('http').Server;
  config: ProxyConfig;
  mirrorFor(owner: string, repo: string): string;
  syncMirror(owner: string, repo: string): Promise<string>;
  routeFor(urlPath: string): ProxyRoute | null;
  policyFor(owner: string, repo: string): string;
}

/** One line of a pre-receive payload: "<old> <new> <ref>". */
export interface RefUpdate {
  oldSha: string;
  newSha: string;
  ref: string;
}

/** One line of a pre-push payload: "<local ref> <local sha> <remote ref> <remote sha>". */
export interface PrePushRef {
  localRef: string;
  localSha: string;
  remoteRef: string;
  remoteSha: string;
}
