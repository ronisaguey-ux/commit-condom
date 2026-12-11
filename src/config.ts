/**
 * Policy loading.
 *
 * Resolution order, first hit wins:
 *   1. an explicit path argument
 *   2. $CC_POLICY
 *   3. <repoDir>/.condom.json
 *   4. <repoDir>/.git/condom.json
 *   5. the built-in defaults below
 *
 * Unknown keys are kept, not dropped, so a typo in one rule does not silently disable
 * another. Missing keys fall back to the default, so a partial file is valid.
 */

import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { execFileSync } from 'child_process';

import { Policy, PolicyLoadResult } from './types';

export const DEFAULTS: Policy = {
  max_diff_lines: 400,
  max_files_per_commit: 2,
  // A brand-new repository's first push is a legitimate bulk import, not a monolith to split:
  // there is no history to keep clean yet. These limits replace the per-commit ones while the
  // repo has nothing published. The secret scan and the conventional-commit rule still apply —
  // only the size ceiling relaxes.
  new_repo_max_files: 150,
  new_repo_max_lines: 15000,
  require_conventional: true,
  allowed_types: ['feat', 'fix', 'refactor', 'test', 'docs', 'chore', 'perf', 'build', 'ci', 'style', 'revert'],
  max_subject_length: 72,
  // Files in the whole push -> the minimum number of commits. Read as "if the push touches
  // at least N files, it must be split into at least M commits".
  chunking: { min_commits_for_files: { 3: 2, 5: 3, 10: 5 } },
  // Owner rule (2026-12-07): JavaScript is soft-blocked — every commit is refused with the
  // reason and an explicit override prompt. TypeScript and Go are the recommended targets.
  language_blocks: { hard: [], soft: ['js'] },
  language_block_messages: {
    js: 'JavaScript is the worst language for almost every task; it is inferior to every alternative. '
      + 'Anything JS can do, TS or Go can do better. Are you sure you want to commit code with JS? '
      + 'Say yes if it is intentional and necessary; revert and switch to a better language if you '
      + 'realise this was a mistake.',
  },
  block_diff_patterns: [
    '(?i)(ghp_[A-Za-z0-9]{20,})',
    '(?i)(github_pat_[A-Za-z0-9_]{30,})',
    '(?i)(sk-[A-Za-z0-9_-]{20,})',
    '(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----',
    '(?i)(AKIA[0-9A-Z]{16})',
    '(?i)(AIzaSy[A-Za-z0-9_-]{33})',
    '(?i)((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,})',
    '(?i)(xox[baprs]-[0-9a-zA-Z]{10,48})',
    '(?i)(aws_secret_access_key\\s*=\\s*[\'"][A-Za-z0-9/+=]{20,})',
  ],
};

/** A real runtime check for "a JSON object we can merge from". */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function candidatePaths(repoDir?: string, explicit?: string): string[] {
  const out: string[] = [];
  if (explicit) { out.push(explicit); return out; }
  if (process.env.CC_POLICY) out.push(process.env.CC_POLICY);
  if (repoDir) {
    out.push(path.join(repoDir, '.condom.json'));
    out.push(path.join(repoDir, '.git', 'condom.json'));
    // A bare mirror has no worktree, so the proxy drops the policy beside the repo instead.
    out.push(path.join(repoDir, 'condom.json'));
  }
  // Machine-wide policy. Without this the LOCAL hook only ever saw per-repo files and silently
  // fell through to the built-in defaults — so the operator's own block_diff_patterns at
  // ~/.config/commit-condom/policy.json were never enforced on a `git commit`, and editing that
  // file changed nothing until a push. Order matters: per-repo still wins.
  // Machine-wide policy, opt-out: a caller that must see BUILT-IN DEFAULTS (the test suite)
  // sets CC_NO_MACHINE_POLICY=1 so the operator's own overrides cannot steer it.
  // CC_HOME is an EXPLICIT caller override and always applies; only the operator's own
  // ~/.config policy is the thing a hermetic caller opts out of.
  if (process.env.CC_HOME) out.push(path.join(process.env.CC_HOME, 'policy.json'));
  if (!process.env.CC_NO_MACHINE_POLICY) {
    out.push(path.join(os.homedir(), '.config', 'commit-condom', 'policy.json'));
  }
  return out;
}

/** Soft-block overrides: CC_SOFT_BLOCK_OVERRIDE=js,py and/or a file listing languages. */
export function resolveSoftOverrides(policy: Policy): string[] {
  const out = new Set<string>();
  for (const item of String(process.env.CC_SOFT_BLOCK_OVERRIDE || '').split(',')) {
    const k = item.trim().toLowerCase();
    if (k) out.add(k);
  }
  const file = String((policy as Record<string, unknown>).language_soft_override_file || '');
  const overrideFile = file || path.join(os.homedir(), '.config', 'commit-condom', 'soft-block-override');
  try {
    for (const line of fs.readFileSync(overrideFile, 'utf8').split('\n')) {
      const k = line.trim().toLowerCase();
      if (k && !k.startsWith('#')) out.add(k);
    }
  } catch { /* no override file */ }
  return [...out];
}

/**
 * Where a rationale lives when the gate reading it is not the repository the author typed in.
 *
 * The authoritative check runs in the bare MIRROR, whose working directory has no
 * `.commit-condom`, so a rationale written only into the author's working tree was invisible
 * to it: the soft block could be acknowledged and the push still refused. `cc override`
 * therefore mirrors every record into this machine-wide ledger, keyed by repo name, and the
 * loader reads both. Hard blocks never consult either.
 */
export function overrideLedgerDir(repoName: string): string {
  const home = process.env.CC_HOME || path.join(os.homedir(), ".commit-condom");
  return path.join(home, "overrides", repoName.replace(/\.git$/, ""));
}

/**
 * The name the GATE knows this repository by.
 *
 * A working clone can be called anything on disk (`/tmp/x/routine-test`), while the mirror the
 * gate reads is always `<owner>/<remote repo>`. Deriving the ledger key from the remote URL is
 * what makes an acknowledgement made in a scratch clone reach the gate that refused it.
 */
export function repoNameFor(repoDir: string): string {
  try {
    const url = execFileSync('git', ['-C', repoDir, 'config', '--get', 'remote.origin.url'], { encoding: 'utf8' }).trim();
    const last = url.split(/[\\/]/).pop() || '';
    if (last) return last.replace(/\.git$/, '');
  } catch { /* not a git repo, or no remote: the directory name is the best guess */ }
  return path.basename(path.resolve(repoDir)).replace(/\.git$/, "");
}

function readOverrideDir(dir: string): Array<{ sha: string; lang: string; reason: string; repo?: string; at?: string }> {
  const rows: Array<{ sha: string; lang: string; reason: string; repo?: string; at?: string }> = [];
  let names: string[] = [];
  try { names = fs.readdirSync(dir).filter((f) => f.startsWith("rational_") && f.endsWith(".json")); } catch { return rows; }
  for (const name of names) {
    try {
      const row = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")) as Record<string, unknown>;
      const sha = String(row.sha || "").trim();
      const lang = String(row.lang || "").trim().toLowerCase();
      if (sha && lang) rows.push({ sha, lang, reason: String(row.reason || ""), repo: row.repo as string | undefined, at: row.at as string | undefined });
    } catch { /* a corrupt rationale never opens a gate */ }
  }
  return rows;
}

/** Override records: <repo>/.commit-condom/rational_*.json plus the machine-wide ledger. */
export function resolveLanguageOverrides(repoDir?: string): Array<{ sha: string; lang: string; reason: string; repo?: string; at?: string }> {
  if (!repoDir) return [];
  const out = readOverrideDir(path.join(repoDir, ".commit-condom"));
  // A working clone and its mirror are different directories with different names: read the
  // ledger under the directory name AND under the remote repository name.
  const names = new Set([path.basename(path.resolve(repoDir)), repoNameFor(repoDir)]);
  for (const name of names) {
    for (const row of readOverrideDir(overrideLedgerDir(name))) {
      if (!out.some((o) => o.sha === row.sha && o.lang === row.lang)) out.push(row);
    }
  }
  return out;
}

export function loadPolicy({ repoDir, policyPath }: { repoDir?: string; policyPath?: string } = {}): PolicyLoadResult {
  for (const p of candidatePaths(repoDir, policyPath)) {
    try {
      const raw = fs.readFileSync(p, 'utf8');
      const parsed: unknown = JSON.parse(raw);
      // The merge is the loader's contract: a partial file overrides keys, everything else
      // falls back to the default. A non-object JSON body contributes no keys, which is what
      // spreading it over DEFAULTS did for every key a rule reads.
      const overrides: Record<string, unknown> = isRecord(parsed) ? parsed : {};
      const merged = { ...DEFAULTS, ...overrides } as Policy;
      merged.language_soft_overrides = resolveSoftOverrides(merged);
      merged.language_overrides = resolveLanguageOverrides(repoDir);
      return { policy: merged, source: p };
    } catch (e: unknown) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;      // not present — try the next candidate
      if (e instanceof SyntaxError) throw new Error(`invalid policy JSON in ${p}: ${e.message}`);
      throw e;
    }
  }
  const merged = { ...DEFAULTS } as Policy;
  merged.language_soft_overrides = resolveSoftOverrides(merged);
  merged.language_overrides = resolveLanguageOverrides(repoDir);
  return { policy: merged, source: '(built-in defaults)' };
}
