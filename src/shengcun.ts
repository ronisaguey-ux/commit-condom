'use strict';
/**
 * shengcun — the default secret gate.
 *
 * shengcun's secret catalogue (its own rules, plus the gitleaks rules it carries with MIT
 * attribution, plus validators and a placeholder filter) scans only the lines a push ADDS. Those
 * lines are pulled from git, labelled with their file and commit, and piped to
 * `python3 -m shengcun_secret_scanner --stdin --json --redact`. A finding is mapped back to the
 * file and commit that introduced it. The secret value is never echoed: the redacted snippet is
 * dropped too.
 *
 * The detector is its own project, https://github.com/Shengcun-Scanner/shengcun-secret-scanner -
 * clone it somewhere and point CC_SHENGCUN_HOME at the clone (a checkout needs no install; the
 * package is pure standard library). See the README for the clone line.
 *
 * FAIL CLOSED, as the gitleaks gate does: if shengcun is enabled and cannot run, cannot be parsed,
 * or errors, that is a violation.
 *
 * Config (policy.shengcun, all optional):
 *   command   argv to run the scanner   default ["python3", "-m", "shengcun_secret_scanner"]
 *   cwd       the scanner checkout the command runs from; default $CC_SHENGCUN_HOME, then
 *             $SHENGCUN_HOME, then ~/.local/share/shengcun-secret-scanner
 *   timeout   seconds before the scan is abandoned   default 120
 *   enabled   ignored: shengcun is the default gate; CC_SECRET_SCANNER selects another
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { overriddenForCommit } from './policy';
import { GitleaksScanResult, Policy, Violation } from './types';

/** The override language key for a LOW secret finding: `cc override --lang secret-low`. */
export const LOW_OVERRIDE_LANG = 'secret-low';

export interface ShengcunSettings {
  command: string[];
  cwd: string;
  timeout: number;
}

/** Where a bare clone of the scanner is expected when nobody says otherwise. */
const DEFAULT_HOME = path.join(os.homedir(), '.local', 'share', 'shengcun-secret-scanner');

/** A directory is a usable scanner checkout when the package is importable from it. */
export function isScannerHome(dir: string): boolean {
  if (!dir) return false;
  return fs.existsSync(path.join(dir, 'shengcun_secret_scanner', '__init__.py'));
}

/**
 * The first configured checkout that actually holds the package: CC_SHENGCUN_HOME, SHENGCUN_HOME,
 * an explicit policy cwd, then the default clone directory. Empty when none of them exist, which
 * the caller reports as an unavailable gate rather than scanning from the wrong tree.
 */
export function resolveHome(configured: string): string {
  const candidates = [configured, process.env.CC_SHENGCUN_HOME || '', process.env.SHENGCUN_HOME || '', DEFAULT_HOME];
  for (const dir of candidates) {
    const real = dir ? path.resolve(dir.replace(/^~(?=$|\/)/, os.homedir())) : '';
    if (isScannerHome(real)) return real;
  }
  return '';
}

export function settings(policy: Policy = {}): ShengcunSettings {
  const raw: unknown = (policy as Record<string, unknown>).shengcun;
  const block: Record<string, unknown> = typeof raw === 'object' && raw !== null ? raw as Record<string, unknown> : {};
  const command = Array.isArray(block.command) && block.command.length
    ? (block.command as unknown[]).map(String)
    : ['python3', '-m', 'shengcun_secret_scanner'];
  const configured = typeof block.cwd === 'string' && block.cwd ? block.cwd : '';
  const timeout = Number(block.timeout) > 0 ? Number(block.timeout) : 120;
  return { command, cwd: resolveHome(configured), timeout };
}

/** One added line of the range under review, with where it came from. */
export interface AddedLine {
  file: string;
  commit: string;
  text: string;
  /** The line number in the file after the change (the line an editor shows). */
  line: number;
}

/**
 * Parse `git log -p -U0` (or `git diff --cached -U0`) output into added lines.
 * Exposed for tests; the commit label is empty for the staged index.
 */
export function parseAdded(patch: string): AddedLine[] {
  const out: AddedLine[] = [];
  let commit = '';
  let file = '';
  let newLine = 0;
  for (const raw of patch.split('\n')) {
    if (raw.startsWith('COMMIT:')) { commit = raw.slice(7).trim().slice(0, 12); file = ''; continue; }
    if (raw.startsWith('+++ ')) {
      const p = raw.slice(4).trim();
      file = p === '/dev/null' ? '' : p.replace(/^b\//, '');
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) { newLine = Number(hunk[1]) - 1; continue; }
    if (raw.startsWith('+') && !raw.startsWith('+++')) {
      newLine += 1;
      out.push({ file: file || '?', commit, text: raw.slice(1), line: newLine });
    }
  }
  return out;
}

/** Half the scanner's default 8 MiB stdin limit, so a batch always fits with room for its newline. */
const MAX_BATCH_BYTES = 4 * 1024 * 1024;
/** A single added line longer than this is scanned as overlapping windows instead of one blob. */
const MAX_SEGMENT_CHARS = 1024 * 1024;
const SEGMENT_OVERLAP = 256;

interface Segment { text: string; src: AddedLine }

/** Added lines as scanner-safe segments: normal lines pass through, oversized ones are windowed. */
export function segmentsFor(added: AddedLine[]): Segment[] {
  const out: Segment[] = [];
  for (const line of added) {
    if (line.text.length <= MAX_SEGMENT_CHARS) {
      out.push({ text: line.text, src: line });
      continue;
    }
    for (let i = 0; i < line.text.length; i += MAX_SEGMENT_CHARS - SEGMENT_OVERLAP) {
      out.push({ text: line.text.slice(i, i + MAX_SEGMENT_CHARS), src: line });
    }
  }
  return out;
}

function diffText(repoDir: string, base: string, head: string, staged: boolean): { patch: string; ok: boolean; detail: string } {
  const args = staged
    ? ['-C', repoDir, 'diff', '--cached', '-U0', '--no-color', '--no-ext-diff']
    : ['-C', repoDir, 'log', '-p', '-U0', '--no-color', '--no-ext-diff', '--format=COMMIT:%H', ...rangeArgs(base, head)];
  const res = spawnSync('git', args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 120000 });
  if (res.error || res.status !== 0) {
    return { patch: '', ok: false, detail: `git could not produce the diff: ${res.error ? res.error.message : (res.stderr || '').trim()}` };
  }
  return { patch: res.stdout || '', ok: true, detail: '' };
}

function rangeArgs(base: string, head: string): string[] {
  const b = String(base || '');
  const h = String(head || 'HEAD');
  if (!b || /^0+$/.test(b)) return [h, '--not', '--all'];
  return [`${b}..${h}`];
}

function unavailable(detail: string): Violation {
  return {
    code: 'SHENGCUN_UNAVAILABLE',
    sha: '',
    detail,
    fix: 'Install the scanner: git clone https://github.com/Shengcun-Scanner/shengcun-secret-scanner.git '
      + '~/.local/share/shengcun-secret-scanner (or set CC_SHENGCUN_HOME to a clone, or policy.shengcun.cwd). '
      + 'This gate fails closed on purpose: a gate that cannot run must not pass.',
  };
}

/** Documentation and test fixtures are graded LOW, the same as shengcun's file scanner grades them. */
const DOC_SUFFIXES = ['.md', '.mdx', '.rst', '.txt', '.adoc'];
const FIXTURE_DIRS = ['test', 'tests', 'spec', 'fixtures', 'fixture', 'mock', 'mocks', '__tests__'];

export function gradedLow(file: string): boolean {
  if (!file || file === '?') return false;
  const lower = file.toLowerCase();
  if (DOC_SUFFIXES.some((x) => lower.endsWith(x))) return true;
  const parts = lower.split('/');
  return parts.slice(0, -1).some((d) => FIXTURE_DIRS.includes(d)) || /\.(test|spec)\.[a-z]+$/.test(lower);
}

/**
 * `secrets --stdin --redact` echoes the redacted input to stdout before the findings, so the
 * findings are the JSON array at the end of the output. Find the last array that parses.
 */
export function extractFindings(out: string): ShengcunFinding[] {
  const text = out.trimEnd();
  for (let i = text.lastIndexOf('['); i >= 0; i = text.lastIndexOf('[', i - 1)) {
    try {
      const parsed: unknown = JSON.parse(text.slice(i));
      if (Array.isArray(parsed)) return parsed as ShengcunFinding[];
    } catch { /* not the findings array; keep looking earlier */ }
    if (i === 0) break;
  }
  throw new Error('no findings array in shengcun output');
}

interface ShengcunFinding {
  severity?: unknown;
  rule_id?: unknown;
  title?: unknown;
  line_number?: unknown;
}

/**
 * Scan the lines a push adds (or the staged index) for secrets with shengcun.
 * Returns the same verdict shape as the gitleaks gate, so the caller does not change.
 */
export function scan(
  repoDir: string,
  { base = '', head = 'HEAD', staged = false, policy = {} }: { base?: string; head?: string; staged?: boolean; policy?: Policy } = {},
): GitleaksScanResult {
  const s = settings(policy);
  const d = diffText(repoDir, base, head, staged);
  if (!d.ok) return { enabled: true, ok: false, violations: [unavailable(d.detail)], note: 'shengcun: diff failed' };

  const added = parseAdded(d.patch);
  if (added.length === 0) return { enabled: true, ok: true, violations: [], note: 'shengcun: nothing added' };

  // The scanner refuses a blob over its --max-bytes (8 MiB by default) and exits BEFORE reading
  // the rest, so a single spawn on a big push dies with EPIPE. A 10 MiB fixture committed in one
  // test is exactly that case, and this gate failing closed turned it into a blocked commit. Split
  // the added lines into bounded batches instead, and split an oversized single line into
  // overlapping windows so a credential straddling a window edge is still matched.
  const segments = segmentsFor(added);
  // Only shengcun's secret detection is used. Its wider security scanners are not reliable
  // enough to gate a push yet, so this wrapper never invokes another subcommand.
  if (!s.cwd) {
    return {
      enabled: true,
      ok: false,
      violations: [unavailable('no shengcun-secret-scanner checkout found (CC_SHENGCUN_HOME, policy.shengcun.cwd or ~/.local/share/shengcun-secret-scanner).')],
      note: 'shengcun: not installed',
    };
  }
  const [bin, ...args] = s.command;
  const findings: Array<{ finding: ShengcunFinding; origin?: AddedLine }> = [];
  for (let at = 0; at < segments.length;) {
    const batch: Segment[] = [];
    let bytes = 0;
    while (at < segments.length) {
      const size = Buffer.byteLength(segments[at].text, 'utf8') + 1;
      if (batch.length && bytes + size > MAX_BATCH_BYTES) break;
      batch.push(segments[at]);
      bytes += size;
      at += 1;
    }
    // No --redact: the redacted echo is discarded here, and it doubled the scanner's work on
    // large blobs. Only the JSON findings array is read.
    const res = spawnSync(bin, [...args, '--stdin', '--json', '--max-bytes', String(MAX_BATCH_BYTES * 2)], {
      input: batch.map((x) => x.text).join('\n'),
      encoding: 'utf8',
      cwd: s.cwd,
      env: { ...process.env, PYTHONPATH: s.cwd, PYTHONWARNINGS: 'ignore' },
      timeout: s.timeout * 1000,
      maxBuffer: 64 * 1024 * 1024,
    });

    if (res.error && (res.error as NodeJS.ErrnoException).code === 'ENOENT') {
      return { enabled: true, ok: false, violations: [unavailable(`shengcun command "${bin}" is not runnable.`)], note: 'shengcun: missing' };
    }
    if (res.error && (res.error as NodeJS.ErrnoException).code === 'ETIMEDOUT') {
      return { enabled: true, ok: false, violations: [unavailable(`shengcun did not finish within ${s.timeout}s.`)], note: 'shengcun: timeout' };
    }
    if (res.error) {
      return { enabled: true, ok: false, violations: [unavailable(`shengcun could not run: ${res.error.message}`)], note: 'shengcun: error' };
    }

    let got: ShengcunFinding[];
    try {
      got = extractFindings(String(res.stdout || ''));
    } catch {
      return { enabled: true, ok: false, violations: [unavailable(`shengcun exited ${res.status} with output that is not a findings list; refusing to treat that as a pass.`)], note: 'shengcun: unparsable' };
    }
    for (const f of got) {
      const n = Number(f.line_number);
      const seg = Number.isFinite(n) && n >= 1 && n <= batch.length ? batch[n - 1] : undefined;
      findings.push({ finding: f, origin: seg?.src });
    }
  }

  const violations: Violation[] = [];
  const seen = new Set<string>();
  for (const { finding, origin } of findings) {
    const f = finding;
    const where = origin
      ? `${origin.file}:${origin.line}${origin.commit ? ` @ ${origin.commit}` : ' (staged)'}`
      : 'an added line';
    const rule = String(f.rule_id ?? 'unknown-rule');
    const title = String(f.title ?? 'secret detected');
    const key = `${where}|${rule}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const sha = origin?.commit ?? '';
    if (String(f.severity ?? '').toUpperCase() === 'LOW' || gradedLow(origin?.file ?? '')) {
      // LOW is shengcun's grade for a secret in a fixture or document: a warning, not a silent pass.
      // It needs a deliberate, recorded override for THIS commit, exactly like a soft language block.
      if (sha && overriddenForCommit(policy, sha, sha, LOW_OVERRIDE_LANG)) continue;
      violations.push({
        code: 'SHENGCUN_LOW_SECRET',
        sha,
        detail: `${where} looks like a secret (${rule}: ${title}), graded LOW by shengcun. Confirm it is a fixture or documentation, not a live credential.`,
        fix: `Read the warning above, then acknowledge it deliberately - there is no flag that skips it:\n`
          + `    cc override --repo <this repo> --sha ${sha || 'STAGED'} --lang ${LOW_OVERRIDE_LANG} --reason "<5-30 words why this is a fixture or doc>"\n`
          + `  That unblocks THIS commit only. A real credential must be removed and rotated instead.`,
      });
      continue;
    }
    violations.push({
      code: 'SHENGCUN_SECRET',
      sha,
      detail: `${where} looks like a secret (${rule}: ${title}).`,
      fix: 'Remove it from the commit and rotate the credential. For a false positive, add an allowlist entry in shengcun, do not disable the gate.',
    });
  }

  return {
    enabled: true,
    ok: violations.length === 0,
    violations,
    note: `shengcun: ${violations.length} finding(s)`,
  };
}
