/**
 * The session ledger — an append-only, hash-chained record of every commit that passed the
 * gate.
 *
 * Its job:
 *   let `git_audit` prove the agent has not drifted — each entry commits to the one
 *      before it, so a deleted or edited line breaks the chain and verify() says so
 *
 * The file is JSONL so it can be appended without rewriting and read with `tail`, and so a
 * partial write can only ever damage the last line.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { LedgerEntry, LedgerRecordInput, VerifyResult } from './types';

function sha256(s: string): string {
  return crypto.createHash('sha256').update(s).digest('hex');
}

export function ledgerPath(repoDir: string): string {
  return path.join(repoDir, '.condom', 'ledger.jsonl');
}

/**
 * A ledger line is only checked for being a non-null object: verify() must SEE an
 * edited or malformed entry so the chain reports broken, not quietly drop it.
 */
function isLedgerLine(value: unknown): value is LedgerEntry {
  return typeof value === 'object' && value !== null;
}

export function readEntries(repoDir: string): LedgerEntry[] {
  const file = ledgerPath(repoDir);
  let raw: string;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw e;
  }
  const out: LedgerEntry[] = [];
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    try {
      const parsed: unknown = JSON.parse(line);
      if (isLedgerLine(parsed)) out.push(parsed);
    } catch { /* a torn last line is ignored, not fatal */ }
  }
  return out;
}

/** The hash an entry commits to: its own fields plus the previous entry's hash. */
export function computeHash(prevHash: string, entry: LedgerEntry): string {
  const canonical = JSON.stringify({
    seq: entry.seq, at: entry.at, session: entry.session, repo: entry.repo, ref: entry.ref,
    sha: entry.sha, subject: entry.subject, files: entry.files, lines: entry.lines,
    violations: entry.violations || 0,
  });
  return sha256(prevHash + '\n' + canonical);
}

export function append(repoDir: string, rec: LedgerRecordInput): LedgerEntry {
  const file = ledgerPath(repoDir);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const entries = readEntries(repoDir);
  const prev = entries.length ? entries[entries.length - 1] : null;
  const prevHash = prev ? prev.hash : 'genesis';
  const entry: LedgerEntry = {
    seq: entries.length + 1,
    at: new Date().toISOString(),
    session: rec.session || process.env.CC_SESSION || 'default',
    repo: rec.repo || '',
    ref: rec.ref || '',
    sha: rec.sha || '',
    subject: rec.subject || '',
    files: rec.files || 0,
    lines: rec.lines || 0,
    violations: rec.violations || 0,
    prev: prevHash,
    hash: '',
  };
  entry.hash = computeHash(prevHash, entry);
  fs.appendFileSync(file, JSON.stringify(entry) + '\n');
  return entry;
}

/** Walk the chain and report the first entry that does not hash to its stored value. */
export function verify(repoDir: string): VerifyResult {
  const entries = readEntries(repoDir);
  let prevHash = 'genesis';
  for (const e of entries) {
    const expect = computeHash(prevHash, e);
    if (e.prev !== prevHash) return { ok: false, broken_at: e.seq, why: 'prev link does not match the previous entry' };
    if (e.hash !== expect) return { ok: false, broken_at: e.seq, why: 'entry hash does not match its contents' };
    prevHash = e.hash;
  }
  return { ok: true, entries: entries.length, head: prevHash };
}
