#!/usr/bin/env node
/**
 * cc — the command the hooks and the MCP call.
 *
 * Subcommands:
 *   pre-receive            hook entry (bare mirror): read "<old> <new> <ref>" on stdin
 *   pre-push               hook entry (working clone): fast, local feedback
 *   commit-msg <file>      hook entry: validate the message before the commit exists
 *   check --base X --head Y | --range X..Y
 *   plan                   propose how to split the working tree into atomic commits
 *   install-hooks --repo DIR [--bare]
 *   audit [--json]
 *
 * Exit codes: 0 pass · 1 policy violation · 2 usage/config error.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';

import { loadPolicy, overrideLedgerDir, repoNameFor } from './config';
import * as P from './policy';
import * as S from './scrub';
import * as L from './ledger';
import * as SG from './secret-gate';
import { CommitInfo, EvaluateResult, GitleaksScanResult, Policy, PrePushRef, RefUpdate } from './types';

const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';

function flag(name: string): string | true | undefined;
function flag(name: string, def: string): string;
function flag(name: string, def: string | number): string | number;
function flag(name: string, def?: string | number): string | true | number | undefined {
  const i = argv.indexOf(name);
  if (i === -1) return def;
  const v = argv[i + 1];
  return (v === undefined || v.startsWith('--')) ? true : v;
}
function out(s: string): void { process.stdout.write(s + '\n'); }
function err(s: string): void { process.stderr.write(s + '\n'); }

/** The first line of an unknown thrown value, for a one-line warning. */
function errorLine(e: unknown): string {
  const message = typeof e === 'object' && e !== null && 'message' in e
    ? (e as { message?: unknown }).message
    : undefined;
  return String(message || e).split('\n')[0];
}

/** True when a namespace holds no refs — i.e. nothing is published there yet. */
function noRefs(repoDir: string, ns: string): boolean {
  try {
    return execFileSync('git', ['-C', repoDir, 'for-each-ref', ns], { encoding: 'utf8' }).trim() === '';
  } catch {
    return false;   // if we cannot tell, do NOT assume the looser rule
  }
}

/** The policy a repo actually gets checked against, given whether it is brand new. */
function effectivePolicy(policy: Policy, isNewRepo: boolean): Policy {
  if (!isNewRepo) return policy;
  const p: Policy = { ...policy };
  if (policy.new_repo_max_files != null) p.max_files_per_commit = policy.new_repo_max_files;
  if (policy.new_repo_max_lines != null) p.max_diff_lines = policy.new_repo_max_lines;
  // A bulk import is one commit by nature — the chunking rule ("N files need M commits") exists
  // to stop a monolith in a repo that HAS history, and has no history to protect on a first push.
  p.chunking = {};
  return p;
}

interface GateOutcome {
  result: EvaluateResult;
  policy: Policy;
  source: string;
  commits: CommitInfo[];
  text: string;
  ok: boolean;
  gitleaks: GitleaksScanResult;
}

function gate(
  repoDir: string,
  base: string,
  head: string,
  ref: string,
  { isNewRepo = false, useRemoteBase = false }: { isNewRepo?: boolean; useRemoteBase?: boolean } = {},
): GateOutcome {
  const loaded = loadPolicy({ repoDir });
  const policy = effectivePolicy(loaded.policy, isNewRepo);
  const source = loaded.source;
  // A zero base means "a new ref". On the server the right base is `--not --all` (the mirror's
  // refs are the remote's). In a WORKING clone it must be `--not --remotes`: the local ref
  // already points at `head`, so `--not --all` excludes the very commits under review and the
  // check passes vacuously. That is the same hole the pre-push hook had, and it must not be
  // left open in `cc check` either.
  const commits = (useRemoteBase && P.ZERO_SHA.test(base || ''))
    ? P.inspectShas(repoDir, P.listNewCommits(repoDir, head), policy)
    : P.inspectCommits(repoDir, base, head, policy, ref);
  const result = P.evaluate(commits, policy);
  // The optional second secret gate. Only paid for when a policy or CC_GITLEAKS turns it on,
  // and it can only ADD violations — the regex gate's verdict is never softened.
  const gl = SG.scan(repoDir, { base, head, policy });
  if (!gl.ok) {
    result.violations.push(...gl.violations);
    result.ok = false;
  }
  if (!result.ok) {
    return { result, policy, source, commits, text: P.formatRejection(result), ok: false, gitleaks: gl };
  }
  // Record what passed, so the audit chain grows.
  for (const c of commits) {
    L.append(repoDir, { repo: repoDir, ref: ref || '', sha: c.sha, subject: c.subject, files: c.files.length, lines: c.lines, violations: 0 });
  }
  return { result, policy, source, commits, text: '', ok: true, gitleaks: gl };
}

/** Read a hook's stdin, tolerating a closed descriptor. */
function readStdin(): string {
  try { return fs.readFileSync(0, 'utf8'); } catch { return ''; }
}

// ── hook: pre-receive (the remote-side gate — the reason --no-verify cannot help) ──
function cmdPreReceive(): number {
  const input = readStdin();
  const repoDir = process.cwd();
  const lines = input.split('\n').map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return 0;

  let rejected = false;
  const messages: string[] = [];
  for (const line of lines) {
    const parts = line.split(/\s+/);
    const update: RefUpdate = { oldSha: parts[0], newSha: parts[1], ref: parts[2] };
    if (!update.ref || !update.ref.startsWith('refs/heads/')) continue;   // only branches carry commits to review
    if (P.ZERO_SHA.test(update.newSha)) continue;                         // a deletion has nothing to check
    // A mirror with no branches yet is a brand-new repo: its first push is a bulk import.
    const isNewRepo = noRefs(repoDir, 'refs/heads/');
    const g = gate(repoDir, update.oldSha, update.newSha, update.ref, { isNewRepo });
    if (!g.ok) {
      rejected = true;
      messages.push(g.text);
    } else {
      const note = isNewRepo ? ' [new repo: bulk import allowed]' : '';
      const gl = (g.gitleaks && g.gitleaks.enabled) ? ` [${g.gitleaks.note}]` : '';
      messages.push(`commit-condom: ${g.result.stats.commits} commit(s) accepted on ${update.ref} (${g.result.stats.files} files, ${g.result.stats.lines} lines).${note}${gl}`);
    }
  }
  for (const m of messages) {
    // Each line becomes `remote:` on the client; git adds that prefix itself, so no prefix here.
    for (const l of m.split('\n')) out(l);
  }
  return rejected ? 1 : 0;
}

// ── hook: pre-push (client side — fast feedback, and it also catches a bypass attempt early) ──
function cmdPrePush(): number {
  const input = readStdin();
  const repoDir = process.cwd();
  let rejected = false;
  const messages: string[] = [];
  for (const line of input.split('\n').map((l) => l.trim()).filter(Boolean)) {
    const parts = line.split(/\s+/);
    const update: PrePushRef = { localRef: parts[0], localSha: parts[1], remoteRef: parts[2], remoteSha: parts[3] };
    const localSha = update.localSha;
    const remoteSha = update.remoteSha;
    const base = (!remoteSha || P.ZERO_SHA.test(remoteSha)) ? null : remoteSha;
    let commits: CommitInfo[];
    try {
      // Both cases compare against the REMOTE, not against local refs: the local branch points
      // at localSha, so `--not --all` would exclude the commits being pushed and the gate would
      // silently pass. `listPushCommits` drops what any remote-tracking ref already has, which
      // also stops a rebased force-push from re-reading main's history.
      commits = base
        ? P.inspectShas(repoDir, P.listPushCommits(repoDir, base, localSha), loadPolicy({ repoDir }).policy)
        : P.inspectShas(repoDir, P.listNewCommits(repoDir, localSha), loadPolicy({ repoDir }).policy);
    } catch (e) {
      // Failing to inspect is NOT the same as passing. Say so loudly, and do not silently
      // treat an error as "no commits to check" — that is how a gate stops gating.
      err(`commit-condom: could not inspect ${localSha.slice(0, 8)} (${errorLine(e)}).`);
      err('  A local hook cannot verify this push; the remote gate still applies.');
      continue;
    }
    const { policy: rawPolicy } = loadPolicy({ repoDir });
    const policy = effectivePolicy(rawPolicy, noRefs(repoDir, 'refs/remotes/'));

    // History that already carries attribution is rewritten before it is sent.
    // A pre-push hook cannot change what git has already decided to send, so the
    // rewrite moves the ref and this push is refused with one instruction: push
    // again. The second attempt sends the cleaned history.
    try {
      // A single scrubRange pass converges for a message trailer, but a range that mixes a
      // trailer with a foreign identity can need one pass per kind: the first pass fixes what
      // its own walk saw, and the commits it rebuilt only become identity-checkable afterwards.
      // That made the hook abort, rewrite, abort again and rewrite again — three pushes for one
      // range, each one "run the same push again". Loop until the range is stable (bounded, so a
      // pathological rewrite cannot spin forever) and move the ref exactly once.
      let current = localSha;
      let changed = false;
      const removed: Array<{ sha: string; line: string }> = [];
      for (let pass = 0; pass < 4; pass++) {
        const scrubbed = S.scrubRange(repoDir, base, current, policy);
        if (!scrubbed.changed) break;
        changed = true;
        removed.push(...scrubbed.removed);
        if (scrubbed.head === current) break;
        current = scrubbed.head;
      }
      if (changed) {
        execFileSync('git', ['-C', repoDir, 'update-ref', update.localRef, current, localSha]);
        for (const item of removed.slice(0, 5)) {
          err(`commit-condom: scrubbed from ${item.sha.slice(0, 8)}: ${item.line}`);
        }
        err('commit-condom: history rewritten locally to remove attribution and foreign identity.');
        err('commit-condom: run the same push again — the cleaned commits will go.');
        rejected = true;
        continue;
      }
    } catch (e) {
      err(`commit-condom: could not scrub ${localSha.slice(0, 8)} (${errorLine(e)}); leaving it to the remote gate.`);
    }
    const result = P.evaluate(commits, policy);
    const gl = SG.scan(repoDir, { base: base || '', head: localSha, policy });
    if (!gl.ok) { result.violations.push(...gl.violations); result.ok = false; }
    if (!result.ok) { rejected = true; messages.push(P.formatRejection(result)); }
  }
  for (const m of messages) for (const l of m.split('\n')) err(l);
  return rejected ? 1 : 0;
}

// ── hook: commit-msg (catches the message at the cheapest possible moment) ──
function cmdCommitMsg(): number {
  const file = argv[1];
  if (!file) { err('cc commit-msg: need the message file path'); return 2; }
  const repoDir = process.cwd();
  const { policy } = loadPolicy({ repoDir });
  const raw = fs.readFileSync(file, 'utf8');
  // Attribution is removed here, at the cheapest possible moment, so it never
  // enters history at all. The remote gate still refuses a trailer that a
  // bypassed hook lets through.
  const scrubbed = S.scrubMessage(raw, (policy.blocked_trailers as string[]) || [], (policy.allowed_trailers as string[]) || []);
  if (scrubbed.removed.length) {
    fs.writeFileSync(file, scrubbed.message, 'utf8');
    err(`commit-condom: removed ${scrubbed.removed.length} attribution line(s) from the message.`);
  }
  const clean = scrubbed.removed.length ? scrubbed.message : raw;
  const subject = clean.split('\n')[0].trim();
  const body = clean.split('\n').slice(1).join('\n').trim();

  if (policy.require_conventional) {
    if (!P.conventionalRegex(policy).test(subject)) {
      err(`commit-condom: "${subject}" is not a conventional commit.`);
      err(`Use "type(scope): what (why)". Allowed types: ${(policy.allowed_types || []).join(', ')}.`);
      return 1;
    }
    if (subject.length > Number(policy.max_subject_length || 0)) {
      err(`commit-condom: subject is ${subject.length} chars (max ${policy.max_subject_length}). Shorten it; put detail in the body.`);
      return 1;
    }
  }

  // Staged-content rules. The proxy enforces these at PUSH time, which means a violating
  // commit is still created and only dies later, once it is in the reflog and the agent has
  // moved on. Evaluating the index here applies the SAME rules one commit earlier, so a commit
  // the gate would reject is never born. A message-only hook leaves the file-count, diff-size
  // and secret rules unenforced locally — the three that actually bite.
  const staged = P.inspectStaged(repoDir, { subject, body }, policy);
  const result = P.evaluate([staged], policy);
  const gl = SG.scan(repoDir, { staged: true, policy });
  if (!gl.ok) { result.violations.push(...gl.violations); result.ok = false; }
  if (!result.ok) {
    err('commit-condom: this commit would be REJECTED ON PUSH — refusing it locally so it is never created.');
    err(P.formatRejection(result).split('\n')
      .filter((l) => !/enforced at the remote/.test(l))
      .join('\n'));
    return 1;
  }
  return 0;
}

function cmdCheck(): number {
  const repoDir = path.resolve(flag('--repo', process.cwd()));
  const range = flag('--range');
  let base: string | boolean | undefined = flag('--base');
  let head: string | boolean | undefined = flag('--head');
  if (range) { const [a, b] = String(range).split('..'); base = a; head = b; }
  if (!head) head = 'HEAD';
  if (!base) {
    try { base = execFileSync('git', ['-C', repoDir, 'rev-parse', `${String(head)}~1`], { encoding: 'utf8' }).trim(); }
    catch { base = '0'.repeat(40); }
  }
  const ref = flag('--ref');
  const g = gate(repoDir, String(base), String(head), typeof ref === 'string' ? ref : '',
    { isNewRepo: noRefs(repoDir, 'refs/remotes/'), useRemoteBase: true });
  out(`policy: ${g.source}`);
  out(`range: ${String(base).slice(0, 8)}..${String(head).slice(0, 8)}  ->  ${g.result.stats.commits} commit(s), ${g.result.stats.files} file(s), ${g.result.stats.lines} line(s)`);
  if (g.ok) { out('PASS — no policy violations.'); return 0; }
  err(g.text);
  return 1;
}

/** Propose a chunking plan: group the changed files into atomic, policy-sized commits. */
function cmdPlan(): number {
  const repoDir = path.resolve(flag('--repo', process.cwd()));
  const { policy } = loadPolicy({ repoDir });
  const maxFiles = Math.max(1, Number(policy.max_files_per_commit || 1));
  let status: string;
  try { status = execFileSync('git', ['-C', repoDir, 'status', '--porcelain'], { encoding: 'utf8' }); }
  catch (e) { err(`cc plan: not a git work tree (${errorLine(e)})`); return 2; }
  const files = status.split('\n').map((l) => l.trim()).filter(Boolean)
    .map((l) => l.replace(/^\S+\s+/, '').replace(/^.* -> /, ''))
    // Never plan the gate's own files: the policy and the ledger are configuration, not the
    // change being described, and an agent staging them would be committing its own rulebook.
    .filter((f) => f && f !== '.condom.json' && !f.startsWith('.condom/') && f !== 'condom.json');
  if (!files.length) { out('Nothing to plan: working tree is clean.'); return 0; }

  // Group by the top-level area (e.g. src/ vs test/ vs docs), then split any group that
  // exceeds the per-commit file cap. That is the split a reviewer would make anyway.
  const groups = new Map<string, string[]>();
  for (const f of files) {
    const key = f.includes('/') ? f.split('/').slice(0, /^(src|test|tests|docs|bin|mcp|hooks)$/.test(f.split('/')[0]) ? 2 : 1).join('/') : f;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(f);
  }
  const plan: Array<{ files: string[]; message: string }> = [];
  for (const [area, group] of groups) {
    for (let i = 0; i < group.length; i += maxFiles) {
      const chunk = group.slice(i, i + maxFiles);
      const type = /test/i.test(area) ? 'test' : /doc|readme/i.test(area) ? 'docs' : 'feat';
      plan.push({ files: chunk, message: `${type}(${area.replace(/[^\w-]/g, '-').toLowerCase()}): <what changed> (<why it was needed>)` });
    }
  }
  out(JSON.stringify({ files: files.length, max_files_per_commit: maxFiles, commits: plan.length, plan }, null, 2));
  return 0;
}

function cmdInstallHooks(): number {
  const repoDir = path.resolve(flag('--repo', process.cwd()));
  const bare = !!flag('--bare');
  // The hooks must keep calling the stable shim at bin/cc.js, exactly as they did when this
  // logic lived there. __dirname is dist/ in the compiled build, so this resolves to the same
  // absolute path the original __filename did.
  const self = path.resolve(__dirname, '..', 'dist', 'cc.js');
  const node = process.execPath;
  const hooksDir = path.join(repoDir, bare ? 'hooks' : '.git/hooks');
  if (!fs.existsSync(repoDir)) { err(`cc install-hooks: no such repo ${repoDir}`); return 2; }
  fs.mkdirSync(hooksDir, { recursive: true });
  const write = (name: string, body: string): string => {
    const p = path.join(hooksDir, name);
    fs.writeFileSync(p, body, { mode: 0o755 });
    return p;
  };
  const written: string[] = [];
  if (bare) {
    written.push(write('pre-receive', `#!/bin/sh\n# commit-condom: the remote-side gate. Runs on the mirror, before refs move.\nexec "${node}" "${self}" pre-receive\n`));
  } else {
    written.push(write('commit-msg', `#!/bin/sh\n# commit-condom: message format at the cheapest moment.\nexec "${node}" "${self}" commit-msg "$1"\n`));
    written.push(write('pre-push', `#!/bin/sh\n# commit-condom: local fast feedback. The remote gate is authoritative.\nexec "${node}" "${self}" pre-push\n`));
  }
  out(JSON.stringify({ installed: written, bare, note: 'The pre-receive hook on the mirror is the authoritative gate; these are its fast local mirror.' }, null, 2));
  return 0;
}

function cmdAudit(): number {
  const repoDir = path.resolve(flag('--repo', process.cwd()));
  const entries = L.readEntries(repoDir);
  const v = L.verify(repoDir);
  if (flag('--json')) { out(JSON.stringify({ verify: v, entries }, null, 2)); return v.ok ? 0 : 1; }
  out(`ledger: ${L.ledgerPath(repoDir)}`);
  out(`entries: ${entries.length}  chain: ${v.ok ? 'INTACT' : `BROKEN at #${String(v.broken_at)} (${v.why})`}`);
  for (const e of entries.slice(-20)) {
    out(`  #${e.seq} ${e.at} ${String(e.sha).slice(0, 8)} ${e.files}f/${e.lines}L  ${e.subject}`);
  }
  return v.ok ? 0 : 1;
}

function cmdPolicy(): number {
  // argv[0] is the command ('policy'); the subcommand starts at argv[1].
  const sub = (argv[1] || '').trim();
  const dataDir = path.resolve(flag('--data', process.env.CC_DATA || path.join(os.homedir(), '.commit-condom')));
  const dir = path.join(dataDir, 'policies');
  const key = (s: string): string => String(s).replace(/^\/+|\/+$/g, '').replace(/\//g, '__').replace(/\.git$/, '');

  if (sub === 'ls' || sub === '') {
    let names: string[] = []; try { names = fs.readdirSync(dir).filter((f) => f.endsWith('.json')); } catch { /* none */ }
    out(`policy registry: ${dir}`);
    if (!names.length) out('  (empty — every repo uses the machine policy, or the built-in defaults)');
    for (const n of names) out(`  ${n.replace(/__/g, '/').replace(/\.json$/, '')}`);
    return 0;
  }
  if (sub === 'set') {
    const repo = argv[2]; const file = argv[3];
    if (!repo || !file) { err('cc policy set <owner/repo> <policy.json> [--data DIR]'); return 2; }
    if (!fs.existsSync(file)) { err(`cc policy set: ${file} does not exist`); return 2; }
    try { JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { err(`cc policy set: ${file} is not valid JSON: ${errorLine(e)}`); return 2; }
    fs.mkdirSync(dir, { recursive: true });
    const dest = path.join(dir, `${key(repo)}.json`);
    fs.copyFileSync(file, dest);
    out(`registered ${repo} -> ${dest}`);
    out('the proxy picks this up on the next push; a pusher cannot edit or delete it with git.');
    return 0;
  }
  if (sub === 'rm') {
    const repo = argv[2];
    if (!repo) { err('cc policy rm <owner/repo> [--data DIR]'); return 2; }
    const dest = path.join(dir, `${key(repo)}.json`);
    if (!fs.existsSync(dest)) { err(`cc policy rm: ${repo} is not registered`); return 2; }
    fs.rmSync(dest); out(`removed ${repo}`); return 0;
  }
  err(`cc policy: unknown subcommand '${sub}' — use ls | set | rm`);
  return 2;
}

/**
 * `cc override` — the deliberate, recorded escape from a SOFT language block.
 *
 * The agent must have seen the refusal first; there is no flag that predates it. This writes
 * <repo>/.commit-condom/rational_<epoch>_<shortsha>_<repo>.json with a 5-30 word reason, which
 * is what the next check reads to allow exactly that commit and language. Hard blocks ignore
 * these files entirely.
 */
function cmdOverride(): number {
  const repoDir = path.resolve(flag('--repo', process.cwd()));
  const sha = String(flag('--sha', '') || '').trim();
  const lang = String(flag('--lang', 'js') || '').trim().toLowerCase();
  const reason = String(flag('--reason', '') || '').trim();
  if (!sha) { err('cc override --sha <commit> --lang <lang> --reason "<5-30 words>" [--repo DIR]'); return 2; }
  const words = reason.split(/\s+/).filter(Boolean).length;
  if (words < 5 || words > 30) {
    err(`cc override: the rationale must be 5-30 words (got ${words}). Say WHY this commit needs ${lang}.`);
    return 2;
  }
  let full = sha;
  try { full = execFileSync('git', ['-C', repoDir, 'rev-parse', sha], { encoding: 'utf8' }).trim(); } catch { /* keep as given */ }
  const short = full.slice(0, 8);
  // Name the record after the repository the gate will look up (the remote), not after
  // whatever this directory happens to be called.
  const repoName = repoNameFor(repoDir);
  const dir = path.join(repoDir, '.commit-condom');
  fs.mkdirSync(dir, { recursive: true });
  const stamp = Math.floor(Date.now() / 1000);
  const file = path.join(dir, `rational_${stamp}_${short}_${repoName}.json`);
  const record = { lang, sha: full, short, repo: repoName, repo_path: repoDir, reason, words, at: new Date().toISOString() };
  fs.writeFileSync(file, JSON.stringify(record, null, 2) + '\n');
  // The gate that actually decides a push runs in the bare mirror, not in this working tree,
  // and a mirror has no .commit-condom of its own. Copy the record into the machine-wide
  // ledger so the acknowledgement reaches the place the refusal came from.
  try {
    const ledger = overrideLedgerDir(repoName);
    fs.mkdirSync(ledger, { recursive: true });
    fs.writeFileSync(path.join(ledger, path.basename(file)), JSON.stringify(record, null, 2) + '\n');
  } catch (e) {
    err(`cc override: warning: could not write the machine-wide ledger (${(e as Error).message}). The mirror gate will not see this override.`);
  }
  out(JSON.stringify({ ok: true, file, sha: full, lang, words }, null, 2));
  out('This override applies to THAT commit and language only. Re-run the push.');
  return 0;
}

function cmdHelp(): number {
  out(`cc — commit-condom

  pre-receive | pre-push | commit-msg      hook entry points (called by the installed hooks)
  check [--base X --head Y] [--range X..Y] [--repo DIR]   evaluate a range
  plan [--repo DIR]                        propose atomic commits for the working tree
  install-hooks --repo DIR [--bare]        install the hooks
  policy ls|set|rm [--data DIR]            the proxy's per-repo policy registry (unescapable)
  override --sha X --lang js --reason "..."  record a 5-30 word rationale for a SOFT language block
  audit [--json]                           show and verify the ledger chain
`);
  return 0;
}

const table: Record<string, () => number> = {
  'pre-receive': cmdPreReceive, 'pre-push': cmdPrePush, 'commit-msg': cmdCommitMsg,
  check: cmdCheck, plan: cmdPlan, 'install-hooks': cmdInstallHooks, policy: cmdPolicy,
  override: cmdOverride,
  audit: cmdAudit, help: cmdHelp,
};
const fn = table[cmd];
const code = fn ? fn() : (err(`cc: unknown command '${cmd}' — run 'cc help'`), 2);
process.exit(code || 0);
