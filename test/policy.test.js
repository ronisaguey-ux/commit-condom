#!/usr/bin/env node
'use strict';
/*
 * Policy-engine tests. Two layers:
 *  - the pure rules, against hand-built commit objects (no repo, so a failure is a rule bug)
 *  - the git reader, against a real temporary repository (so the numstat/message parsing is
 *    proven against real git output, not a guess at its format)
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const P = require('../dist/policy');

let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); console.log('ok   ' + name); pass++; }
  catch (e) { console.log('FAIL ' + name + '\n     ' + String(e.message).split('\n')[0]); fail++; }
};

// Language gates (owner, 2026-12-07): JS is soft-blocked with an override prompt,
// a hard-blocked language has no override, and other languages are untouched.
const jsCommit = (pathName) => [{ short: 'cccccccc', subject: 'feat(x): y',
  files: [{ path: pathName, added: 10, deleted: 0 }], added: 10, deleted: 0, lines: 10 }];

t('a .js file is soft-blocked with the JS message', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: [], soft: ['js'] },
      language_block_messages: { js: 'JavaScript is the worst language' } });
  const v = r.violations.find((x) => x.code === 'LANGUAGE_SOFT_BLOCKED');
  assert.ok(v, 'expected LANGUAGE_SOFT_BLOCKED');
  assert.ok(/JavaScript is the worst language/.test(v.detail));
  assert.ok(/cc override/.test(v.fix) && /--reason/.test(v.fix));
});

t('the soft block lifts for an explicit override', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: [], soft: ['js'] }, language_soft_overrides: ['js'] });
  assert.strictEqual(r.violations.filter((x) => x.code.startsWith('LANGUAGE_')).length, 0);
});

t('a hard-blocked language has no override', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: ['js'], soft: [] }, language_soft_overrides: ['js'] });
  assert.ok(r.violations.some((x) => x.code === 'LANGUAGE_HARD_BLOCKED'));
  assert.strictEqual(r.violations.filter((x) => x.code === 'LANGUAGE_SOFT_BLOCKED').length, 0);
});

t('a soft block names the override command and the rationale', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: [], soft: ['js'] }, language_block_messages: { js: 'JS blocked' } });
  const v = r.violations.find((x) => x.code === 'LANGUAGE_SOFT_BLOCKED');
  assert.ok(/cc override/.test(v.fix), 'fix must name the override command');
  assert.ok(/--reason/.test(v.fix), 'fix must demand a rationale');
});

t('a recorded rationale for THIS commit lifts the soft block', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: [], soft: ['js'] },
      language_overrides: [{ sha: 'cccccccc', lang: 'js', reason: 'one two three four five' }] });
  assert.strictEqual(r.violations.filter((x) => x.code === 'LANGUAGE_SOFT_BLOCKED').length, 0);
});

t('a rationale for a DIFFERENT commit does not lift it', () => {
  const r = P.evaluate(jsCommit('app/thing.js'),
    { language_blocks: { hard: [], soft: ['js'] },
      language_overrides: [{ sha: 'dddddddd', lang: 'js', reason: 'one two three four five' }] });
  assert.ok(r.violations.some((x) => x.code === 'LANGUAGE_SOFT_BLOCKED'));
});

t('TypeScript and Go are not language-gated', () => {
  for (const f of ['src/a.ts', 'cmd/a.go']) {
    const r = P.evaluate(jsCommit(f), { language_blocks: { hard: [], soft: ['js'] } });
    assert.strictEqual(r.violations.filter((x) => x.code.startsWith('LANGUAGE_')).length, 0, f);
  }
});

// Identity rule: only the owner's own name may appear in a published commit.
t('a commit under an allowed identity passes', () => {
  const r = P.evaluate([{ short: 'aaaaaaaa', subject: 'feat(x): y', files: [], added: 0, deleted: 0, lines: 0,
    author: 'Roni Saguey', email: 'ronisaguey-ux@users.noreply.github.com',
    committer: 'Roni Saguey', committer_email: 'ronisaguey-ux@users.noreply.github.com' }],
    { allowed_authors: ['Roni Saguey <ronisaguey-ux@users.noreply.github.com>'] });
  assert.strictEqual(r.violations.length, 0);
});

t('a commit under another name is refused', () => {
  const r = P.evaluate([{ short: 'bbbbbbbb', subject: 'feat(x): y', files: [], added: 0, deleted: 0, lines: 0,
    author: 'Tomer Saguey', email: 'business@rs-systems-web.com',
    committer: 'Tomer Saguey', committer_email: 'business@rs-systems-web.com' }],
    { allowed_authors: ['Roni Saguey <ronisaguey-ux@users.noreply.github.com>'] });
  assert.ok(r.violations.some((v) => v.code === 'IDENTITY_NOT_ALLOWED'));
});

t('an allowed author with a foreign committer is refused', () => {
  const r = P.evaluate([{ short: 'cccccccc', subject: 'feat(x): y', files: [], added: 0, deleted: 0, lines: 0,
    author: 'Roni Saguey', email: 'ronisaguey-ux@users.noreply.github.com',
    committer: 'Tomer Saguey', committer_email: 'business@rs-systems-web.com' }],
    { allowed_authors: ['Roni Saguey <ronisaguey-ux@users.noreply.github.com>'] });
  assert.ok(r.violations.some((v) => v.code === 'IDENTITY_NOT_ALLOWED'));
});

const POLICY = {
  max_diff_lines: 400,
  max_files_per_commit: 2,
  require_conventional: true,
  allowed_types: ['feat', 'fix', 'chore'],
  max_subject_length: 72,
  chunking: { min_commits_for_files: { 3: 2, 5: 3, 10: 5 } },
  block_diff_patterns: ['ghp_[A-Za-z0-9]{20,}'],
};

const commit = (over = {}) => ({
  sha: 'a'.repeat(40), short: 'aaaaaaa1', subject: 'feat(x): do a thing (because)',
  body: '', author: 'a', email: 'a@b', files: [{ path: 'src/a.js', added: 5, deleted: 1 }],
  added: 5, deleted: 1, lines: 6, patch: '', ...over,
});

const codes = (r) => r.violations.map((v) => v.code);

// ── the happy path must produce NOTHING (otherwise everything below is meaningless) ──
t('a compliant single commit passes', () => {
  const r = P.evaluate([commit()], POLICY);
  assert.strictEqual(r.ok, true, JSON.stringify(codes(r)));
  assert.deepStrictEqual(codes(r), []);
  assert.strictEqual(r.stats.files, 1);
});

// ── each rule fires, and only for its own reason ──
t('too many files is rejected', () => {
  const files = ['a', 'b', 'c'].map((n) => ({ path: n, added: 1, deleted: 0 }));
  const r = P.evaluate([commit({ files })], POLICY);
  // TOO_MANY_FILES is the per-commit rule; 3 files in one commit also trips chunking, and
  // both are true, so both are reported.
  assert.ok(codes(r).includes('TOO_MANY_FILES'), JSON.stringify(codes(r)));
  const v = r.violations.find((x) => x.code === 'TOO_MANY_FILES');
  assert.match(v.fix, /git reset --soft/, 'the fix must name the actual recovery');
});

t('an oversized diff is rejected', () => {
  const r = P.evaluate([commit({ files: [{ path: 'a', added: 900, deleted: 0 }], lines: 900 })], POLICY);
  assert.deepStrictEqual(codes(r), ['DIFF_TOO_LARGE']);
});

t('a non-conventional message is rejected', () => {
  const r = P.evaluate([commit({ subject: 'updated stuff' })], POLICY);
  assert.deepStrictEqual(codes(r), ['NOT_CONVENTIONAL']);
});

t('a conventional message with a scope and a ! passes', () => {
  assert.strictEqual(P.evaluate([commit({ subject: 'fix(api)!: drop the v1 route (sunset)' })], POLICY).ok, true);
  assert.strictEqual(P.evaluate([commit({ subject: 'chore: bump deps (CVE)' })], POLICY).ok, true);
});

t('an unknown type is rejected', () => {
  const r = P.evaluate([commit({ subject: 'wibble: something (x)' })], POLICY);
  assert.deepStrictEqual(codes(r), ['NOT_CONVENTIONAL']);
});

t('an over-long subject is rejected', () => {
  const r = P.evaluate([commit({ subject: 'feat(x): ' + 'y'.repeat(80) + ' (why)' })], POLICY);
  assert.deepStrictEqual(codes(r), ['SUBJECT_TOO_LONG']);
});

t('a secret in the diff is rejected', () => {
  const r = P.evaluate([commit({ patch: '+const TOKEN = "ghp_' + 'A'.repeat(30) + '";' })], POLICY);
  assert.deepStrictEqual(codes(r), ['BLOCKED_PATTERN']);
});

t('a secret in the commit subject or body is rejected', () => {
  const inSubj = P.evaluate([commit({ subject: 'fix: leak ghp_' + 'A'.repeat(30) })], POLICY);
  assert.ok(codes(inSubj).includes('BLOCKED_PATTERN'));
  const inBody = P.evaluate([commit({ body: 'details: ghp_' + 'A'.repeat(30) })], POLICY);
  assert.ok(codes(inBody).includes('BLOCKED_PATTERN'));
});

t('default patterns reject fine-grained PAT and dashed API keys', () => {
  const { DEFAULTS } = require('../dist/config');
  const pat = P.evaluate([commit({ patch: '+token = "github_pat_' + 'A'.repeat(35) + '";' })], DEFAULTS);
  assert.ok(codes(pat).includes('BLOCKED_PATTERN'), 'blocks fine-grained github_pat');
  const ant = P.evaluate([commit({ patch: '+key = "sk-ant-api03-' + 'A'.repeat(30) + '";' })], DEFAULTS);
  assert.ok(codes(ant).includes('BLOCKED_PATTERN'), 'blocks dashed API keys');
});

t('chunking: 3 files in 1 commit must be split', () => {
  const files = ['a', 'b', 'c'].map((n) => ({ path: n, added: 1, deleted: 0 }));
  const r = P.evaluate([commit({ files, lines: 3 })], POLICY);
  assert.ok(codes(r).includes('NEEDS_SPLIT'), JSON.stringify(codes(r)));
});

t('chunking: the same 3 files across 2 commits passes', () => {
  const a = commit({ sha: '1'.repeat(40), files: [{ path: 'a', added: 1, deleted: 0 }], lines: 1 });
  const b = commit({ sha: '2'.repeat(40), files: [{ path: 'b', added: 1, deleted: 0 }, { path: 'c', added: 1, deleted: 0 }], lines: 2 });
  assert.strictEqual(P.evaluate([a, b], POLICY).ok, true, JSON.stringify(codes(P.evaluate([a, b], POLICY))));
});

t('there is no session budget: only the per-commit rules apply', () => {
  const { DEFAULTS } = require('../dist/config');
  assert.strictEqual(DEFAULTS.session_budget, undefined);
  const r = P.evaluate([commit()], { ...POLICY, session_budget: { max_commits: 1, max_total_lines: 1 } });
  assert.deepStrictEqual(codes(r), [], 'a legacy session_budget key is ignored');
});

t('NON-VACUITY: the checker reports a violation it is built to catch', () => {
  // If the engine were silently returning ok, every assertion above would pass vacuously.
  const bad = P.evaluate([commit({ subject: 'nope', files: ['a', 'b', 'c'].map((p) => ({ path: p, added: 9, deleted: 9 })), lines: 54 })], POLICY);
  assert.strictEqual(bad.ok, false);
  assert.ok(bad.violations.length >= 2, 'expected several distinct violations');
});

t('formatRejection names the rule and the exit path', () => {
  const r = P.evaluate([commit({ subject: 'nope' })], POLICY);
  const text = P.formatRejection(r);
  assert.match(text, /NOT_CONVENTIONAL/);
  assert.match(text, /--no-verify will not bypass/);
});

t('formatRejection of a passing result is empty', () => {
  assert.strictEqual(P.formatRejection({ ok: true, violations: [], stats: {} }), '');
});

// ── the git reader, against real git ──────────────────────────────────────────────
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-policy-'));
const repo = path.join(TMP, 'r');
fs.mkdirSync(repo, { recursive: true });
// /dev/null is a FILE; git falls back to .git/hooks and the machine-wide install now
// populates those, so a fixture that must create an OVER-CAP commit has to point at an
// empty DIRECTORY or its own commit is refused before the reader is ever exercised.
const g = (args) => execFileSync('git', ['-c', 'core.hooksPath=/tmp/opencode/no-hooks', '-C', repo, ...args], { encoding: 'utf8' });
g(['init', '-q', '-b', 'main']);
g(['config', 'user.email', 'a@b']);
g(['config', 'user.name', 't']);

t('inspectCommits reads real git output (files, lines, message)', () => {
  // A seed commit gives the range a parent — a root commit has none, and `HEAD~1` on it is
  // not a valid revision, which is a property of git rather than of the reader.
  g(['commit', '-q', '--allow-empty', '-m', 'chore: seed (test fixture)']);
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.js'), 'x\n'.repeat(5));
  fs.writeFileSync(path.join(repo, 'src', 'b.js'), 'y\n'.repeat(3));
  g(['add', '.']);
  g(['commit', '-q', '-m', 'feat(core): add two modules (seed)']);
  const head = g(['rev-parse', 'HEAD']).trim();
  // A range with an explicit base reads the commit regardless of refs.
  const commits = P.inspectCommits(repo, `${head}~1`, head, POLICY);
  assert.strictEqual(commits.length, 1);
  assert.strictEqual(commits[0].subject, 'feat(core): add two modules (seed)');
  assert.strictEqual(commits[0].files.length, 2);
  assert.strictEqual(commits[0].files.map((f) => f.path).sort().join(','), 'src/a.js,src/b.js');
  assert.ok(commits[0].lines >= 8, 'added lines should be counted: ' + commits[0].lines);
});

t('listCommits returns a real range oldest-first', () => {
  fs.writeFileSync(path.join(repo, 'src', 'c.js'), 'z\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'fix(core): add c (need it)']);
  const shas = P.listCommits(repo, 'HEAD~1', 'HEAD');
  assert.strictEqual(shas.length, 1);
});

t('a NEW ref lists exactly the commits no other ref has', () => {
  // In a pre-receive hook the new ref does not exist yet, so `--not --all` is what selects
  // the pushed commits. A dangling commit (no ref points at it) reproduces that exactly —
  // whereas a commit already on main correctly yields NOTHING, because the push adds no
  // new content.
  fs.writeFileSync(path.join(repo, 'src', 'new.js'), 'n\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'feat(core): add new (dangling)']);
  const dangling = g(['rev-parse', 'HEAD']).trim();
  g(['reset', '-q', '--hard', 'HEAD~1']);              // drop the ref; the commit stays reachable by sha
  const newRef = P.listCommits(repo, '0'.repeat(40), dangling);
  assert.deepStrictEqual(newRef, [dangling], 'the pushed commit must be listed');

  // and a new ref pointing at an existing commit adds nothing to check
  const onMain = g(['rev-parse', 'HEAD']).trim();
  assert.deepStrictEqual(P.listCommits(repo, '0'.repeat(40), onMain), []);
});

t('a force-push checks what the push adds, not history another ref has', () => {
  // The mirror case that rejected a rebased branch: the old tip it replaces is unrelated, so
  // an `old..new` range spans the whole new history and drags published commits back through
  // the gate. Naming the pushed ref makes the range "nothing another ref already has".
  g(['checkout', '-q', '-b', 'feature', 'main']);
  fs.writeFileSync(path.join(repo, 'src', 'f.js'), 'f\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'feat(core): add f (need it)']);
  const newTip = g(['rev-parse', 'HEAD']).trim();
  const published = g(['rev-parse', 'HEAD~1']).trim();

  // an unrelated history, standing in for the branch being replaced
  g(['checkout', '-q', '--orphan', 'stray']);
  fs.writeFileSync(path.join(repo, 'src', 's.js'), 's\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'feat(core): add s (stray)']);
  const strayTip = g(['rev-parse', 'HEAD']).trim();
  g(['checkout', '-q', 'main']);
  // pre-receive: the ref still holds the OLD tip when the hook runs
  g(['update-ref', 'refs/heads/feature', strayTip]);

  // old..new re-reads history that is not part of the change: the unrelated old tip makes
  // the range span the whole branch, published commits included. That is the bug.
  const plain = P.listCommits(repo, strayTip, newTip);
  assert.ok(plain.includes(published), 'old..new must re-read the published commit to prove the fix');
  assert.ok(plain.length > 1, 'the unrelated old tip must widen the range');
  // naming the pushed ref reduces it to the commit the push actually adds
  assert.deepStrictEqual(P.listCommits(repo, strayTip, newTip, 'refs/heads/feature'), [newTip]);
  // and the same holds for a new ref, where the local branch must not exclude itself
  assert.deepStrictEqual(P.listCommits(repo, '0'.repeat(40), newTip, 'refs/heads/feature'), [newTip]);

  // the client pre-push hook works in a clone: it compares against the REMOTE's refs, so a
  // published commit is dropped there too, and only the pushed commit is checked
  g(['update-ref', 'refs/remotes/origin/main', published]);
  assert.deepStrictEqual(P.listPushCommits(repo, strayTip, newTip), [newTip]);
  g(['update-ref', '-d', 'refs/remotes/origin/main']);   // leave no remote refs for later fixtures
});

t('listNewCommits sees a new-branch push, where listCommits sees nothing', () => {
  // The client pre-push case that used to fail OPEN. The local branch ref points at the pushed
  // commit, so `--not --all` (correct on the server) excludes it and returns EMPTY — the gate
  // then waved the push through. `--not --remotes` is the right base for a push: with no
  // remote-tracking refs it lists the branch history, which is what a first push must check.
  const head = g(['rev-parse', 'HEAD']).trim();
  assert.deepStrictEqual(P.listCommits(repo, '0'.repeat(40), head), [],
    'precondition: the server-style selector returns nothing when the ref already exists locally');
  const pushed = P.listNewCommits(repo, head);
  assert.ok(pushed.length > 0, 'a new-branch push must list commits to check');
  assert.ok(pushed.includes(head), 'the tip being pushed must be inspected');
  assert.ok(pushed.every((s, i) => i === 0 || s !== pushed[i - 1]), 'no duplicates');
});

t('listNewCommits drops what the remote already has', () => {
  // Once a remote-tracking ref exists, only genuinely new commits are checked — so a re-push of
  // an unchanged branch is not re-gated, but a new commit on top of it is.
  const bare = path.join(TMP, 'origin.git');
  execFileSync('git', ['init', '-q', '--bare', bare]);
  g(['remote', 'add', 'origin', bare]);
  g(['push', '-q', 'origin', 'HEAD:refs/heads/main']);
  g(['fetch', '-q', 'origin']);
  const before = g(['rev-parse', 'HEAD']).trim();
  assert.deepStrictEqual(P.listNewCommits(repo, before), [], 'nothing new to check after a push + fetch');

  fs.writeFileSync(path.join(repo, 'src', 'pushed.js'), 'p\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'feat(core): add pushed (new)']);
  const after = g(['rev-parse', 'HEAD']).trim();
  assert.deepStrictEqual(P.listNewCommits(repo, after), [after], 'only the new commit is checked');
  g(['remote', 'remove', 'origin']);
});

t('end to end: a 3-file commit is rejected by the real reader, then a split passes', () => {
  fs.writeFileSync(path.join(repo, 'src', 'd.js'), 'd\n');
  fs.writeFileSync(path.join(repo, 'src', 'e.js'), 'e\n');
  fs.writeFileSync(path.join(repo, 'src', 'f.js'), 'f\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'chore(core): add d e f (test)']);
  const head = g(['rev-parse', 'HEAD']).trim();
  const r = P.evaluate(P.inspectCommits(repo, `${head}~1`, head, POLICY), POLICY);
  assert.ok(!r.ok && codes(r).includes('NEEDS_SPLIT'), JSON.stringify(codes(r)));
});

// ── the pattern compiler must accept the PCRE inline flags the patterns are written with ──
// Regression: JavaScript's RegExp rejects `(?i)`, so the old code skipped EVERY default secret
// pattern and the scan never fired. A gate that checks nothing is worse than no gate.
t('compilePattern accepts (?i) inline-flag patterns', () => {
  const rx = P.compilePattern('(?i)(ghp_[A-Za-z0-9]{20,})');
  assert.ok(rx.test('ghp_' + 'A'.repeat(24)), 'the (?i) pattern must match case-insensitively');
  assert.ok(rx.test('GHP_' + 'a'.repeat(24)), 'and must be case-insensitive');
});

t('the DEFAULT ghp_ pattern actually blocks a leaked token end to end', () => {
  const p = { ...POLICY, block_diff_patterns: ['(?i)(ghp_[A-Za-z0-9]{20,})'] };
  const commits = [{ sha: 'a', short: 'a', subject: 'feat: x (y)', files: [], added: 0, deleted: 0, lines: 0,
    patch: 'diff --git a/x b/x\n+token = ghp_' + 'B'.repeat(30) }];
  const r = P.evaluate(commits, p);
  assert.ok(!r.ok && codes(r).includes('BLOCKED_PATTERN'), JSON.stringify(codes(r)));
});

t('an agent attribution trailer is rejected, and plain prose is not', () => {
  const p = { ...POLICY, blocked_trailers: ['Co-Authored-By: Claude'] };
  const withTrailer = [commit({ body: 'Refactored the gate.\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>' })];
  const r = P.evaluate(withTrailer, p);
  assert.ok(!r.ok && codes(r).includes('FORBIDDEN_TRAILER'), JSON.stringify(codes(r)));

  const disguised = [commit({ body: '  co-authored-by: claude opus <x@y>' })];
  assert.ok(codes(P.evaluate(disguised, p)).includes('FORBIDDEN_TRAILER'), 'case and indent must not hide it');

  const prose = [commit({ body: 'This replaces the co-authored-by handling in the parser.' })];
  assert.ok(!codes(P.evaluate(prose, p)).includes('FORBIDDEN_TRAILER'), 'prose mentioning the phrase is fine');
});

console.log('\n' + (pass + fail) + ' checks, ' + pass + ' passed, ' + fail + ' failed');
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(fail ? 1 : 0);
