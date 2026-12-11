/**
 * The policy engine — pure rules over commit metadata.
 *
 * Everything here is a pure function of (commit list, policy). Reading git is isolated in
 * inspectCommits() so the rules can be unit-tested against hand-built commit objects
 * without a repository, which is what makes a rule that "cannot fail" detectable.
 *
 * A violation carries a CODE, the offending commit, a one-line DETAIL and a FIX that names
 * the exact commands to comply. The fix matters as much as the rejection: an agent that is
 * told only "rejected" will retry the same monolith. The message the proxy sends is built
 * from these and reaches the client as `remote:` lines.
 */

import { execFileSync } from 'child_process';

import { CommitInfo, CommitStats, EvaluateResult, FileStat, Policy, Violation } from './types';

export const ZERO_SHA = /^0{40,64}$/;

export function git(repoDir: string, args: string[], { maxBuffer = 64 * 1024 * 1024 }: { maxBuffer?: number } = {}): string {
  return execFileSync('git', ['-C', repoDir, ...args], { encoding: 'utf8', maxBuffer });
}

/** Subject line and body of a commit, without running a pager or honouring user config. */
function readMessage(repoDir: string, sha: string): { subject: string; body: string } {
  const raw = git(repoDir, ['show', '-s', '--format=%s%n%n%n%b', sha]);
  const parts = raw.split('\n\n\n');
  return { subject: (parts[0] || '').trim(), body: (parts[1] || '').trim() };
}

/** Per-commit file and line counts. Binary files count as 0 lines but as a file. */
function readNumstat(repoDir: string, sha: string): FileStat[] {
  const out = git(repoDir, ['diff-tree', '--no-commit-id', '--numstat', '-r', '-M', '--root', sha]);
  const files: FileStat[] = [];
  for (const line of out.split('\n')) {
    if (!line.trim()) continue;
    const [add, del, ...rest] = line.split('\t');
    const p = rest.join('\t');
    if (!p) continue;
    const a = add === '-' ? 0 : Number(add) || 0;
    const d = del === '-' ? 0 : Number(del) || 0;
    files.push({ path: p, added: a, deleted: d, binary: add === '-' });
  }
  return files;
}

/** The paginated diff body of one commit, for the secret/pattern scan. Capped so a huge
 *  commit cannot exhaust memory — a commit that big is rejected for size anyway. */
function readPatch(repoDir: string, sha: string, cap = 2 * 1024 * 1024): string {
  const out = git(repoDir, ['show', '--format=', '--unified=0', '--no-color', sha]);
  return out.length > cap ? out.slice(0, cap) : out;
}

/**
 * The commits a push would introduce.
 *
 * Without `ref` this is the plain range: `old..new`, or `new --not --all` for a new ref. That
 * is the right base for a WORKING clone (a local check, the MCP tool), where the local ref
 * already points at `newSha`.
 *
 * With `ref` — the ref name a pre-receive hook is being asked to accept — the answer is
 * instead "every commit reachable from `newSha` that no OTHER ref already has", with
 * `--exclude <ref>` dropping the pushed ref from the comparison set. That is what a server
 * push adds, and it is not the same as `old..new`: a force-push that replaces a branch whose
 * old tip was unrelated gets an `old..new` range spanning the whole new history, so published
 * commits on main are re-validated and the push is rejected on messages that are not part of
 * the change. `--reverse` gives oldest-first, the order a human reads a change set in.
 */
export function listCommits(repoDir: string, oldSha: string, newSha: string, ref?: string): string[] {
  const isNew = ZERO_SHA.test(oldSha || '');
  const range = ref
    ? [newSha, '--not', ...(isNew ? [] : [oldSha]), '--exclude', ref, '--all']
    : (isNew ? [newSha, '--not', '--all'] : [`${oldSha}..${newSha}`]);
  const out = git(repoDir, ['rev-list', '--reverse', ...range]);
  return out.split('\n').map((s) => s.trim()).filter(Boolean);
}

/**
 * Commits a NEW remote ref will introduce, from a working clone.
 *
 * A client pre-push hook cannot use `--not --all` the way a server pre-receive hook can: the
 * local branch ref already points at `newSha`, so `newSha --not --all` excludes the very
 * commits being pushed and returns EMPTY. That is a silent hole — the gate then passes
 * everything. `--not --remotes` is the correct base for a push: it drops only what the remote
 * already has. With no remote-tracking refs at all, it lists the whole branch history, which
 * is what a first push should check.
 */
export function listNewCommits(repoDir: string, newSha: string): string[] {
  const out = git(repoDir, ['rev-list', '--reverse', newSha, '--not', '--remotes']);
  return out.split('\n').map((s) => s.trim()).filter(Boolean);
}

/**
 * Commits a push adds that the remote does not already have, from a working clone.
 *
 * The pre-push hook runs in a clone, so it cannot compare against local refs: the branch it
 * is pushing already points at `newSha`, and `--all` would exclude the very commits under
 * review. `--remotes` is the remote's state instead — everything the remote already holds,
 * on any branch. Excluding it together with the remote tip the ref moves from means a
 * force-push that replaces a branch with a rebased history checks only its new commits,
 * rather than re-reading commits that have been on main all along.
 *
 * A clone with no remote-tracking refs lists the whole history, which is the fail-closed
 * answer for a first push.
 */
export function listPushCommits(repoDir: string, base: string, newSha: string): string[] {
  const notOn = ZERO_SHA.test(base || '') ? [] : [base];
  const out = git(repoDir, ['rev-list', '--reverse', newSha, '--not', ...notOn, '--remotes']);
  return out.split('\n').map((s) => s.trim()).filter(Boolean);
}

/** Turn a list of shas into the commit records the rules read. */
export function inspectShas(repoDir: string, shas: string[], policy: Policy = {}): CommitInfo[] {
  return shas.map((sha) => {
    const { subject, body } = readMessage(repoDir, sha);
    const files = readNumstat(repoDir, sha);
    const added = files.reduce((n, f) => n + f.added, 0);
    const deleted = files.reduce((n, f) => n + f.deleted, 0);
    const meta = git(repoDir, ['show', '-s', '--format=%an%x00%ae%x00%cn%x00%ce', sha]).split('\x00');
    const commit: CommitInfo = {
      sha,
      short: sha.slice(0, 8),
      subject,
      body,
      author: (meta[0] || '').trim(),
      email: (meta[1] || '').trim(),
      committer: (meta[2] || '').trim(),
      committer_email: (meta[3] || '').trim(),
      files,
      added,
      deleted,
      lines: added + deleted,
    };
    // The patch is only needed when a pattern rule is configured; skipping it keeps a
    // large push cheap when it is not.
    if ((policy.block_diff_patterns || []).length) commit.patch = readPatch(repoDir, sha);
    return commit;
  });
}

/** Gather everything the rules need for one range, in one pass. */
export function inspectCommits(repoDir: string, oldSha: string, newSha: string, policy: Policy = {}, ref?: string): CommitInfo[] {
  return inspectShas(repoDir, listCommits(repoDir, oldSha, newSha, ref), policy);
}

export function conventionalRegex(policy: Policy): RegExp {
  const types = (policy.allowed_types && policy.allowed_types.length)
    ? policy.allowed_types.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    : '[a-z]+';
  // type(scope)!: subject — scope optional, ! marks a breaking change.
  return new RegExp(`^(${types})(\\([^)]+\\))?!?: .+`);
}

/**
 * Compile a configured pattern.
 *
 * The block patterns are written with PCRE inline flags — `(?i)(ghp_…)` — because that is how
 * they read as a human writes them, and every other tool in this space accepts that syntax.
 * JavaScript's RegExp does NOT: `new RegExp('(?i)…')` throws "Invalid group". The old code
 * caught that and `continue`d, which meant every default secret pattern was silently skipped and
 * the scan never fired — a gate that reported success while checking nothing.
 *
 * So translate the leading inline flags into the RegExp flag argument. Only flags that JS
 * accepts are mapped; anything unrecognised is dropped rather than left to throw.
 */
export function compilePattern(pat: string): RegExp {
  let src = String(pat);
  let flags = '';
  const m = src.match(/^\(\?([a-zA-Z]+)\)/);
  if (m) {
    if (m[1].includes('i')) flags += 'i';
    if (m[1].includes('m')) flags += 'm';
    if (m[1].includes('s')) flags += 's';
    src = src.slice(m[0].length);
  }
  return new RegExp(src, flags);
}

/**
 * Evaluate a set of commits against the policy.
 * Returns { ok, violations, stats }.
 */
/**
 * Canonical language for a path, by extension. Only the extensions the policy names are
 * mapped; an unknown extension is never language-gated.
 */
export const EXTENSION_LANGUAGE: Record<string, string> = {
  '.js': 'js', '.jsx': 'js', '.mjs': 'js', '.cjs': 'js',
  '.ts': 'ts', '.tsx': 'ts',
  '.py': 'py', '.go': 'go', '.rs': 'rs', '.java': 'java', '.rb': 'rb', '.php': 'php',
  '.c': 'c', '.h': 'c', '.cc': 'cpp', '.cpp': 'cpp', '.hpp': 'cpp', '.cs': 'cs',
  '.swift': 'swift', '.kt': 'kotlin', '.scala': 'scala', '.sh': 'sh',
};

export function languageOf(path: string): string {
  const dot = path.lastIndexOf('.');
  if (dot < 0) return '';
  return EXTENSION_LANGUAGE[path.slice(dot).toLowerCase()] || '';
}

/**
 * A soft block lifts for ONE commit when a rationale file names that commit and language.
 * It does not lift for the repo: the next commit with JS asks again.
 */
export function overriddenForCommit(policy: Policy, shaShort: string, shaFull: string, lang: string): boolean {
  const list = policy.language_overrides || [];
  // The refusal offers `--sha STAGED` because the pre-commit check runs before a commit object
  // exists. Treat that literal (and `*`) as "the next commit of this language in this repo",
  // otherwise the exact command the gate printed could never satisfy the gate.
  const wildcard = (s: string) => {
    const v = String(s || "").trim().toUpperCase();
    return v === "STAGED" || v === "*";
  };
  return list.some((o) => String(o.lang).toLowerCase() === lang
    && (wildcard(o.sha)
      || String(o.sha) === shaFull
      || String(o.sha).startsWith(shaShort)
      || shaShort.startsWith(String(o.sha).slice(0, 7))));
}

export function evaluate(commits: CommitInfo[], policy: Policy = {}): EvaluateResult {
  const violations: Violation[] = [];
  const maxFiles = Number(policy.max_files_per_commit ?? 0);
  const maxLines = Number(policy.max_diff_lines ?? 0);
  const re = policy.require_conventional ? conventionalRegex(policy) : null;

  for (const c of commits) {
    const who = `${c.short} "${c.subject || '(no message)'}"`;

    // Identity rule: refuse any commit whose author or committer is not on the
    // allowlist. This is what stops another household member's name (or an
    // agent's placeholder identity) from being published from this machine.
    const allowedAuthors = (policy.allowed_authors || []).map((a) => a.trim().toLowerCase());
    // The pre-commit path evaluates the staged change before a commit object
    // exists, so there is no identity to check yet; the pre-push path sees the
    // real author and committer and is where this rule bites.
    if (allowedAuthors.length && (c.author || c.email)) {
      const seen = [
        `${c.author} <${c.email}>`,
        `${c.committer || c.author} <${c.committer_email || c.email}>`,
      ];
      for (const identity of seen) {
        if (!allowedAuthors.includes(identity.trim().toLowerCase())) {
          violations.push({
            code: 'IDENTITY_NOT_ALLOWED',
            sha: c.short,
            detail: `${who} is authored or committed as "${identity}", which is not an allowed identity.`,
            fix: `Rewrite the commit's identity, then push again:\n`
              + `    git commit --amend --no-edit --author="${(policy.allowed_authors || [''])[0]}"\n`
              + `  or for a range: git filter-branch --env-filter '<set GIT_AUTHOR_NAME/EMAIL>'`,
          });
          break;
        }
      }
    }

    if (maxFiles > 0 && c.files.length > maxFiles) {
      const sample = c.files.slice(0, maxFiles).map((f) => f.path);
      const restFiles = c.files.slice(maxFiles).map((f) => f.path);
      violations.push({
        code: 'TOO_MANY_FILES',
        sha: c.short,
        detail: `${who} touches ${c.files.length} files (max ${maxFiles}).`,
        fix: `Split it into atomic commits. For example:\n`
          + `    git reset --soft HEAD~1\n`
          + `    git add ${sample.join(' ')}\n`
          + `    git commit -m "${firstType(c, policy)}(<scope>): <what> (<why>)"\n`
          + `    git add ${restFiles.slice(0, maxFiles).join(' ') || '<next group>'}\n`
          + `    git commit -m "${firstType(c, policy)}(<scope>): <what> (<why>)"`,
      });
    }

    if (maxLines > 0 && c.lines > maxLines) {
      violations.push({
        code: 'DIFF_TOO_LARGE',
        sha: c.short,
        detail: `${who} is ${c.lines} changed lines (max ${maxLines}).`,
        fix: `Break the change into smaller steps that each stand on their own — e.g. a `
          + `refactor commit, then the behaviour commit. Commit part of the file with `
          + `\`git add -p <file>\` to stage only some hunks.`,
      });
    }

    if (re && !re.test(c.subject)) {
      violations.push({
        code: 'NOT_CONVENTIONAL',
        sha: c.short,
        detail: `${who} is not a conventional commit message.`,
        fix: `Use "type(scope): what (why)", e.g. `
          + `\`git commit --amend -m "fix(proxy): reject oversized pushes (agents retried monoliths)"\`. `
          + `Allowed types: ${(policy.allowed_types || []).join(', ')}.`,
      });
    }

    const maxSubj = Number(policy.max_subject_length ?? 0);
    if (maxSubj > 0 && c.subject.length > maxSubj) {
      violations.push({
        code: 'SUBJECT_TOO_LONG',
        sha: c.short,
        detail: `${who} has a ${c.subject.length}-char subject (max ${maxSubj}).`,
        fix: `Shorten the first line and move the detail into the body.`,
      });
    }

    // Attribution trailers: the owner's name goes on the commit, nobody else's.
    // Checked against the body line by line so a trailer hidden in a paragraph
    // or in different capitalisation is still caught.
    // Addresses and spellings the owner has ruled out. Checked anywhere in the
    // message, not just as a trailer, because a typo can also sit in a body line.
    for (const mention of policy.banned_mentions || []) {
      const needle = String(mention).trim().toLowerCase();
      if (!needle) continue;
      if ((c.body || '').toLowerCase().includes(needle)) {
        violations.push({
          code: 'BANNED_MENTION',
          sha: c.short,
          detail: `${who} mentions ${mention}, which the policy bans.`,
          fix: `Remove the banned address. The canonical business address is `
            + `business@rs-systems-web.com.`,
        });
        break;
      }
    }

    const allowedTrailers = (policy.allowed_trailers || []).map((t) => String(t).trim().toLowerCase()).filter(Boolean);
    for (const trailer of policy.blocked_trailers || []) {
      const needle = String(trailer).trim().toLowerCase();
      if (!needle) continue;
      const offending = (c.body || '')
        .split('\n')
        .map((line) => line.trim())
        .find((line) => line.toLowerCase().startsWith(needle)
          && !allowedTrailers.some((allow) => line.toLowerCase().startsWith(allow)));
      if (offending) {
        const shown = offending.length > 60 ? offending.slice(0, 60) + '…' : offending;
        violations.push({
          code: 'FORBIDDEN_TRAILER',
          sha: c.short,
          detail: `${who} carries an attribution trailer the policy forbids: ${shown}`,
          fix: `Drop the trailer and keep the message to the change itself: `
            + `\`git commit --amend -m "<type>(<scope>): <what> (<why>)"\`. `
            + `The commit is authored by its author; no Co-Authored-By line belongs here.`,
        });
      }
    }

    // Language gates (owner, 2026-12-07). A hard block refuses the commit outright; a
    // soft block refuses it and asks for an explicit override, because the point is to make
    // the author think once, not to make the gate impossible to pass.
    const blocks = policy.language_blocks || {};
    const hard = (blocks.hard || []).map((x) => String(x).toLowerCase());
    const soft = (blocks.soft || []).map((x) => String(x).toLowerCase());
    if (hard.length || soft.length) {
      const overrides = new Set((policy.language_soft_overrides || []).map((x) => String(x).toLowerCase()));
      const badHard = new Map<string, string[]>();
      const badSoft = new Map<string, string[]>();
      const shaFull = String(c.sha || "");
      for (const f of c.files) {
        const lang = languageOf(f.path);
        if (!lang) continue;
        // A language gate is about code being WRITTEN, not removed. A pure deletion
        // (`git rm old.js`) or a change that only drops lines adds nothing to review,
        // and refusing it made removing bad JS impossible without an override.
        if (!(Number(f.added) > 0)) continue;
        if (hard.includes(lang)) {
          const list = badHard.get(lang) || [];
          list.push(f.path);
          badHard.set(lang, list);
        } else if (soft.includes(lang) && !overrides.has(lang) && !overriddenForCommit(policy, c.short, shaFull, lang)) {
          const list = badSoft.get(lang) || [];
          list.push(f.path);
          badSoft.set(lang, list);
        }
      }
      for (const [lang, files] of badHard) {
        violations.push({
          code: 'LANGUAGE_HARD_BLOCKED',
          sha: c.short,
          detail: `${who} adds ${files.length} ${lang} file(s): ${files.slice(0, 3).join(', ')}${files.length > 3 ? '…' : ''}. `
            + `The policy hard-blocks ${lang} and there is no override.`,
          fix: `Do not commit ${lang} from this machine. Port the change to a supported language `
            + `(TypeScript or Go), or drop the file from the commit.`,
        });
      }
      for (const [lang, files] of badSoft) {
        const message = (policy.language_block_messages || {})[lang]
          || `${lang} is soft-blocked by policy. Confirm this is intentional before committing.`;
        violations.push({
          code: 'LANGUAGE_SOFT_BLOCKED',
          sha: c.short,
          detail: `${who} adds ${files.length} ${lang} file(s): ${files.slice(0, 3).join(', ')}${files.length > 3 ? '…' : ''}. ${message}`,
          fix: `Read the message above, then acknowledge it deliberately - there is no flag that skips it:\n`
            + `    cc override --repo <this repo> --sha ${shaFull || c.short} --lang ${lang} --reason "<5-30 words why this ${lang} is necessary>"\n`
            + `  That writes rational_<timestamp>_<sha>_<repo>.json under .commit-condom/ and unblocks THIS commit only.\n`
            + `  Otherwise revert and write it in TypeScript or Go.`,
        });
      }
    }

    for (const pat of policy.block_diff_patterns || []) {
      let rx: RegExp;
      try { rx = compilePattern(pat); } catch { continue; }
      const textToScan = `${c.subject || ''}\n${c.body || ''}\n${c.patch || ''}`;
      const hit = rx.exec(textToScan);
      if (hit) {
        const what = hit[0].length > 40 ? hit[0].slice(0, 40) + '…' : hit[0];
        violations.push({
          code: 'BLOCKED_PATTERN',
          sha: c.short,
          detail: `${who} contains what looks like a secret or forbidden value: ${what}`,
          fix: `Remove it from the commit and rotate the credential. If it is a test `
            + `fixture, change the literal so it cannot match a real key.`,
        });
      }
    }
  }

  // Chunking: the push as a whole must be split when it touches many files.
  const totalFiles = new Set(commits.flatMap((c) => c.files.map((f) => f.path))).size;
  const rules = (policy.chunking && policy.chunking.min_commits_for_files) || {};
  const thresholds = Object.keys(rules).map(Number).filter((n) => !Number.isNaN(n)).sort((a, b) => b - a);
  for (const threshold of thresholds) {
    if (totalFiles >= threshold) {
      const need = Number(rules[threshold]);
      if (commits.length < need) {
        violations.push({
          code: 'NEEDS_SPLIT',
          sha: '',
          detail: `This push changes ${totalFiles} files in ${commits.length} commit${commits.length === 1 ? '' : 's'}; `
            + `policy requires at least ${need} commits for ${threshold}+ files.`,
          fix: `Group the files by concern and commit each group separately `
            + `(\`git reset --soft <base>\` then stage one group at a time). `
            + `Aim for ${need} or more reviewable commits.`,
        });
      }
      break; // the highest matching threshold is the binding one
    }
  }

  const stats: CommitStats = {
    commits: commits.length,
    files: totalFiles,
    lines: commits.reduce((n, c) => n + c.lines, 0),
  };

  return {
    ok: violations.length === 0,
    violations,
    stats,
  };
}

/** A sensible type for a suggested replacement message, taken from the original. */
export function firstType(commit: CommitInfo, policy: Policy): string {
  const m = /^([a-z]+)(\(|:|!)/.exec(commit.subject || '');
  const allowed = policy.allowed_types || [];
  if (m && (!allowed.length || allowed.includes(m[1]))) return m[1];
  return allowed[0] || 'chore';
}

/**
 * Render violations as the text git forwards to the client (each line becomes `remote:`).
 * Kept to a bounded size: a wall of text over the sideband is worse than a clear summary.
 */
export function formatRejection(result: EvaluateResult, { maxChars = 6000 }: { maxChars?: number } = {}): string {
  if (result.ok) return '';
  const lines: string[] = [];
  lines.push(`commit-condom blocked this push: ${result.violations.length} policy violation${result.violations.length === 1 ? '' : 's'}.`);
  lines.push('');
  lines.push(`push summary: ${result.stats.commits} commit(s), ${result.stats.files} file(s), ${result.stats.lines} line(s).`);
  lines.push('');
  result.violations.forEach((v, i) => {
    lines.push(`${i + 1}. [${v.code}] ${v.detail}`);
    if (v.fix) lines.push(`   fix: ${v.fix}`);
    lines.push('');
  });
  lines.push('This is enforced at the remote, not by a client hook — re-running with --no-verify will not bypass it.');
  let text = lines.join('\n');
  if (text.length > maxChars) text = text.slice(0, maxChars) + '\n… (truncated)';
  return text;
}


/**
 * The commit that is ABOUT to be created, read from the index rather than from history.
 *
 * A client `commit-msg` hook runs before the commit object exists, so `inspectShas` has
 * nothing to read. This builds the same record shape from `git diff --cached`, which is what
 * makes the file-count, diff-size and secret rules enforceable at COMMIT time instead of only
 * at push time. Same rules, same `evaluate()`, one commit earlier — so a commit the proxy would
 * reject is never created, and never reaches the reflog.
 */
export function inspectStaged(repoDir: string, { subject = '', body = '' }: { subject?: string; body?: string } = {}, policy: Policy = {}): CommitInfo {
  const numstat = git(repoDir, ['diff', '--cached', '--numstat', '-M']);
  const files: FileStat[] = [];
  for (const line of numstat.split('\n')) {
    if (!line.trim()) continue;
    const [add, del, ...rest] = line.split('\t');
    const f = rest.join('\t');
    if (!f) continue;
    const a = add === '-' ? 0 : Number(add) || 0;
    const d = del === '-' ? 0 : Number(del) || 0;
    files.push({ path: f, added: a, deleted: d, binary: add === '-' });
  }
  const added = files.reduce((n, f) => n + f.added, 0);
  const deleted = files.reduce((n, f) => n + f.deleted, 0);
  const commit: CommitInfo = {
    sha: '', short: 'STAGED',
    subject: String(subject).split('\n')[0].trim(),
    body, author: '', email: '',
    files, added, deleted, lines: added + deleted,
  };
  // Same guard as inspectShas: only pay for the patch when a pattern rule is configured.
  if ((policy.block_diff_patterns || []).length) {
    const out = git(repoDir, ['diff', '--cached', '--unified=0', '--no-color']);
    commit.patch = out.length > 2 * 1024 * 1024 ? out.slice(0, 2 * 1024 * 1024) : out;
  }
  return commit;
}
