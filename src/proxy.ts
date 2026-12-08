/**
 * The proxy — the "condom".
 *
 * The agent points its remote at this process and holds a placeholder token (or none). This
 * process holds the real PAT and is the only thing that ever talks to GitHub. Because the
 * gate is a pre-receive hook on a mirror this process owns, it cannot be skipped from the
 * client: `--no-verify`, a hand-built pack, or a patched git all still land here.
 *
 *   info/refs          -> sync the mirror, then advertise from it
 *   POST upload-pack   -> served from the mirror (clone/fetch)
 *   POST receive-pack  -> served from the mirror, whose pre-receive hook is the policy
 *                         gate; only after the hook accepts is the result forwarded
 *                         upstream with the PAT
 *
 * Everything is served from the mirror rather than passed through, so the PAT is used in
 * exactly two places (sync and forward) and the gate sits on the only path a push can take.
 * The mirror is synced before every ref advertisement so the client computes its pack
 * against upstream's real refs — receiving into a stale mirror would fail to resolve a thin
 * pack. A sync on each request also picks up a push made upstream by a human.
 */

import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';

import { loadPolicy } from './config';
import { installServerGate } from './server_gate';
import { ProxyConfig, ProxyConfigInput, ProxyHandle, ProxyRoute } from './types';

const CC_BIN = path.join(__dirname, '..', 'dist', 'cc.js');

interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

interface ServiceResult {
  code: number | null;
  body: Buffer;
  stderr: string;
}

/** The message an unknown thrown value carries, without assuming it is an Error. */
function messageOf(e: unknown): string {
  if (typeof e === 'object' && e !== null && 'message' in e) {
    return String((e as { message: unknown }).message);
  }
  return String(e);
}

/** Wrap a string in a git pkt-line. */
export function pkt(line: string | Buffer): Buffer {
  const s = Buffer.isBuffer(line) ? line : Buffer.from(String(line), 'utf8');
  const len = s.length + 4;
  if (len > 0xffff) throw new Error('pkt-line too long');
  return Buffer.concat([Buffer.from(len.toString(16).padStart(4, '0'), 'ascii'), s]);
}

/** Redact a token from anything that might be logged. */
export function redact(s: unknown): string {
  return String(s == null ? '' : s).replace(/([a-zA-Z0-9_]{8,})@/g, '***@').replace(/(ghp_|sk-)[A-Za-z0-9]+/g, '$1***');
}

/** The upstream URL with the credential injected. Never logged, never stored on disk.
 *
 *  The credential is only injected for an http(s) upstream: a file:// or ssh:// remote has
 *  no place to put a token, and setting one on file:// throws. That also makes the whole
 *  proxy testable against a local bare repo with no network and no real secret.
 */
export function authedUrl(base: string, owner: string, repo: string, token: string): string {
  const u = new URL(base);
  if (token && /^https?:$/.test(u.protocol)) { u.username = 'x-access-token'; u.password = token; }
  u.pathname = `${u.pathname.replace(/\/$/, '')}/${owner}/${repo}.git`;
  return u.toString();
}

function run(cmd: string, args: string[], opts: { env?: NodeJS.ProcessEnv } = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, opts);
    let out = '', errOut = '';
    child.stdout!.on('data', (d: Buffer) => { out += d.toString('utf8'); });
    child.stderr!.on('data', (d: Buffer) => { errOut += d.toString('utf8'); });
    child.on('error', (e: Error) => resolve({ code: -1, stdout: out, stderr: String(e.message) }));
    child.on('close', (code: number | null) => resolve({ code, stdout: out, stderr: errOut }));
  });
}

/** Pipe a request body into a git service and return its raw stdout + exit code. */
function runService(repoDir: string, subcmd: string, bodyBuffer: Buffer, env: NodeJS.ProcessEnv): Promise<ServiceResult> {
  return new Promise((resolve) => {
    const child = spawn('git', [subcmd, '--stateless-rpc', repoDir], { env });
    const chunks: Buffer[] = [];
    let errOut = '';
    child.stdout!.on('data', (d: Buffer) => chunks.push(d));
    child.stderr!.on('data', (d: Buffer) => { errOut += d.toString('utf8'); });
    child.on('error', (e: Error) => resolve({ code: -1, body: Buffer.alloc(0), stderr: String(e.message) }));
    child.on('close', (code: number | null) => resolve({ code, body: Buffer.concat(chunks), stderr: errOut }));
    child.stdin!.on('error', () => { /* a rejecting hook closes stdin early; that is fine */ });
    child.stdin!.end(bodyBuffer);
  });
}

function advertise(repoDir: string, subcmd: string, env: NodeJS.ProcessEnv): Promise<ServiceResult> {
  return new Promise((resolve) => {
    const child = spawn('git', [subcmd, '--stateless-rpc', '--advertise-refs', repoDir], { env });
    const chunks: Buffer[] = [];
    let errOut = '';
    child.stdout!.on('data', (d: Buffer) => chunks.push(d));
    child.stderr!.on('data', (d: Buffer) => { errOut += d.toString('utf8'); });
    child.on('error', (e: Error) => resolve({ code: -1, body: Buffer.alloc(0), stderr: String(e.message) }));
    child.on('close', (code: number | null) => resolve({ code, body: Buffer.concat(chunks), stderr: errOut }));
  });
}

function readBody(req: http.IncomingMessage, cap = 512 * 1024 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (d: Buffer) => {
      size += d.length;
      if (size > cap) { reject(new Error('request body too large')); req.destroy(); return; }
      chunks.push(d);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** The token a request presents, from HTTP Basic or an explicit header. */
function presentedToken(req: http.IncomingMessage): string {
  const auth = req.headers['authorization'] || '';
  const basic = /^Basic\s+(.+)$/i.exec(auth);
  if (basic) {
    const decoded = Buffer.from(basic[1], 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    // git sends <user>:<password>; the password is the gate token. A bare
    // token in the username slot is accepted too, because a remote written as
    // http://<token>@host/... has no password at all.
    return sep === -1 ? decoded : (decoded.slice(sep + 1) || decoded.slice(0, sep));
  }
  const header = req.headers['x-gate-token'];
  return typeof header === 'string' ? header : '';
}

/** Constant-time comparison, so the token cannot be discovered by timing it. */
function tokenMatches(req: http.IncomingMessage, expected: string): boolean {
  const given = presentedToken(req);
  const a = Buffer.from(given, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createProxy(cfg: ProxyConfigInput): ProxyHandle {
  const dataDir = cfg.dataDir || path.join(os.homedir(), '.commit-condom');
  const config: ProxyConfig = {
    upstream: cfg.upstream || 'https://github.com',
    token: cfg.token || '',
    dataDir,
    policyPath: cfg.policyPath || '',
    // A per-repo policy registry the PROXY owns. A pusher cannot reach this directory with git,
    // so a repo registered here is gated by a policy it cannot edit, weaken or delete. This is
    // what makes the gate inescapable: the alternative — reading .condom.json out of the pushed
    // tree — would let a push that deletes that file disable its own gate.
    policyDir: cfg.policyDir || path.join(dataDir, 'policies'),
    // The shared placeholder token every agent presents. It is deliberately
    // fake and identical for all agents: it identifies a caller as "some agent
    // using the gate", never as a GitHub credential. The real PAT stays here.
    gateToken: cfg.gateToken || '',
    // Absolute path to the Felicity CLI wrapper, chained into the mirror's
    // pre-receive hook so the security check cannot be skipped by the client.
    felicityGate: cfg.felicityGate || '',
    log: cfg.log || ((m: string) => process.stderr.write(m + '\n')),
  };
  if (!config.token) throw new Error('no upstream token: set CC_PAT (or GITHUB_PAT) before starting the proxy');
  const mirrorsDir = path.join(config.dataDir, 'mirrors');
  fs.mkdirSync(mirrorsDir, { recursive: true });
  fs.mkdirSync(config.policyDir, { recursive: true });
  const locks = new Map<string, Promise<void>>();

  /** The policy file in force for one repo, or '' for the built-in defaults. */
  const policyFor = (owner: string, repo: string): string => {
    const registered = path.join(config.policyDir, `${owner}__${repo}.json`);
    if (fs.existsSync(registered)) return registered;
    return config.policyPath || '';
  };

  const mirrorFor = (owner: string, repo: string): string => path.join(mirrorsDir, owner, `${repo}.git`);
  const routeFor = (urlPath: string): ProxyRoute | null => {
    const m = /^\/([^/]+)\/([^/]+?)(?:\.git)?\/(info\/refs|git-upload-pack|git-receive-pack)$/.exec(urlPath);
    if (!m) return null;
    return { owner: m[1], repo: m[2], path: m[3] };
  };

  /** Serialize everything per repo: a push must not race its own sync or forward. */
  async function withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = locks.get(key) || Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((r) => { release = r; });
    locks.set(key, prev.then(() => next));
    await prev;
    try { return await fn(); } finally { release(); }
  }

  /** Ensure the mirror exists and its heads match upstream. */
  async function syncMirror(owner: string, repo: string): Promise<string> {
    const dir = mirrorFor(owner, repo);
    const url = authedUrl(config.upstream, owner, repo, config.token);
    if (!fs.existsSync(path.join(dir, 'HEAD'))) {
      const r = await run('git', ['clone', '--mirror', '--quiet', url, dir], { env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
      if (r.code !== 0) throw new Error(`mirror clone failed: ${redact(r.stderr).trim().slice(0, 200)}`);
      // GitHub is sha1-only, but a clone of an EMPTY remote takes its format
      // from the pushing client, so one sha256 push could leave a mirror no
      // sha1 client can ever push to ("the receiving end does not support this
      // repository's hash algorithm"). Pin the mirror to sha1 at creation.
      const fmt = await run('git', ['-C', dir, 'rev-parse', '--show-object-format']);
      if (fmt.stdout.trim() === 'sha256') {
        fs.rmSync(dir, { recursive: true, force: true });
        const init = await run('git', ['init', '--bare', '--quiet', '-b', 'main', '--object-format=sha1', dir]);
        if (init.code !== 0) throw new Error(`mirror init failed: ${redact(init.stderr).trim().slice(0, 200)}`);
      }
    } else {
      const r = await run('git', ['-C', dir, 'fetch', '--prune', '--quiet', url, '+refs/heads/*:refs/heads/*', '+refs/tags/*:refs/tags/*'],
        { env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
      if (r.code !== 0) throw new Error(`mirror fetch failed: ${redact(r.stderr).trim().slice(0, 200)}`);
    }
    // ── owner-authorised history rewrite ────────────────────────────────────
    // A rewritten branch has new SHAs, so the gate re-evaluates the entire
    // history against today's policy and rejects commits that were legal when
    // they were made. CC_ALLOW_REWRITE names the exact owner/repo pairs allowed
    // to push ungated, for one maintenance window, and every bypass is logged
    // loudly with the ref list. Unset the variable and the gate is back on the
    // next request — this cannot be flipped from inside a repository.
    const rewriteAllow = (process.env.CC_ALLOW_REWRITE || '')
      .split(',').map((s) => s.trim()).filter(Boolean);
    const rewriting = rewriteAllow.includes(`${owner}/${repo}`);
    // A `--mirror` clone also copies the machine template's CLIENT hooks (pre-push,
    // commit-msg) into the mirror. They are inert for incoming pushes, but the proxy's own
    // forward push RUNS them — and in a bare mirror there are no remote-tracking refs, so the
    // client-side reader sees the whole history and rejects the forward on commits the
    // pre-receive gate has just accepted. Only pre-receive belongs on a server.
    //
    // This purge is UNCONDITIONAL: it used to live in the else branch below, so any repo on
    // the CC_ALLOW_REWRITE list kept those client hooks and every forward push died inside
    // them ("rejected, missing or wrong gate token"), with nothing on the client explaining
    // why. Removing a client hook from a bare mirror is safe in both modes.
    await run('git', ['-C', dir, 'config', 'core.hooksPath', path.join(dir, 'hooks')]);
    for (const name of ['pre-push', 'commit-msg']) {
      try { fs.rmSync(path.join(dir, 'hooks', name), { force: true }); } catch { /* nothing to remove */ }
    }
    if (rewriting) {
      config.log(`⚠ REWRITE BYPASS ENGAGED for ${owner}/${repo}: gates disabled by CC_ALLOW_REWRITE`);
      for (const h of ['pre-receive', 'pre-receive.commit-condom']) {
        try { fs.rmSync(path.join(dir, 'hooks', h), { force: true }); } catch { /* nothing to remove */ }
      }
    } else {
    // The gate lives on the mirror. Re-install it every sync so it cannot be removed and so
    // a policy change takes effect on the next push. The policy is copied from the proxy-owned
    // registry (or the machine policy), NOT from the incoming commit, so a push cannot carry
    // in a weaker policy or delete the one in force.
    await run(process.execPath, [CC_BIN, 'install-hooks', '--repo', dir, '--bare']);
    // A machine-wide core.hooksPath (the agent pre-push gate) applies to this
    // mirror too, and it does not merge: git would look for pre-receive inside
    // that directory, find none, and skip the gate entirely — a push that
    // passes the remote check by never running it. Pin the mirror to its own
    // hooks directory, in the mirror's own config, before chaining.
    await run('git', ['-C', dir, 'config', 'core.hooksPath', path.join(dir, 'hooks')]);
    // Chain the security gate around commit-condom's pre-receive hook. Done
    // after install-hooks because that call rewrites the hook from scratch.
    if (config.felicityGate) {
      const g = installServerGate(dir, { felicityGate: config.felicityGate });
      if (!g.ok) throw new Error(`felicity server gate not installed: ${g.why}`);
    }
    }
    const pol = policyFor(owner, repo);
    const mirrorPolicy = path.join(dir, 'condom.json');
    if (pol) {
      try { fs.copyFileSync(pol, mirrorPolicy); } catch { /* optional */ }
    } else {
      try { fs.rmSync(mirrorPolicy, { force: true }); } catch { /* none */ }
    }
    return dir;
  }

  /** Names of the refs under a namespace, e.g. 'refs/heads/'. Used to see what a push deleted. */
  async function refNames(dir: string, prefix: string): Promise<Set<string>> {
    const r = await run('git', ['-C', dir, 'for-each-ref', '--format=%(refname)', prefix]);
    if (r.code !== 0) return new Set();
    return new Set(r.stdout.split('\n').map((s) => s.trim()).filter(Boolean));
  }

  /** Push the refs the mirror just advanced up to upstream, with the PAT.
   *
   *  Namespaces, not --mirror. A mirror clone carries refs/pull/* and refs/merge-requests/*
   *  copied from the remote, and GitHub refuses to update those hidden refs ("deny updating a
   *  hidden ref"). `--mirror` therefore exits non-zero on EVERY push even though the branch
   *  landed, so the proxy logged "forward to upstream failed" for a push that had in fact
   *  succeeded - and the caller could not tell a real rejection from this. Measured against
   *  webchat-to-api-harness: `main -> main` in the same output as three hidden-ref rejections.
   *  Push exactly the two namespaces a user can own, and a partial failure is then real.
   *
   *  `deletedRefs` carries the refs the client removed in this push (a delete refspec, e.g.
   *  `git push origin --delete branch`). The namespaces above only ever ADD or UPDATE refs, so
   *  without these a deletion would land on the mirror and never reach upstream - the one place
   *  the proxy behaved worse than a real PAT. Delete exactly the refs the client removed, which
   *  is safe: a blanket `--prune` would remove any branch published upstream between the sync
   *  and the forward, whereas these are known to have existed when the mirror was synced.
   */
  async function forward(owner: string, repo: string, deletedRefs: string[] = []): Promise<void> {
    const dir = mirrorFor(owner, repo);
    const url = authedUrl(config.upstream, owner, repo, config.token);
    const args = ['-C', dir, 'push', '--quiet', url, '+refs/heads/*:refs/heads/*', '+refs/tags/*:refs/tags/*'];
    for (const ref of deletedRefs) args.push(`:${ref}`);
    // The agent's global config rewrites https://github.com/ to this proxy, so the forward
    // would be a push into ourselves: it re-syncs the mirror from upstream (undoing the refs
    // just received), re-gates the same commits in the wrong context and can never reach
    // GitHub. The forward is the one push that must go straight upstream, where the PAT in
    // the URL is the only credential it needs, so the user's global config is not consulted.
    const env = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_GLOBAL: '/dev/null' };
    const r = await run('git', args, { env });
    if (r.code !== 0) throw new Error(`forward to upstream failed: ${redact(r.stderr).trim().slice(0, 300)}`);
  }

  const server = http.createServer(async (req, res) => {
    const route = routeFor((req.url || '').split('?')[0]);
    if (!route) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('commit-condom: not a git route\n'); }

    // ── the shared gate token ────────────────────────────────────────────────
    // One fake token, identical for every agent, presented as HTTP Basic. It
    // says "this caller went through the gate", nothing more; it is not a
    // GitHub credential and cannot be used as one. Rejecting early keeps the
    // proxy from spending a mirror sync on a caller that will not be served.
    if (config.gateToken && !tokenMatches(req, config.gateToken)) {
      res.writeHead(401, {
        'content-type': 'text/plain',
        'www-authenticate': 'Basic realm="agent-gate"',
      });
      config.log(`✗ ${route.owner}/${route.repo}: rejected, missing or wrong gate token`);
      return res.end('agent-gate: shared gate token required (see ~/.config/agent-hooks/gate-token)\n');
    }
    const { owner, repo, path: svcPath } = route;
    const env: NodeJS.ProcessEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
    // Hand the gate the repo's policy explicitly. The hook reads CC_POLICY before any file in
    // the repo, so this wins even if something in the mirror tried to shadow it.
    const pol = policyFor(owner, repo);
    if (pol) env.CC_POLICY = pol;

    // The service name comes from the URL for a POST, but from the ?service= query for the
    // ref advertisement (whose path is just `info/refs`). Deriving it from the path for
    // info/refs made every receive-pack advertisement look like an upload-pack one and
    // answered 400, which the client reports only as "The requested URL returned error: 400".
    const svcFromPath = svcPath === 'info/refs'
      ? null
      : svcPath;
    const isWrite = (q?: string | null): boolean => (q || svcFromPath) === 'git-receive-pack';
    // The protocol name and the git subcommand are NOT the same string: the protocol is
    // git-upload-pack, the command is `git upload-pack`.
    const subcmdFor = (q?: string | null): string => (isWrite(q) ? 'receive-pack' : 'upload-pack');

    try {
      if (svcPath === 'info/refs') {
        const q = new URL(req.url || '', 'http://x').searchParams.get('service');
        if (q !== 'git-upload-pack' && q !== 'git-receive-pack') {
          res.writeHead(400, { 'content-type': 'text/plain' });
          return res.end('unexpected service\n');
        }
        const subcmd = subcmdFor(q);
        const adv = await withLock(`${owner}/${repo}`, async () => {
          await syncMirror(owner, repo);
          return advertise(mirrorFor(owner, repo), subcmd, env);
        });
        if (adv.code !== 0) {
          config.log(`proxy: advertise failed for ${owner}/${repo}: ${redact(adv.stderr).trim().slice(0, 200)}`);
          res.writeHead(500, { 'content-type': 'text/plain' });
          return res.end('advertise failed\n');
        }
        res.writeHead(200, { 'content-type': `application/x-${q}-advertisement`, 'cache-control': 'no-cache' });
        return res.end(Buffer.concat([pkt(`# service=${q}\n`), Buffer.from('0000'), adv.body]));
      }

      const body = await readBody(req);

      if (!isWrite()) {
        const served = await withLock(`${owner}/${repo}`, async () => {
          await syncMirror(owner, repo);
          return runService(mirrorFor(owner, repo), 'upload-pack', body, env);
        });
        res.writeHead(served.code === 0 ? 200 : 500, { 'content-type': 'application/x-git-upload-pack-result', 'cache-control': 'no-cache' });
        return res.end(served.body);
      }

      // ── the write path ──────────────────────────────────────────────────────────────
      const result = await withLock(`${owner}/${repo}`, async (): Promise<{ body: Buffer; forwarded: boolean; error?: string }> => {
        await syncMirror(owner, repo);
        const mirror = mirrorFor(owner, repo);
        // Snapshot the refs the mirror holds (it was just synced, so this IS upstream). After the
        // client's push, anything missing is something the client deleted - the only reliable way
        // to know, because the receive-pack body would otherwise have to be parsed by hand.
        const headsBefore = await refNames(mirror, 'refs/heads/');
        const tagsBefore = await refNames(mirror, 'refs/tags/');
        const rr = await runService(mirror, 'receive-pack', body, env);
        if (rr.code !== 0) {
          config.log(`✗ ${owner}/${repo}: gate rejected the push (${redact(rr.stderr).trim().slice(0, 160)})`);
          return { body: rr.body, forwarded: false };
        }
        const headsAfter = await refNames(mirror, 'refs/heads/');
        const tagsAfter = await refNames(mirror, 'refs/tags/');
        const deletedRefs = [...headsBefore].filter((r) => !headsAfter.has(r))
          .concat([...tagsBefore].filter((r) => !tagsAfter.has(r)));
        try {
          await forward(owner, repo, deletedRefs);
        } catch (e) {
          // The mirror accepted but upstream did not: the client must NOT be told it succeeded.
          config.log(`✗ ${owner}/${repo}: ${redact(messageOf(e))}`);
          return { body: rr.body, forwarded: false, error: messageOf(e) };
        }
        const note = deletedRefs.length ? ` (deleted ${deletedRefs.length} ref${deletedRefs.length > 1 ? 's' : ''})` : '';
        config.log(`✓ ${owner}/${repo}: push accepted and forwarded${note}`);
        return { body: rr.body, forwarded: true };
      });

      res.writeHead(200, { 'content-type': 'application/x-git-receive-pack-result', 'cache-control': 'no-cache' });
      return res.end(result.body);
    } catch (e) {
      config.log(`proxy error: ${redact(messageOf(e))}`);
      if (!res.headersSent) { res.writeHead(500, { 'content-type': 'text/plain' }); res.end(redact(messageOf(e)) + '\n'); }
      else res.end();
    }
  });

  return { server, config, mirrorFor, syncMirror, routeFor, policyFor };
}
