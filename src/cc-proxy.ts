#!/usr/bin/env node
/**
 * cc-proxy — start the gate.
 *
 * The real PAT is read from the environment (CC_PAT or GITHUB_PAT) or from a file given by
 * CC_PAT_FILE. It is never printed, never written into a repo config, and never handed to the
 * agent; the agent's remote simply points here.
 *
 *   CC_PAT=ghp_xxx node bin/cc-proxy.js --port 8877 --policy ./policy.example.json
 *
 * then, in the agent's clone:
 *   git remote set-url origin http://127.0.0.1:8877/<owner>/<repo>.git
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { createProxy } from './proxy';

function flag(name: string): string | true | undefined;
function flag(name: string, def: string): string;
function flag(name: string, def: string | number): string | number;
function flag(name: string, def: string | number | undefined): string | number | true | undefined;
function flag(name: string, def?: string | number): string | true | number | undefined {
  const i = process.argv.indexOf(name);
  if (i === -1) return def;
  const v = process.argv[i + 1];
  return (v === undefined || v.startsWith('--')) ? true : v;
}

const token = process.env.CC_PAT || process.env.GITHUB_PAT
  || (process.env.CC_PAT_FILE ? fs.readFileSync(process.env.CC_PAT_FILE, 'utf8').trim() : '');

if (!token) {
  process.stderr.write('cc-proxy: no upstream token. Set CC_PAT (or GITHUB_PAT / CC_PAT_FILE).\n');
  process.exit(2);
}

// The shared placeholder token every agent presents. Deliberately fake: it is
// not a GitHub credential and is useless anywhere but this proxy. Defaults to
// the machine-wide agent-hooks file so the same unit works on every box.
const gateTokenFile = process.env.CC_GATE_TOKEN_FILE
  || path.join(os.homedir(), '.config', 'agent-hooks', 'gate-token');
const gateToken = process.env.CC_GATE_TOKEN
  || (fs.existsSync(gateTokenFile) ? fs.readFileSync(gateTokenFile, 'utf8').trim() : '');

// Chained into the mirror's pre-receive hook: the server-side security gate.
// CC_SECURITY_GATE is the generic name; CC_FELICITY_GATE is kept so an existing
// install keeps working without touching its unit files.
const defaultFelicity = path.join(os.homedir(), '.config', 'agent-hooks', 'bin', 'felicity-gate');
const felicityGate = process.env.CC_SECURITY_GATE
  || process.env.CC_FELICITY_GATE
  || (fs.existsSync(defaultFelicity) ? defaultFelicity : '');

if (!gateToken) {
  process.stderr.write(`cc-proxy: no gate token. Expected ${gateTokenFile} (or CC_GATE_TOKEN).\n`);
  process.exit(2);
}
if (felicityGate && !fs.existsSync(felicityGate)) {
  process.stderr.write(`cc-proxy: CC_SECURITY_GATE points at ${felicityGate}, which does not exist.\n`);
  process.exit(2);
}

const port = Number(flag('--port', process.env.CC_PORT || 8877));
const host = flag('--host', process.env.CC_HOST || '127.0.0.1');
const upstream = flag('--upstream', process.env.CC_UPSTREAM || 'https://github.com');
const dataDir = flag('--data', process.env.CC_DATA || path.join(os.homedir(), '.commit-condom'));
const policyPath = flag('--policy', process.env.CC_POLICY || '')
  ? path.resolve(String(flag('--policy', process.env.CC_POLICY))) : '';

const { server, config } = createProxy({ upstream: String(upstream), token, dataDir: String(dataDir), policyPath, gateToken, felicityGate });

server.listen(port, String(host), () => {
  process.stdout.write(
    `commit-condom proxy listening on http://${host}:${port}\n`
    + `  upstream: ${upstream}\n`
    + `  policy:   ${policyPath || '(repo default / built-in)'}\n`
    + `  mirrors:  ${path.join(config.dataDir, 'mirrors')}\n`
    + `  gate:     structure (commit-condom) + security (${felicityGate || 'DISABLED'})\n`
    + `  token:    shared gate token required\n`
    + `  point a remote here:  git remote set-url origin http://${host}:${port}/<owner>/<repo>.git\n`
  );
});

const shutdown = (): void => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 2000).unref(); };
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
