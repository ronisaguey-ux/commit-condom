'use strict';
/**
 * The Felicity half of the server-side gate.
 *
 * commit-condom installs a pre-receive hook on the mirror and that hook is the
 * authoritative structural gate. This module chains a second gate around it, so
 * a push to the proxy is also scanned for secrets and shell-injection AST
 * patterns before any ref moves.
 *
 * Why chain the installed hook instead of writing a fresh pre-receive:
 * cc.js rewrites its hook on every mirror sync, so anything that replaced the
 * file would be silently undone on the next request. Renaming the installed
 * hook and writing a dispatcher around it keeps the two gates independent:
 * commit-condom can change its own hook body whenever it likes and the
 * dispatcher still calls it.
 *
 * stdin is the ref list, and git hands it over exactly once. The dispatcher
 * buffers it to a temp file first, then feeds the same bytes to both gates.
 */

const fs = require('fs');
const path = require('path');

const INNER_NAME = 'pre-receive.commit-condom';
const MARKER = '# commit-condom + felicity dispatcher';

/** POSIX single-quote a value so a path with spaces or $ cannot break the hook. */
function shellQuote(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'";
}

/**
 * Install (idempotently) the chained server-side gate in a bare mirror.
 *
 * @param {string} bareDir  the mirror's git directory
 * @param {{felicityGate?: string}} opts  absolute path to the Felicity CLI wrapper
 * @returns {{ok: boolean, hook?: string, why?: string, already?: boolean}}
 */
function installServerGate(bareDir, opts = {}) {
  const hooksDir = path.join(bareDir, 'hooks');
  const hookPath = path.join(hooksDir, 'pre-receive');
  const innerPath = path.join(hooksDir, INNER_NAME);

  if (!fs.existsSync(hookPath)) {
    return { ok: false, why: 'no pre-receive hook to chain (run cc install-hooks first)' };
  }

  const existing = fs.readFileSync(hookPath, 'utf8');
  if (existing.includes(MARKER)) {
    return { ok: true, hook: hookPath, already: true };
  }

  // Move commit-condom's hook aside. cc.js rewrites it on every sync, so this
  // rename runs again each time with a fresh copy.
  fs.writeFileSync(innerPath, existing, { mode: 0o755 });

  const felicityGate = opts.felicityGate || '';
  const gateLine = felicityGate ? `FELICITY_GATE=${shellQuote(felicityGate)}` : 'FELICITY_GATE=""';

  const dispatcher = [
    '#!/bin/sh',
    `${MARKER}: structure (commit-condom) then security (felicity).`,
    '# Generated on every mirror sync. Do not edit in place.',
    'set -u',
    'DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1',
    'BUF=$(mktemp "${TMPDIR:-/tmp}/pre-receive-refs.XXXXXX") || { echo "pre-receive: no buffer" >&2; exit 1; }',
    "trap 'rm -f \"$BUF\"' EXIT INT TERM",
    'cat > "$BUF"',
    '',
    '# 1. Structure. Its own exit code is the verdict.',
    'if ! "$DIR/pre-receive.commit-condom" < "$BUF"; then',
    '  echo "[PRE-RECEIVE FAILED] Structural violation (commit-condom)." >&2',
    '  exit 1',
    'fi',
    '',
    '# 2. Security. A missing gate is a failure, never a pass: a push that',
    '# silently skips the scan is exactly the push this exists to stop.',
    gateLine,
    'if [ -z "$FELICITY_GATE" ] || [ ! -x "$FELICITY_GATE" ]; then',
    '  echo "[PRE-RECEIVE FAILED] Security gate is missing: ${FELICITY_GATE:-unset}" >&2',
    '  echo "PUSH ABORTED. Restore ~/.config/agent-hooks/bin/felicity-gate." >&2',
    '  exit 1',
    'fi',
    'if ! "$FELICITY_GATE" gate --staged --fast --pre-receive < "$BUF"; then',
    '  echo "[PRE-RECEIVE FAILED] Security violation detected (felicity)." >&2',
    '  echo "PUSH ABORTED. Fix the issue and try again." >&2',
    '  exit 1',
    'fi',
    '',
    'exit 0',
    '',
  ].join('\n');

  fs.writeFileSync(hookPath, dispatcher, { mode: 0o755 });
  return { ok: true, hook: hookPath };
}

module.exports = { installServerGate, INNER_NAME, MARKER, shellQuote };
