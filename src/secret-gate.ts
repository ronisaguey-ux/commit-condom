'use strict';
/**
 * The secret gate commit-condom runs on every push. shengcun's secret scanner is the default;
 * gitleaks stays available as a documented fallback, and an enabled gitleaks gate can only ADD
 * violations to shengcun's verdict, never remove one.
 *
 *   CC_SECRET_SCANNER=shengcun   (default)
 *   CC_SECRET_SCANNER=gitleaks   run the gitleaks gate INSTEAD (a pure-gitleaks install)
 *   CC_SECRET_SCANNER=off        skip the secret scan entirely (needs an explicit reason in the log)
 */

import * as G from './gitleaks';
import * as SC from './shengcun';
import { GitleaksScanResult, Policy } from './types';

export type Scanner = 'shengcun' | 'gitleaks' | 'off';

export function chosen(): Scanner {
  const v = (process.env.CC_SECRET_SCANNER || '').toLowerCase();
  if (v === 'gitleaks' || v === 'off' || v === 'shengcun') return v;
  return 'shengcun';
}

export function scan(
  repoDir: string,
  opts: { base?: string; head?: string; staged?: boolean; policy?: Policy } = {},
): GitleaksScanResult {
  const which = chosen();
  if (which === 'off') return { enabled: false, ok: true, violations: [], note: 'secret scan: off (CC_SECRET_SCANNER=off)' };
  if (which === 'gitleaks') return G.scan(repoDir, opts);

  const main = SC.scan(repoDir, opts);
  // An explicitly enabled gitleaks gate still runs alongside shengcun: it may add a finding the
  // other rule set missed, and it can never clear one shengcun reported.
  if (!G.enabled(opts.policy || {})) return main;
  const second = G.scan(repoDir, opts);
  if (!second.enabled || second.ok) return { ...main, note: `${main.note}; ${second.note}` };
  return {
    enabled: true,
    ok: false,
    violations: [...main.violations, ...second.violations],
    note: `${main.note}; ${second.note}`,
  };
}
