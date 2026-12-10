'use strict';
/**
 * The secret gate commit-condom runs on every push. shengcun is the default; gitleaks stays
 * available as an explicit alternative, and CC_SECRET_SCANNER=off turns the scan off.
 *
 *   CC_SECRET_SCANNER=shengcun   (default)
 *   CC_SECRET_SCANNER=gitleaks   run the gitleaks gate instead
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
  return SC.scan(repoDir, opts);
}
