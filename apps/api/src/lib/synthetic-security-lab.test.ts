import { describe, expect, it } from 'vitest';
import { runSyntheticSecurityLab } from './synthetic-security-lab';

describe('runSyntheticSecurityLab', () => {
  it('executes six isolated security regression checks with reproducible evidence', () => {
    const result = runSyntheticSecurityLab();
    const data = result.data as {
      mode: string;
      targetContactedForActiveTesting: boolean;
      remoteDatabaseAccessed: boolean;
      remoteStateChanged: boolean;
      checks: Array<{ id: string; status: string; evidence: string[] }>;
      totals: { executed: number; passed: number; failed: number };
    };

    expect(data.mode).toBe('EXECUTED_SYNTHETIC_TESTS');
    expect(data.targetContactedForActiveTesting).toBe(false);
    expect(data.remoteDatabaseAccessed).toBe(false);
    expect(data.remoteStateChanged).toBe(false);
    expect(data.checks).toHaveLength(6);
    expect(data.checks.every((check) => check.status === 'PASS' && check.evidence.length > 0)).toBe(true);
    expect(data.totals).toEqual({ executed: 6, passed: 6, failed: 0 });
  });

  it('does not report synthetic checks as target vulnerabilities', () => {
    const result = runSyntheticSecurityLab();
    expect(result.findings).toHaveLength(0);
    expect(String(result.data.interpretation)).toContain('not a confirmed result for the submitted website');
  });
});
