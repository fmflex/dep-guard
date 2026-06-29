import { describe, it, expect } from 'vitest';
import { buildStep1Prompt } from '../../src/prompts/step1-assess.js';

describe('buildStep1Prompt', () => {
  const cvePayload = {
    type: 'CVE',
    package: 'requests',
    cve_id: 'CVE-2023-1234',
    affected_range: '>=2.0.0 <2.31.0',
  };

  const eolPayload = {
    type: 'EOL',
    package: 'python',
    eol_date: '2025-10-01',
    eol_range: '>=3.8.0 <3.9.0',
    successor_version: '3.12',
  };

  it('includes CVE fields for CVE type', () => {
    const prompt = buildStep1Prompt(cvePayload, null);
    expect(prompt).toContain('CVE-2023-1234');
    expect(prompt).toContain('requests');
    expect(prompt).toContain('>=2.0.0 <2.31.0');
    expect(prompt).toContain('Type: CVE');
  });

  it('includes EOL fields for EOL type', () => {
    const prompt = buildStep1Prompt(eolPayload, null);
    expect(prompt).toContain('EOL date: 2025-10-01');
    expect(prompt).toContain('Successor version: 3.12');
    expect(prompt).toContain('Type: EOL');
  });

  it('includes inventory hint when version is provided', () => {
    const prompt = buildStep1Prompt(cvePayload, '2.28.0');
    expect(prompt).toContain('Hint from requirements/base.txt');
    expect(prompt).toContain('2.28.0');
  });

  it('mentions not listed when no inventory version', () => {
    const prompt = buildStep1Prompt(cvePayload, null);
    expect(prompt).toContain('not listed in requirements/base.txt');
  });
});
