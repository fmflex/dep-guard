import { describe, it, expect } from 'vitest';
import { buildStep2Prompt } from '../../src/prompts/step2-plan.js';

describe('buildStep2Prompt', () => {
  it('includes CVE details for CVE type', () => {
    const payload = {
      type: 'CVE',
      package: 'django',
      cve_id: 'CVE-2024-5678',
      description: 'SQL injection vulnerability',
    };
    const prompt = buildStep2Prompt(payload, '3.2.1');
    expect(prompt).toContain('django 3.2.1');
    expect(prompt).toContain('CVE-2024-5678');
    expect(prompt).toContain('SQL injection vulnerability');
  });

  it('includes EOL text for EOL type', () => {
    const payload = {
      type: 'EOL',
      package: 'node',
    };
    const prompt = buildStep2Prompt(payload, '16.0.0');
    expect(prompt).toContain('end of life');
    expect(prompt).not.toContain('CVE:');
  });
});
