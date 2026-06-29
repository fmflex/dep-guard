import { describe, it, expect } from 'vitest';
import { buildStep3Prompt } from '../../src/prompts/step3-execute.js';

describe('buildStep3Prompt', () => {
  it('includes the package name and plan content', () => {
    const payload = { package: 'flask' };
    const plan = '## Migration\nUpgrade flask to 3.0';
    const prompt = buildStep3Prompt(payload, plan);
    expect(prompt).toContain('flask');
    expect(prompt).toContain('## Migration');
    expect(prompt).toContain('Upgrade flask to 3.0');
  });

  it('includes instructions about PR and test suite', () => {
    const prompt = buildStep3Prompt({ package: 'pkg' }, 'plan');
    expect(prompt).toContain('pull request');
    expect(prompt).toContain('test suite');
  });
});
