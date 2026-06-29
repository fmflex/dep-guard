import { describe, it, expect, vi, beforeEach } from 'vitest';
import axios from 'axios';

vi.mock('axios');

vi.mock('../../src/utils/logger.js', () => ({
  logger: { child: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() }) },
  logAxiosError: vi.fn(),
}));

vi.mock('../../src/config.js', () => ({
  config: {
    github: {
      owner: 'test-owner',
      name: 'test-repo',
      repo: 'test-owner/test-repo',
      branch: 'main',
      token: 'ghp_testtoken',
    },
  },
}));

import { fetch, lookupPackage } from '../../src/services/inventory.js';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('fetch', () => {
  it('parses base64-encoded requirements content', async () => {
    const requirements = 'django==3.2.1\nrequests==2.28.0\n# comment\n\n';
    const encoded = Buffer.from(requirements).toString('base64');
    axios.get.mockResolvedValue({ data: { content: encoded } });

    const inventory = await fetch();
    expect(inventory).toBeInstanceOf(Map);
    expect(inventory.size).toBe(2);
    expect(inventory.get('django')).toEqual({ name: 'django', version: '3.2.1' });
    expect(inventory.get('requests')).toEqual({ name: 'requests', version: '2.28.0' });
  });

  it('returns null on 404', async () => {
    axios.get.mockRejectedValue({ response: { status: 404 } });
    const result = await fetch();
    expect(result).toBeNull();
  });

  it('returns null on 401', async () => {
    axios.get.mockRejectedValue({ response: { status: 401 } });
    const result = await fetch();
    expect(result).toBeNull();
  });

  it('returns null when content field is missing', async () => {
    axios.get.mockResolvedValue({ data: {} });
    const result = await fetch();
    expect(result).toBeNull();
  });

  it('returns null on generic error', async () => {
    axios.get.mockRejectedValue(new Error('Network error'));
    const result = await fetch();
    expect(result).toBeNull();
  });
});

describe('lookupPackage', () => {
  it('returns the entry for a known package (case-insensitive)', () => {
    const inventory = new Map();
    inventory.set('django', { name: 'Django', version: '3.2.1' });
    expect(lookupPackage(inventory, 'Django')).toEqual({ name: 'Django', version: '3.2.1' });
  });

  it('returns null for unknown package', () => {
    const inventory = new Map();
    expect(lookupPackage(inventory, 'flask')).toBeNull();
  });
});
