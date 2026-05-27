import axios from 'axios';
import { config } from '../config.js';
import { logger, logAxiosError } from '../utils/logger.js';

const GITHUB_API = 'https://api.github.com';

function parseRequirements(content) {
  const inventory = new Map();

  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const match = trimmed.match(/^([a-zA-Z0-9_.-]+)==(.+)$/);
    if (match) {
      const [, name, version] = match;
      inventory.set(name.toLowerCase(), { name, version });
    }
  }

  return inventory;
}

export async function fetch() {
  const log = logger.child({ step: 'inventory' });
  const { owner, name, branch, token } = config.github;
  const url = `${GITHUB_API}/repos/${owner}/${name}/contents/requirements/base.txt`;

  try {
    const response = await axios.get(url, {
      params: { ref: branch },
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    });

    const encoded = response.data?.content;
    if (!encoded) {
      log.error({ repo: config.github.repo }, 'GitHub response missing content field');
      return null;
    }

    const content = Buffer.from(encoded, 'base64').toString('utf-8');
    const inventory = parseRequirements(content);
    log.info(
      { packageCount: inventory.size, repo: config.github.repo },
      `Inventory fetched — ${inventory.size} packages found`
    );
    return inventory;
  } catch (err) {
    if (err.response?.status === 404) {
      log.error(
        { status: 404, repo: config.github.repo, branch },
        'requirements/base.txt not found in repository'
      );
      return null;
    }
    if (err.response?.status === 401) {
      log.error(
        { status: 401 },
        'GitHub authentication failed — check GITHUB_TOKEN'
      );
      return null;
    }

    logAxiosError(log, err, { repo: config.github.repo });
    return null;
  }
}

export function lookupPackage(inventory, packageName) {
  const entry = inventory.get(packageName.toLowerCase());
  if (!entry) {
    return null;
  }
  return entry;
}
