import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Reuse the fixture's lifetime when it owns a disposable directory.
export function testCacheEnv(fixture) {
  const cache = fixture ? join(fixture, 'olem-cache') : mkdtempSync(join(tmpdir(), 'olem-test-cache-'));
  if (!fixture) {
    process.once('exit', () => rmSync(cache, { recursive: true, force: true, maxRetries: 5 }));
  }
  return { OLEM_CACHE_DIR: cache, OLEM_WORKSPACE_DATA_DIR: join(cache, 'workspaces') };
}
