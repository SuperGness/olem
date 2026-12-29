#!/usr/bin/env node
// Probe the host kernel or Seatbelt before running OS-level sandbox regressions.
// Exit 0 when the expected sandbox is usable, 77 when the platform cannot provide it,
// and 1 for a probe failure. Pass --require to turn an unavailable capability into 1.
import {existsSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';

const requireCapability = process.argv.includes('--require');
const unavailableExit = requireCapability ? 1 : 77;

function finish(status, message, details = '') {
  const suffix = details ? ` ${details}` : '';
  console.log(`system sandbox ${status}: ${message}${suffix}`);
  process.exitCode = status === 'available' ? 0 : status === 'unavailable' ? unavailableExit : 1;
}

function probeMacos() {
  const executable = '/usr/bin/sandbox-exec';
  if (!existsSync(executable)) {
    finish('unavailable', `${executable} is missing`);
    return;
  }
  const result = spawnSync(executable, ['-p', '(version 1) (allow default)', '/usr/bin/true'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.error) {
    if (result.error.code === 'ENOENT') {
      finish('unavailable', `${executable} could not be started`);
      return;
    }
    finish('failed', `sandbox-exec probe failed: ${result.error.message}`);
    return;
  }
  if (result.status === 0) {
    finish('available', 'macOS Seatbelt sandbox-exec accepted a minimal profile');
    return;
  }
  if (result.status === null) {
    finish('failed', `sandbox-exec probe terminated by ${result.signal ?? 'an unknown signal'}`);
    return;
  }
  const diagnostic = (result.stderr || result.stdout || '').trim().replace(/\s+/g, ' ');
  finish(
    'unavailable',
    `sandbox-exec rejected the probe (exit ${result.status})`,
    diagnostic ? `diagnostic=${diagnostic}` : '',
  );
}

function probeLinux() {
  const directory = mkdtempSync(join(tmpdir(), 'olem-landlock-probe-'));
  const source = join(directory, 'probe.c');
  const binary = join(directory, 'probe');
  const program = `
#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_landlock_create_ruleset
int main(void) { return 2; }
#else
int main(void) {
  long abi = syscall(SYS_landlock_create_ruleset, 0, 0, 1);
  if (abi >= 1) return 0;
  if (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP || errno == EPERM) return 2;
  return 1;
}
#endif
`;
  writeFileSync(source, program);
  try {
    const compile = spawnSync('cc', ['-x', 'c', source, '-o', binary], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (compile.error?.code === 'ENOENT') {
      finish('unavailable', 'cc is unavailable, so Landlock capability could not be probed');
      return;
    }
    if (compile.error || compile.status !== 0) {
      const diagnostic = (compile.stderr || compile.stdout || compile.error?.message || '')
        .trim()
        .replace(/\s+/g, ' ');
      finish('failed', 'Landlock probe did not compile', diagnostic ? `diagnostic=${diagnostic}` : '');
      return;
    }
    const probe = spawnSync(binary, [], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']});
    if (probe.error) {
      finish('failed', `Landlock probe could not start: ${probe.error.message}`);
    } else if (probe.status === 0) {
      finish('available', 'Linux Landlock ABI >= 1 is available');
    } else if (probe.status === 2) {
      finish('unavailable', 'Linux Landlock is unavailable on this runner');
    } else {
      const diagnostic = (probe.stderr || probe.stdout || '').trim().replace(/\s+/g, ' ');
      finish(
        'failed',
        `Landlock probe exited with ${probe.status ?? 'unknown'}`,
        diagnostic ? `diagnostic=${diagnostic}` : '',
      );
    }
  } finally {
    rmSync(directory, {recursive: true, force: true});
  }
}

if (process.platform === 'darwin') probeMacos();
else if (process.platform === 'linux') probeLinux();
else finish('unavailable', `no system sandbox probe for ${process.platform}`);
