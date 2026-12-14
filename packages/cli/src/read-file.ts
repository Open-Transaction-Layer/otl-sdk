/**
 * Reading a file the operator named on the command line.
 */

import { readFileSync } from 'node:fs';
import { CliError } from './errors.ts';

/** Why a file could not be read, in words an operator can act on. */
const READ_FAILURES: Readonly<Record<string, string>> = {
  ENOENT: 'file not found',
  EACCES: 'permission denied',
  EPERM: 'permission denied',
  EISDIR: 'path is a directory',
};

/** Read the file named by `option`, turning a filesystem failure into a `CliError`. */
export function readFileOrFail(option: string, path: string): Buffer {
  try {
    return readFileSync(path);
  } catch (error) {
    const code = error instanceof Error && 'code' in error ? String(error.code) : '';
    const reason = READ_FAILURES[code] ?? (code === '' ? 'unreadable' : `unreadable (${code})`);
    throw new CliError(`Cannot read ${option} ${path}: ${reason}`, { cause: error });
  }
}
