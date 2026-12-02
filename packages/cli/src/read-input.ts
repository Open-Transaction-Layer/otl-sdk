import { readFileSync } from 'node:fs';
import { CliError } from './errors.ts';

/** Read a file named on the command line as UTF-8, reporting a failure as a `CliError` that names the path. */
export function readInputFile(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (cause) {
    // Node's message is "ENOENT: no such file or directory, open '<path>'"; keep the reason.
    const reason =
      cause instanceof Error
        ? (/^[A-Z0-9]+: ([^,]+)/.exec(cause.message)?.[1] ?? cause.message)
        : 'unknown error';
    throw new CliError(`Cannot read ${path}: ${reason}`, { cause });
  }
}
