import { readFileSync } from 'node:fs';
import { CliError } from './errors.ts';

/**
 * Read a user-supplied input file as UTF-8 text.
 *
 * A file that cannot be read is reported as that, naming the path and the
 * system reason, so it is not mistaken for a file with bad contents.
 */
export function readInputFile(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (cause) {
    // Node words these as "ENOENT: no such file or directory, open '<path>'";
    // keep just the reason, since the path is already in the message.
    const reason =
      cause instanceof Error
        ? (/^[A-Z0-9]+: ([^,]+)/.exec(cause.message)?.[1] ?? cause.message)
        : 'unknown error';
    throw new CliError(`Cannot read ${path}: ${reason}`, { cause });
  }
}
