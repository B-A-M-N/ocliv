/**
 * Single-FD secure file reader for Skybridge (SEC-003 / OCL-SEC-015).
 *
 * Matches the Go credential-loading invariant:
 *   1. Open once with O_RDONLY | O_NOFOLLOW (no symlink traversal / TOCTOU).
 *   2. fstatSync on the opened descriptor.
 *   3. Verify regular file, owner-only permissions (mode & 0o077 === 0),
 *      and expected UID (process.geteuid() / process.getuid()).
 *   4. Read strictly bounded bytes from that same descriptor.
 *   5. Close the descriptor reliably on all paths.
 */
import { constants as fsConstants, openSync, fstatSync, readSync, closeSync } from 'node:fs';

export class SecureFileError extends Error {
  /**
   * @param {'UNREADABLE'|'INSECURE'|'TOO_LARGE'} kind
   * @param {string} message
   */
  constructor(kind, message) {
    super(message);
    this.kind = kind;
  }
}

/**
 * @param {string} filePath
 * @param {{ maxBytes?: number, label?: string, expectedUid?: number }} [opts]
 * @returns {{ content: string, stat: import('node:fs').Stats }}
 */
export function readSecureFileSync(filePath, opts = {}) {
  const maxBytes = Number.isInteger(opts.maxBytes) && opts.maxBytes > 0 ? opts.maxBytes : 65536;
  const label = opts.label || 'Sensitive file';
  if (!filePath || typeof filePath !== 'string') {
    throw new SecureFileError('UNREADABLE', `${label} path is required`);
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  let fd;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw new SecureFileError('INSECURE', `${label} must not be a symlink: ${filePath}`);
    }
    throw new SecureFileError('UNREADABLE', `${label} unreadable: ${filePath}`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new SecureFileError('INSECURE', `${label} must be a regular 0600 file: ${filePath}`);
    }
    if ((st.mode & 0o077) !== 0) {
      throw new SecureFileError('INSECURE', `${label} must have owner-only permissions (0600): ${filePath}`);
    }
    const expectedUid =
      typeof opts.expectedUid === 'number'
        ? opts.expectedUid
        : typeof process.geteuid === 'function'
          ? process.geteuid()
          : typeof process.getuid === 'function'
            ? process.getuid()
            : null;
    if (expectedUid !== null && st.uid !== expectedUid) {
      throw new SecureFileError('INSECURE', `${label} must be owned by UID ${expectedUid}: ${filePath}`);
    }
    if (st.size > maxBytes) {
      throw new SecureFileError('TOO_LARGE', `${label} exceeds maximum allowed size (${maxBytes} bytes): ${filePath}`);
    }
    const chunks = [];
    let total = 0;
    const bufSize = Math.min(4096, maxBytes + 1);
    const buf = Buffer.alloc(bufSize);
    while (true) {
      const n = readSync(fd, buf, 0, Math.min(bufSize, maxBytes - total + 1), null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) {
        throw new SecureFileError('TOO_LARGE', `${label} exceeds maximum allowed size (${maxBytes} bytes): ${filePath}`);
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return {
      content: Buffer.concat(chunks, total).toString('utf8'),
      stat: st,
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}
