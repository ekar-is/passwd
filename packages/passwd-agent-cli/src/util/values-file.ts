import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

/**
 * Reading of the private values file used by `create`.
 *
 * Invariant: no error raised here ever contains text read from the file
 * (values, keys, or line fragments). Errors name only the file path, its
 * mode, line numbers, or keys that the caller supplied on the command line.
 */

/** Upper bound on the values file size: it holds a handful of secrets. */
export const MAX_VALUES_FILE_BYTES = 1024 * 1024;

const REQUIRED_MODE = 0o600;

const KEY_PATTERN = /^[A-Za-z0-9_.-]+$/;

export type ValuesMap = ReadonlyMap<string, unknown>;

function octal(mode: number): string {
  return `0${(mode & 0o7777).toString(8).padStart(3, "0")}`;
}

/**
 * Open the file without following a symlink, check it is a regular file with
 * mode exactly 0600, and read it from the same descriptor (no check/use race).
 */
export function readPrivateFile(path: string): string {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new Error(`Values file ${path} is a symlink: pass the real file`);
    }
    if (code === "ENOENT") throw new Error(`Values file ${path} does not exist`);
    if (code === "EACCES") throw new Error(`Values file ${path} is not readable`);
    throw new Error(`Cannot open values file ${path}${code ? ` (${code})` : ""}`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Values file ${path} is not a regular file`);
    }
    if ((st.mode & 0o7777) !== REQUIRED_MODE) {
      throw new Error(
        `Values file ${path} has mode ${octal(st.mode)}: it must be exactly 0600 (chmod 600 ${path})`,
      );
    }
    if (st.size > MAX_VALUES_FILE_BYTES) {
      throw new Error(`Values file ${path} is larger than ${MAX_VALUES_FILE_BYTES} bytes`);
    }
    const buf = Buffer.alloc(st.size);
    let read = 0;
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, read);
      if (n === 0) break;
      read += n;
    }
    return buf.subarray(0, read).toString("utf-8");
  } finally {
    closeSync(fd);
  }
}

/**
 * Parse `key=value` lines. Blank lines and lines starting with `#` are
 * skipped. The key is trimmed, the value is taken verbatim up to the end of
 * the line (no quoting, no escapes: use JSON for multi-line values).
 */
export function parseKeyValueLines(text: string, path: string): Map<string, string> {
  const values = new Map<string, string>();
  const seenAt = new Map<string, number>();
  const lines = text.split(/\r?\n/);
  for (const [i, line] of lines.entries()) {
    const lineNo = i + 1;
    const trimmed = line.trimStart();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) {
      throw new Error(`Values file ${path}, line ${lineNo}: expected key=value`);
    }
    const key = line.slice(0, eq).trim();
    if (!KEY_PATTERN.test(key)) {
      throw new Error(
        `Values file ${path}, line ${lineNo}: invalid key (allowed characters: A-Z a-z 0-9 _ . -)`,
      );
    }
    const previous = seenAt.get(key);
    if (previous !== undefined) {
      throw new Error(`Values file ${path}, line ${lineNo}: duplicate key (first defined on line ${previous})`);
    }
    seenAt.set(key, lineNo);
    values.set(key, line.slice(eq + 1));
  }
  return values;
}

/** Parse a JSON object. Parser messages are dropped: they quote the input. */
export function parseJsonObject(text: string, path: string): Map<string, unknown> {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`Values file ${path}: invalid JSON`);
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Error(`Values file ${path}: JSON content must be an object of key/value pairs`);
  }
  return new Map(Object.entries(data as Record<string, unknown>));
}

/** Parse the file content: JSON if it starts with `{` or `[`, otherwise key=value lines. */
export function parseValues(text: string, path: string): ValuesMap {
  const body = text.startsWith("﻿") ? text.slice(1) : text;
  const first = body.trimStart()[0];
  return first === "{" || first === "["
    ? parseJsonObject(body, path)
    : parseKeyValueLines(body, path);
}

export function readValuesFile(path: string): ValuesMap {
  return parseValues(readPrivateFile(path), path);
}

/**
 * Look up a key bound on the command line. The key comes from argv, so it is
 * safe to name in errors. The value is never part of an error.
 */
export function lookupValue(values: ValuesMap, key: string, path: string): string {
  if (!values.has(key)) {
    throw new Error(`Key '${key}' not found in values file ${path}`);
  }
  const value = values.get(key);
  if (typeof value !== "string") {
    throw new Error(`Key '${key}' in values file ${path} must be a string`);
  }
  if (value.length === 0) {
    throw new Error(`Key '${key}' in values file ${path} is empty`);
  }
  return value;
}
