import { createSecret, listSecrets } from "@passwd/passwd-lib";
import type { GroupRef, Secret, SecretType, UserRef } from "@passwd/passwd-lib";
import { formatJson } from "../util/format.js";
import { parseRefFlag } from "../util/parse-ref.js";
import { lookupValue, readValuesFile } from "../util/values-file.js";
import type { ValuesMap } from "../util/values-file.js";

/**
 * `passwd-agent create`: every secret field value is read from a private
 * (0600) values file and bound to a payload field by key. No value ever comes
 * from argv, stdin or the environment, and none is ever printed: the only
 * output is `{ id, name }`, and errors carry paths, keys and line numbers only.
 */

export const SECRET_TYPES: readonly SecretType[] = [
  "password",
  "paymentCard",
  "apiCredentials",
  "databaseCredentials",
  "sshKey",
  "secureNote",
];

/** Fields valid for every secret type. */
const COMMON_FIELDS = ["username", "note", "TOTP"] as const;

/** Value fields a `--field` binding may set, per secret type. */
export const TYPE_FIELDS: Readonly<Record<SecretType, readonly string[]>> = {
  password: [...COMMON_FIELDS, "password"],
  paymentCard: [...COMMON_FIELDS, "cardNumber", "cvvCode", "expirationDate", "cardholderName"],
  apiCredentials: [...COMMON_FIELDS, "credentials", "hostname"],
  databaseCredentials: [...COMMON_FIELDS, "password", "databaseName", "databaseType", "server", "port"],
  sshKey: [...COMMON_FIELDS, "privateKey", "publicKey"],
  secureNote: [...COMMON_FIELDS, "secureNote"],
};

export interface FieldBinding {
  field: string;
  key: string;
}

export interface CreateOptions {
  type: string;
  name: string;
  valuesFile: string;
  field?: string[];
  web?: string;
  tags?: string[];
  group?: string[];
  user?: string[];
}

export interface CreateDeps {
  listSecrets: typeof listSecrets;
  createSecret: typeof createSecret;
  stdout: (line: string) => void;
}

const defaultDeps: CreateDeps = {
  listSecrets,
  createSecret,
  stdout: (line) => console.log(line),
};

export function parseSecretType(type: string): SecretType {
  if (!(SECRET_TYPES as readonly string[]).includes(type)) {
    throw new Error(`Invalid --type '${type}'. Valid: ${SECRET_TYPES.join(", ")}`);
  }
  return type as SecretType;
}

/** Parse `--field FIELD=KEY` (both sides come from argv). */
export function parseFieldBinding(spec: string, type: SecretType): FieldBinding {
  const eq = spec.indexOf("=");
  if (eq <= 0 || eq === spec.length - 1) {
    throw new Error(`Invalid --field '${spec}'. Expected FIELD=KEY (KEY is a key of the values file)`);
  }
  const field = spec.slice(0, eq);
  const key = spec.slice(eq + 1);
  const allowed = TYPE_FIELDS[type];
  if (!allowed.includes(field)) {
    throw new Error(`Field '${field}' is not valid for type '${type}'. Valid: ${allowed.join(", ")}`);
  }
  return { field, key };
}

export function parseFieldBindings(specs: readonly string[], type: SecretType): FieldBinding[] {
  if (specs.length === 0) {
    throw new Error("At least one --field FIELD=KEY binding is required");
  }
  const bindings = specs.map((s) => parseFieldBinding(s, type));
  const seen = new Set<string>();
  for (const { field } of bindings) {
    if (seen.has(field)) throw new Error(`Field '${field}' is bound more than once`);
    seen.add(field);
  }
  return bindings;
}

/** Build the API payload. Pure: values are looked up in the parsed file. */
export function buildPayload(
  opts: CreateOptions,
  type: SecretType,
  bindings: readonly FieldBinding[],
  values: ValuesMap,
): Partial<Secret> {
  const name = opts.name.trim();
  if (name === "") throw new Error("--name must not be empty");

  const payload: Record<string, unknown> = { type, name };
  for (const { field, key } of bindings) {
    payload[field] = lookupValue(values, key, opts.valuesFile);
  }
  if (opts.web !== undefined) payload.web = opts.web;
  if (opts.tags !== undefined) payload.tags = opts.tags;
  if (opts.group !== undefined) payload.groups = opts.group.map(parseRefFlag) as GroupRef[];
  if (opts.user !== undefined) payload.whitelistUsers = opts.user.map(parseRefFlag) as UserRef[];
  return payload as Partial<Secret>;
}

/**
 * The lib's API errors embed the response body, which for a rejected create
 * may echo submitted values. Keep the HTTP status only.
 */
export function sanitizeApiError(err: unknown, action: string): Error {
  const message = err instanceof Error ? err.message : "";
  const status = /^API error \((\d+)\)/.exec(message)?.[1];
  if (status) return new Error(`${action} failed (HTTP ${status})`);
  if (/^(Authentication expired|Not authenticated|No refresh token available)|PASSWD_ORIGIN/.test(message)) {
    // Auth/config errors from the lib carry no request data.
    return new Error(message);
  }
  return new Error(`${action} failed`);
}

export async function createCommand(opts: CreateOptions, deps: CreateDeps = defaultDeps): Promise<void> {
  // Validate everything local before any network call.
  const type = parseSecretType(opts.type);
  const bindings = parseFieldBindings(opts.field ?? [], type);
  const values = readValuesFile(opts.valuesFile);
  const payload = buildPayload(opts, type, bindings, values);
  const name = payload.name as string;

  let existing;
  try {
    existing = await deps.listSecrets();
  } catch (err) {
    throw sanitizeApiError(err, "Listing secrets");
  }
  const duplicate = existing.secrets.find((s) => s.name === name);
  if (duplicate) {
    throw new Error(`A secret named '${name}' already exists (id ${duplicate.id}): refusing to overwrite`);
  }

  let created: Secret;
  try {
    created = await deps.createSecret(payload);
  } catch (err) {
    throw sanitizeApiError(err, "Creating secret");
  }
  if (!created || typeof created.id !== "string" || created.id === "") {
    throw new Error("Creating secret failed: the API returned no id");
  }
  deps.stdout(formatJson({ id: created.id, name: typeof created.name === "string" ? created.name : name }));
}
