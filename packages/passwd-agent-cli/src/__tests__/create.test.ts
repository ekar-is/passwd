import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ListSecretsResult, Secret, SecretListItem } from "@passwd/passwd-lib";
import { createCommand, parseFieldBinding } from "../commands/create.js";
import type { CreateDeps, CreateOptions } from "../commands/create.js";
import { formatError } from "../util/format.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const bin = resolve(__dirname, "../../dist/index.js");

/** Every secret value used in these tests contains this marker. */
const MARK = "SENTINEL-7f3a9c";
const PASSWORD = `${MARK}-password-value`;
const USERNAME = `${MARK}-username-value`;
const PRIVATE_KEY = `-----BEGIN KEY-----\n${MARK}-key-line-one\n${MARK}-key-line-two\n-----END KEY-----\n`;

let dir: string;

before(() => {
  dir = mkdtempSync(join(tmpdir(), "passwd-agent-create-test-"));
});

after(() => {
  rmSync(dir, { recursive: true, force: true });
});

let fileCounter = 0;
function valuesFile(content: string, mode = 0o600): string {
  const path = join(dir, `values-${fileCounter++}`);
  writeFileSync(path, content);
  chmodSync(path, mode); // explicit: independent of the umask
  return path;
}

interface MockApi {
  deps: CreateDeps;
  calls: { list: number; create: Partial<Secret>[] };
}

function mockApi(opts: {
  existing?: SecretListItem[];
  listError?: Error;
  createError?: Error;
  createResult?: Partial<Secret>;
} = {}): MockApi {
  const calls = { list: 0, create: [] as Partial<Secret>[] };
  const deps: CreateDeps = {
    listSecrets: async (): Promise<ListSecretsResult> => {
      calls.list++;
      if (opts.listError) throw opts.listError;
      const secrets = opts.existing ?? [];
      return { secrets, totalCount: secrets.length };
    },
    createSecret: async (payload: Partial<Secret>): Promise<Secret> => {
      calls.create.push(payload);
      if (opts.createError) throw opts.createError;
      return (opts.createResult ?? { id: "new-id-1", ...payload }) as Secret;
    },
    stdout: (line) => console.log(line),
  };
  return { deps, calls };
}

/**
 * Run the command like the CLI does (errors go through the same formatting
 * as `die` in index.ts) and capture everything written to stdout/stderr.
 */
async function run(opts: CreateOptions, deps: CreateDeps): Promise<{ stdout: string; stderr: string; failed: boolean }> {
  let stdout = "";
  let stderr = "";
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    stdout += chunk.toString();
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += chunk.toString();
    return true;
  }) as typeof process.stderr.write;
  let failed = false;
  try {
    await createCommand(opts, deps);
  } catch (err) {
    failed = true;
    stderr += `Error: ${formatError(err)}\n`;
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
  return { stdout, stderr, failed };
}

function assertNoValue(out: { stdout: string; stderr: string }): void {
  assert.ok(!out.stdout.includes(MARK), `stdout leaks a value: ${out.stdout}`);
  assert.ok(!out.stderr.includes(MARK), `stderr leaks a value: ${out.stderr}`);
}

const base = (valuesFilePath: string, extra: Partial<CreateOptions> = {}): CreateOptions => ({
  type: "password",
  name: "orders-db prod",
  valuesFile: valuesFilePath,
  field: ["password=db_pass"],
  ...extra,
});

describe("create: success", () => {
  it("binds key=value entries and prints only {id, name}", async () => {
    const path = valuesFile(`# comment\n\ndb_pass=${PASSWORD}\ndb_user = ${USERNAME}\nunused=${MARK}\n`);
    const api = mockApi();
    const out = await run(base(path, { field: ["password=db_pass", "username=db_user"] }), api.deps);

    assert.equal(out.failed, false, out.stderr);
    assert.deepEqual(JSON.parse(out.stdout), { id: "new-id-1", name: "orders-db prod" });
    assert.equal(out.stderr, "");
    assertNoValue(out);
    assert.equal(api.calls.create.length, 1);
    assert.deepEqual(api.calls.create[0], {
      type: "password",
      name: "orders-db prod",
      password: PASSWORD,
      username: ` ${USERNAME}`, // value is verbatim after '='
    });
  });

  it("reads multi-line values from a JSON object", async () => {
    const path = valuesFile(JSON.stringify({ key: PRIVATE_KEY, other: 42 }));
    const api = mockApi();
    const out = await run(
      base(path, { type: "sshKey", name: "deploy key", field: ["privateKey=key"] }),
      api.deps,
    );
    assert.equal(out.failed, false, out.stderr);
    assert.deepEqual(JSON.parse(out.stdout), { id: "new-id-1", name: "deploy key" });
    assertNoValue(out);
    assert.equal((api.calls.create[0] as { privateKey?: string }).privateKey, PRIVATE_KEY);
  });

  it("passes name, web, tags and sharing from arguments", async () => {
    const path = valuesFile(`p=${PASSWORD}\n`);
    const api = mockApi();
    const out = await run(
      base(path, { field: ["password=p"], web: "https://x.example", tags: ["a"], group: ["g1:read,write"], user: ["u1:read"] }),
      api.deps,
    );
    assert.equal(out.failed, false, out.stderr);
    const payload = api.calls.create[0] as Record<string, unknown>;
    assert.equal(payload.web, "https://x.example");
    assert.deepEqual(payload.tags, ["a"]);
    assert.deepEqual(payload.groups, [{ id: "g1", accessPermissions: ["read", "write"] }]);
    assert.deepEqual(payload.whitelistUsers, [{ id: "u1", accessPermissions: ["read"] }]);
  });

  it("does not echo extra fields the API returns", async () => {
    const path = valuesFile(`p=${PASSWORD}\n`);
    const api = mockApi({ createResult: { id: "x1", name: "orders-db prod", password: PASSWORD } as Partial<Secret> });
    const out = await run(base(path, { field: ["password=p"] }), api.deps);
    assert.deepEqual(JSON.parse(out.stdout), { id: "x1", name: "orders-db prod" });
    assertNoValue(out);
  });
});

describe("create: values file permissions", () => {
  for (const mode of [0o644, 0o640, 0o604, 0o660, 0o700, 0o400, 0o601, 0o610]) {
    const shown = `0${mode.toString(8)}`;
    it(`refuses mode ${shown}, naming only the path and mode`, async () => {
      const path = valuesFile(`db_pass=${PASSWORD}\n`, mode);
      const api = mockApi();
      const out = await run(base(path), api.deps);
      assert.equal(out.failed, true);
      assert.equal(out.stdout, "");
      assert.equal(
        out.stderr,
        `Error: Values file ${path} has mode ${shown}: it must be exactly 0600 (chmod 600 ${path})\n`,
      );
      assertNoValue(out);
      assert.equal(api.calls.list, 0, "no API call before local validation");
      assert.equal(api.calls.create.length, 0);
    });
  }

  it("refuses a symlink, even to a 0600 file", async () => {
    const target = valuesFile(`db_pass=${PASSWORD}\n`);
    const link = join(dir, "link-to-values");
    symlinkSync(target, link);
    const api = mockApi();
    const out = await run(base(link), api.deps);
    assert.equal(out.failed, true);
    assert.match(out.stderr, /is a symlink/);
    assertNoValue(out);
    assert.equal(api.calls.create.length, 0);
  });

  it("refuses a missing file", async () => {
    const api = mockApi();
    const out = await run(base(join(dir, "does-not-exist")), api.deps);
    assert.equal(out.failed, true);
    assert.match(out.stderr, /does not exist/);
  });

  it("refuses a directory", async () => {
    const sub = mkdtempSync(join(dir, "sub-"));
    chmodSync(sub, 0o600);
    const api = mockApi();
    const out = await run(base(sub), api.deps);
    chmodSync(sub, 0o700);
    assert.equal(out.failed, true);
    assert.match(out.stderr, /not a regular file|not readable/);
  });
});

describe("create: keys and parsing (no value in any error)", () => {
  const cases: { title: string; content: string; opts?: Partial<CreateOptions>; expect: RegExp }[] = [
    { title: "missing key", content: `other=${PASSWORD}\n`, expect: /Key 'db_pass' not found in values file/ },
    { title: "empty value", content: "db_pass=\n", expect: /Key 'db_pass' .* is empty/ },
    { title: "line without '='", content: `db_pass=${PASSWORD}\n${MARK}-orphan-line\n`, expect: /line 2: expected key=value/ },
    { title: "invalid key", content: `${MARK} with spaces=${PASSWORD}\n`, expect: /line 1: invalid key/ },
    { title: "duplicate key", content: `db_pass=${PASSWORD}\ndb_pass=${MARK}-again\n`, expect: /line 2: duplicate key \(first defined on line 1\)/ },
    { title: "invalid JSON", content: `{"db_pass": "${PASSWORD}", ${MARK}}`, expect: /: invalid JSON$/m },
    { title: "JSON array", content: `["${PASSWORD}"]`, expect: /must be an object/ },
    { title: "non-string JSON value", content: `{"db_pass": {"nested": "${PASSWORD}"}}`, expect: /Key 'db_pass' .* must be a string/ },
  ];
  for (const c of cases) {
    it(`refuses ${c.title}`, async () => {
      const path = valuesFile(c.content);
      const api = mockApi();
      const out = await run(base(path, c.opts), api.deps);
      assert.equal(out.failed, true);
      assert.equal(out.stdout, "");
      assert.match(out.stderr, c.expect);
      assertNoValue(out);
      assert.equal(api.calls.create.length, 0);
    });
  }
});

describe("create: argument validation", () => {
  const cases: { title: string; opts: Partial<CreateOptions>; expect: RegExp }[] = [
    { title: "unknown type", opts: { type: "folder" }, expect: /Invalid --type 'folder'/ },
    { title: "no --field", opts: { field: [] }, expect: /At least one --field/ },
    { title: "field invalid for type", opts: { field: ["privateKey=db_pass"] }, expect: /not valid for type 'password'/ },
    { title: "structural field", opts: { field: ["groups=db_pass"] }, expect: /not valid for type/ },
    { title: "field bound twice", opts: { field: ["password=db_pass", "password=db_pass"] }, expect: /bound more than once/ },
    { title: "malformed binding", opts: { field: ["password"] }, expect: /Expected FIELD=KEY/ },
    { title: "empty name", opts: { name: "  " }, expect: /--name must not be empty/ },
  ];
  for (const c of cases) {
    it(`refuses ${c.title}`, async () => {
      const path = valuesFile(`db_pass=${PASSWORD}\n`);
      const api = mockApi();
      const out = await run(base(path, c.opts), api.deps);
      assert.equal(out.failed, true);
      assert.match(out.stderr, c.expect);
      assertNoValue(out);
      assert.equal(api.calls.list, 0);
      assert.equal(api.calls.create.length, 0);
    });
  }

  it("parseFieldBinding splits on the first '='", () => {
    assert.deepEqual(parseFieldBinding("password=a=b", "password"), { field: "password", key: "a=b" });
  });
});

describe("create: duplicate names", () => {
  it("refuses an existing secret with the same name and creates nothing", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({
      existing: [{ id: "old-1", name: "orders-db prod", type: "password", password: `${MARK}-old` }],
    });
    const out = await run(base(path), api.deps);
    assert.equal(out.failed, true);
    assert.equal(out.stdout, "");
    assert.match(out.stderr, /A secret named 'orders-db prod' already exists \(id old-1\): refusing to overwrite/);
    assertNoValue(out);
    assert.equal(api.calls.list, 1);
    assert.equal(api.calls.create.length, 0);
  });

  it("allows a name that only contains an existing name", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ existing: [{ id: "old-1", name: "orders-db", type: "password" }] });
    const out = await run(base(path), api.deps);
    assert.equal(out.failed, false, out.stderr);
    assert.equal(api.calls.create.length, 1);
  });
});

describe("create: API failures are sanitized", () => {
  it("drops the response body of a rejected create (it may echo values)", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ createError: new Error(`API error (400): {"password":"${PASSWORD}"}`) });
    const out = await run(base(path), api.deps);
    assert.equal(out.failed, true);
    assert.equal(out.stderr, "Error: Creating secret failed (HTTP 400)\n");
    assertNoValue(out);
  });

  it("drops parser errors that quote the response", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ createError: new SyntaxError(`Unexpected token in "${PASSWORD}"`) });
    const out = await run(base(path), api.deps);
    assert.equal(out.stderr, "Error: Creating secret failed\n");
  });

  it("drops the response body of a failed list", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ listError: new Error(`API error (500): ${MARK}`) });
    const out = await run(base(path), api.deps);
    assert.equal(out.stderr, "Error: Listing secrets failed (HTTP 500)\n");
    assert.equal(api.calls.create.length, 0);
  });

  it("keeps actionable auth errors", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ listError: new Error("Not authenticated. Run `passwd login` or use the passwd_login tool.") });
    const out = await run(base(path), api.deps);
    assert.match(out.stderr, /Not authenticated/);
  });

  it("fails when the API returns no id", async () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`);
    const api = mockApi({ createResult: { name: "orders-db prod", password: PASSWORD } as Partial<Secret> });
    const out = await run(base(path), api.deps);
    assert.equal(out.failed, true);
    assert.equal(out.stdout, "");
    assert.match(out.stderr, /returned no id/);
    assertNoValue(out);
  });
});

describe("create: through the real binary (fails before any network call)", () => {
  // Isolated HOME and an unroutable origin: these paths must fail locally,
  // and nothing may touch real tokens or a real server.
  const runBin = (...args: string[]) => {
    const home = mkdtempSync(join(dir, "home-"));
    const res = spawnSync("node", [bin, "create", ...args], {
      encoding: "utf-8",
      env: { PATH: process.env.PATH, HOME: home, PASSWD_ORIGIN: "https://127.0.0.1:9" },
      timeout: 5000,
    });
    return { stdout: res.stdout, stderr: res.stderr, status: res.status };
  };

  it("refuses a non-0600 file", () => {
    const path = valuesFile(`db_pass=${PASSWORD}\n`, 0o644);
    const out = runBin("-t", "password", "-n", "x", "--values-file", path, "--field", "password=db_pass");
    assert.equal(out.status, 1);
    assert.equal(out.stdout, "");
    assert.equal(out.stderr, `Error: Values file ${path} has mode 0644: it must be exactly 0600 (chmod 600 ${path})\n`);
  });

  it("refuses a missing key without echoing the file", () => {
    const path = valuesFile(`other=${PASSWORD}\n${MARK}\n`);
    const out = runBin("-t", "password", "-n", "x", "--values-file", path, "--field", "password=db_pass");
    assert.equal(out.status, 1);
    assert.equal(out.stdout, "");
    assertNoValue(out);
  });

  it("requires --values-file", () => {
    const out = runBin("-t", "password", "-n", "x", "--field", "password=db_pass");
    assert.notEqual(out.status, 0);
    assert.match(out.stderr, /--values-file/);
  });

  it("has no option that takes a value directly", () => {
    const out = runBin("--help");
    for (const opt of ["--password", "--totp", "--card-number", "--cvv-code", "--credentials", "--private-key", "--secure-note", "--stdin", "--value"]) {
      // "--value" must not match "--values-file"
      assert.ok(!new RegExp(`${opt}(?![s-])`).test(out.stdout), `create must not offer ${opt}`);
    }
  });

  it("documents the full grammar in --help", () => {
    const out = runBin("--help");
    assert.equal(out.status, 0);
    for (const s of ["--values-file", "--field <FIELD=KEY>", "Grammar:", "0600", "key=value", "JSON", '{"id": "...", "name": "..."}', "databaseCredentials: username, note, TOTP, password"]) {
      assert.ok(out.stdout.includes(s), `help should mention ${s}`);
    }
  });
});
