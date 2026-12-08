import { SECRET_TYPES, TYPE_FIELDS } from "../commands/create.js";

/** Full grammar of `create`, appended to its --help. */
export const CREATE_HELP = `
Grammar:
  passwd-agent create --type TYPE --name NAME --values-file PATH
                      --field FIELD=KEY [--field FIELD=KEY ...]
                      [--web URL] [--tags TAG...] [--group ID:PERMS ...] [--user ID:PERMS ...]

  TYPE    one of: ${SECRET_TYPES.join(", ")}
  FIELD   secret field to set. Valid per type:
${SECRET_TYPES.map((t) => `            ${t}: ${TYPE_FIELDS[t].join(", ")}`).join("\n")}
  KEY     key of the value inside the values file (A-Z a-z 0-9 _ . -)
  PERMS   comma-separated: read, write, autofillOnly, passkeyOnly

Values file (PATH):
  - must be a regular file (not a symlink) with mode exactly 0600, else refused
  - either a JSON object of string values:   {"db_pass": "...", "db_user": "..."}
  - or key=value lines: the key is trimmed, the value runs verbatim to the end
    of the line (no quotes, no escapes), blank lines and lines starting with #
    are ignored. Multi-line values (keys, certificates) need the JSON form.
  - keys not referenced by a --field binding are ignored
  - every bound key must exist and hold a non-empty string

Behaviour:
  - field values are accepted only from the values file: never from argv,
    stdin or environment variables
  - a secret with exactly the same name already visible to you is an error
    (nothing is overwritten)
  - on success prints only: {"id": "...", "name": "..."}
  - errors name only paths, modes, keys and line numbers, never a value

Example:
  # creds.env (mode 0600, written by a tool that never echoes it) contains:
  #   db_pass=<the password>
  passwd-agent create -t databaseCredentials -n "orders-db prod" \\
    --values-file creds.env --field password=db_pass --group abc123:read
`;
