# Schemas

JSON Schema draft 2020-12, one file per document. `$id`s share the base
`https://github.com/dimagi/identity-protocols/schemas/`, and `$ref`s between files are relative to it,
so load every file here into one registry. Section numbers refer to the Identity Services design
record: 05 is the action protocol (S2), 06 the device contracts (S3) and 07 the server APIs (S4).

| Schema | Document | Spec | Allow-list? |
|---|---|---|---|
| `common` | Shared formats: IDs, hashes, timestamps, codes | 05 §1.1 | — |
| `envelope-header.v1` | The JWE protected header | 05 §2 | **Yes**, with a closed `context` |
| `record-enroll.v1`, `record-verify.v1`, `record-delete.v1` | The sealed record (JWE plaintext), chosen by the header's `type` | 05 §3 | No |
| `metadata-enroll.v1`, `metadata-verify.v1` | The metadata document, chosen by the header's `type` | 05 §4 | **Yes**, at every level |
| `manifest.v1` | A model bundle's `manifest.json` | 05 §8 | No |
| `result.v1` | The vault's result for one action | 05 §6 | No |
| `config.v1` | One Application config | 07 §3.2, 06 §7 | No |
| `config-response.v1` | The `GET identity/applications/` body | 07 §3.2 | No |
| `inbox.v1` | Any inbox message; dispatches on `type` to the three below | 07 §6.2 | No |
| `inbox-action.v1`, `inbox-command.v1`, `inbox-flag.v1` | Inbox messages (PersonalID → vault) | 07 §6.2 | No |
| `outbox.v1` | Any outbox message; dispatches on `type` to the five below | 07 §6.3 | No |
| `outbox-action-result.v1`, `outbox-command-result.v1`, `outbox-transport-key-published.v1`, `outbox-entry-reinstated.v1`, `outbox-vault-removed.v1` | Outbox messages (vault → PersonalID) | 07 §6.3 | No |
| `vector` | A test vector file | 05 §10 | Yes |

Where a document isn't an allow-list, readers ignore unknown fields (05 conventions). An allow-list
schema sets `additionalProperties: false`.

## Rules every validator must follow

- **`$` means the end of the string.** Patterns are ECMA-262 and anchored with `^…$`. Python's
  `re` and Java's `java.util.regex` both let `$` match before a final newline, so
  `"case-0001\n"` would pass `^[A-Za-z0-9._-]{1,64}$`. Off-the-shelf validators inherit that:
  the Python `jsonschema` package calls `re.search`. Read a final `$` as `\Z` (Python) or `\z`
  (Java). `tests/support.py` shows how, and the vectors include trailing-newline cases that fail
  if it isn't done.
- **Portable patterns only.** No `\d`, `\w` or `\s`, whose meaning differs between engines.
- **Duplicate keys and non-JSON numbers are the parser's job.** A schema can't see a duplicate key,
  but the header and the metadata must refuse one (05 §2, §4). Refuse `NaN` and `Infinity` too.
- **Formats aren't used.** Every format is a pattern, so nothing depends on a validator's optional
  `format` support.

## From schema errors to codes

A schema says whether a document is valid; the code comes from the ordered checks in 07 §3.3. For
the envelope header (`check_header` in the vectors), map each error by where it is, then report the
one that comes first in this order:

1. Size over 192 KiB: `ENVELOPE_TOO_LARGE`, before anything is parsed.
2. Not five base64url parts, a header that isn't a JSON object, or a duplicate key; a missing
   required parameter, an unlisted one, or a wrong `alg`, `enc`, `typ` or `cty`:
   `ENVELOPE_MALFORMED`.
3. `ver`: `UNSUPPORTED_VERSION`.
4. `type`: `UNSUPPORTED_TYPE`.
5. `attachments` not empty: `ATTACHMENTS_NOT_SUPPORTED`.
6. The per-type rules: `model_sha256` or `meta_sha256` present when they shouldn't be, missing
   when they should, or not lowercase hex; an unknown key inside `context`: `ENVELOPE_MALFORMED`.
7. `context`'s values: `CONTEXT_INVALID`, or `CONSENT_REF_INVALID` for anything about
   `consent_ref`.

07 §3.3 runs the ID loop (step 9) between the header (step 6) and `context`'s values (step 10).
The header schema doesn't check what needs the loop or a lookup: `action_id` and `vault_key` (the
ID loop, 05 §1.3), `kid` (`KEY_UNKNOWN`) and `application_id` (`APPLICATION_UNAVAILABLE` at
PersonalID, `APPLICATION_MISMATCH` at the vault).

A command whose wrapper (`inbox-command.v1#/$defs/wrapper`) is valid but whose `args` fail their
command's schema is answered `rejected` with `ARGS_INVALID`.

## Choices made here (P)

The specs left these open; each is marked in the schema's `description`.

- **ID syntax, step 1** (`common#/$defs/composite_id`): "ASCII" is read as printable ASCII without
  spaces.
- **Results** (`result.v1`): `type` and `vault_key` echo the header whenever the vault could parse
  it, and are `null` only when it couldn't.
- **Command results** (`outbox-command-result.v1`): `result` is `null` unless `status` is `ok`,
  and `code` is checked against the same pattern as a result's, not 07 §6.2's closed list, so a new
  vault code doesn't send the message to the DLQ.
- **Template poses** (`record-enroll.v1`): `rotation` 0–359 and `scale` above 0 and at most 4, as
  the metadata's outline fields.
- **Outline fields** (`metadata-*.v1`): `outline_rotation` and `outline_scale` are `null` together.
- **Manifest file names**: a plain name that can't be `manifest.json`, since files are served at
  `identity/resources/<resource_id>/<name>`.
