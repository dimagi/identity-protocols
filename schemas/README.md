# Schemas

JSON Schema draft 2020-12, one file per document. `$id`s share the base
`https://github.com/dimagi/identity-protocols/schemas/` (an identifier only; nothing is served
there), and `$ref`s between files are relative to it, so load every file here into one registry.
Section numbers refer to the Identity Services design record: 05 is the action protocol (S2), 06 the
device contracts (S3) and 07 the server APIs (S4). (P) marks a choice made here where the specs are
silent.

| Schema | Document | Spec | Allow-list? |
|---|---|---|---|
| `common` | Shared formats: IDs, hashes, timestamps, codes, `ver1`, the model roles | 05 §1.1 | — |
| `envelope-header.v1` | The JWE protected header, as ordered stages, each with its code | 05 §2 | **Yes**, with a closed `context` |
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
| `vector` | A test vector file, with each operation's inputs and expectation | 05 §10 | Yes |

Where a document isn't an allow-list, readers ignore unknown fields (05 conventions). An allow-list
schema sets `additionalProperties: false`. The numbers the schemas bound by are published in
`constants/limits.json`, and a test checks that they agree.

## Rules every validator and parser must follow

A schema can't state these, and a validator used off the shelf gets some of them wrong. Each one
has vectors that fail an implementation that skips it.

- **`$` means the end of the string.** Patterns are ECMA-262 and anchored with `^…$`. Python's
  `re` and Java's `java.util.regex` both let `$` match before a final newline, so
  `"case-0001\n"` would pass `^[A-Za-z0-9._-]{1,64}$`. Off-the-shelf validators inherit that:
  the Python `jsonschema` package calls `re.search`. Read a final `$` as `\Z` (Python) or `\z`
  (Java), as `identity_protocols.schemas.ecma_regex` does.
- **Portable patterns only.** No `\d`, `\w` or `\s`, whose meaning differs between engines.
- **Strict JSON.** A schema can't see any of these, so the parser refuses them, and the document
  is malformed for its kind (`ENVELOPE_MALFORMED`, `RECORD_INVALID`, `META_INVALID`, `MODEL_INVALID`,
  `MANIFEST_INVALID` or `MESSAGE_INVALID`):
  - a duplicate key, at any level;
  - `NaN`, `Infinity` and `-Infinity`, and a number too large to be finite, such as `1e999`;
  - nesting deeper than 32 arrays and objects, the outermost counting as 1
    (`constants/limits.json`'s `json_max_depth`). Check it before parsing, so no parser recurses
    on hostile input;
  - a `\u` escape for a lone surrogate (U+D800 to U+DFFF not in a pair), which isn't text;
  - NUL (U+0000), however it is written, in any string or key anywhere in the document, including
    a field readers ignore. Check the decoded strings: JSON carries NUL only as the escape `\u0000`,
    since a raw control character isn't JSON, but some parsers let a raw one through. PostgreSQL
    can't store NUL in `text` or `jsonb`, so the write would fail (P). With its default logging
    settings, it also logs the failed statement, which can carry the values;
  - bytes that aren't UTF-8, or that start with a byte-order mark. Python's `json.loads` would
    otherwise accept a BOM, UTF-16 and UTF-32.
- **An integer is an integer token.** `1.0` doesn't satisfy `"type": "integer"`, and so doesn't
  satisfy `ver1` (P). Plain JSON Schema would accept it, and a typed Kotlin reader wouldn't, so the
  parser keeps the difference.
- **The rules hold in every schema a `$ref` reaches**, not only the one validation starts from.
  A validator that picks its rules by `$schema` drops them on entering another schema file: the
  Python `jsonschema` package switches to its stock draft 2020-12 validator there. Give it the
  schemas without their `$schema` (every one is draft 2020-12), and it keeps its own.
- **Canonical base64url.** No padding, and the unused bits of the last character are zero. A
  lenient decoder reads two encodings as the same bytes, so one envelope would have two digests (P).
- **Metadata is canonical text** (05 §4). Before its schema, a metadata document must be: printable
  ASCII bytes only (U+0020 to U+007E, so no BOM, no other encoding and no control character); no
  whitespace outside strings; no escape but `\"` and `\\` (P: other escapes would be slack too);
  and no number token longer than 24 characters. Anything else is `META_INVALID`. Its size cap,
  16 KiB, is checked first (`META_TOO_LARGE`).
- **Formats aren't used.** Every format is a pattern, so nothing depends on a validator's optional
  `format` support.

**Store the parsed value.** To keep a document in a `jsonb` column, store the value the strict
parser returns, never the original text. The parser reads a number such as `1e-16384` as 0.0, but
`jsonb` refuses that text, so the write would fail.

## From schema errors to codes

### The envelope header

The header schema's `allOf` lists seven stages, each a `$defs` entry with two annotations:
`x-code`, the code it gives, and `x-step`, its step in 07 §3.3. Validate against the stages in
order; the first that fails gives its code. This needs only a yes or no from each stage, so it works
with any validator, in any language, however it reports errors.

| Order | Stage | `x-code` | `x-step` | Fails when |
|---|---|---|---|---|
| — | (the parser) | `ENVELOPE_TOO_LARGE` | 5 | The compact form is over 192 KiB, checked before anything is parsed |
| — | (the parser) | `ENVELOPE_MALFORMED` | 6 | Not five parts of canonical base64url; the header isn't strict JSON (above) or isn't an object |
| 1 | `version` | `UNSUPPORTED_VERSION` | 6 | `ver` is present but isn't the integer token 1, including `"1"` and `1.0` (P). It comes first because the allow-list in `structure` is version 1's (07 §3.3 step 6) |
| 2 | `structure` | `ENVELOPE_MALFORMED` | 6 | A parameter is missing (`ver` included) or unlisted (`crit`, `zip`, `jku`, `jwk`, `x5u`, `x5c` included); `alg`, `enc`, `typ` or `cty` is wrong; `context` isn't an object; `kid` or `application_id` isn't in its format (P) |
| 3 | `type` | `UNSUPPORTED_TYPE` | 6 | `type` isn't `enroll`, `verify` or `delete` |
| 4 | `attachments` | `ATTACHMENTS_NOT_SUPPORTED` | 6 | `attachments` isn't `[]` |
| 5 | `per_type` | `ENVELOPE_MALFORMED` | 6 | `model_sha256` or `meta_sha256` is missing on an enrol or verify, present on a delete, or not lowercase hex; `context` has a key other than its four |
| 6 | `context_values` | `CONTEXT_INVALID` | 10 | `form_instance_id`, `case_id` or `created_at` is missing (P: 05 and 07 name no code for a missing one) or malformed |
| 7 | `consent` | `CONSENT_REF_INVALID` | 10 | `consent_ref` is missing or malformed on an enrol, or present on a verify or delete |

The two steps are separate operations, because 07 §3.3 runs other steps between them:
- **`parse_header` (steps 5 and 6)** returns the header when stages 1–5 pass. A header whose
  context values are bad still parses.
- **PersonalID then checks the replay, membership and the ID loop (steps 7–9)**, which can give
  `APPLICATION_UNAVAILABLE` or a flagged `ID_NOT_OWNED`.
- **`check_context` (step 10)** runs stages 6 and 7 on the parsed header.

So a bad `case_id` can't hide a not-owned ID: that action is still the flagged `ID_NOT_OWNED`. The
vault runs both, on the header it has decrypted.

The header schema doesn't check what needs the ID loop or a lookup: `action_id` and `vault_key`
(only strings here; the loop checks them, 05 §1.3, D5a), whether a well-formed `kid` is this vault's
(`KEY_UNKNOWN`), and whether a well-formed `application_id` exists (`APPLICATION_UNAVAILABLE` at
PersonalID, `APPLICATION_MISMATCH` at the vault).

### Metadata

07 §3.3 step 12's order: present (`META_MISSING`; present on a delete is `META_INVALID`); at most
16 KiB (`META_TOO_LARGE`); canonical text (`META_INVALID`); hashes to the header's `meta_sha256`
(`META_MISMATCH`); its schema (`META_INVALID`); its `model_sha256` equals the header's
(`META_MISMATCH`).

### Commands

`inbox-command.v1` is an `allOf` of the wrapper (`#/$defs/wrapper`), the issuer rule
(`#/$defs/authority`, 07 §6.2's "Who may issue what") and each known command's `args`. A command
that passes the wrapper reaches the vault, which answers every one with a `command_result`:
`rejected` with `ARGS_INVALID` when the rest fails, or when the command isn't one of
`#/$defs/known_commands` (P).

### Cross-field rules

Some rules span two fields, which a schema can't compare. The `check_message` vectors pin them:
- an inbox action's `action_id` equals its envelope header's, and its `envelope_sha256` is its
  envelope's. Otherwise the vault answers `ACTION_ID_MISMATCH` or `ENVELOPE_SHA256_MISMATCH`, both
  flagged (P);
- an `action_result`'s `action_id` equals its result's;
- a published `kid` names the message's `vault_id`.

PersonalID leaves an outbox message that breaks either of the last two unapplied (07 §6.4).

## Choices made here (P)

The specs left these open. Each is listed here. A schema's choice is also stated in that schema's
`description`, and a parser's in "Rules every validator and parser must follow" above.

- **ID syntax, step 1** (`common#/$defs/composite_id`): "ASCII" is read as printable ASCII without
  spaces.
- **The header**: a malformed `kid` or `application_id` is
  `ENVELOPE_MALFORMED`; a non-integer `ver` is `UNSUPPORTED_VERSION`; a missing context value is
  `CONTEXT_INVALID`.
- **Results** (`result.v1`): `type` and `vault_key` echo the header whenever the vault could parse
  it, and are `null` only when it couldn't. `verify.pairs` has at most 32 × 32 entries.
- **Command results** (`outbox-command-result.v1`): `result` is `null` unless `status` is `ok`, and
  `code` is checked against the same pattern as a result's, not 07 §6.2's closed list, so a new
  vault code doesn't send the message to the DLQ. An unknown command is answered `ARGS_INVALID`. A
  `create_vault` over the vault's daily new-vault cap is answered `RATE_LIMITED`, and PersonalID's
  admin can retry it later.
- **Inbox flag codes and command names** are patterns, not closed lists, so a newer PersonalID's
  message still reaches the vault and gets its answer.
- **Inbox mismatches**: `ACTION_ID_MISMATCH` and `ENVELOPE_SHA256_MISMATCH`, flagged.
- **Template poses** (`record-enroll.v1`): `rotation` 0–359 and `scale` above 0 and at most 4, as
  the metadata's outline fields.
- **Outline fields** (`metadata-*.v1`): `outline_rotation` and `outline_scale` are `null` together.
- **Metadata escapes**: only `\"` and `\\`.
- **NUL** (U+0000): refused in any string or key, since PostgreSQL can't store it.
- **Canonical base64url**: no padding, and the last character's unused bits are zero, so one
  envelope has one digest.
- **Manifest file names**: a plain name that can't be `manifest.json`, since files are served at
  `identity/resources/<resource_id>/<name>`.
