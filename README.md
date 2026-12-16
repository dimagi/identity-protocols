# identity-protocols

An extension project for [connect-id](https://github.com/dimagi/connect-id), the PersonalID
server.

This repo defines the identity action protocol used by PersonalID Identity Services. It is the
single source of truth for what passes between the identity app, CommCare, PersonalID and the
identity vault. It holds:

- the schemas for identity actions (enrol, verify, delete), their metadata, results, the model
  bundle manifest, the Application config and the vault's queue messages;
- the identifier formats, the protocol's limits and its codes;
- the sealed envelope format that keeps biometric data unreadable to everything but the vault;
- shared test vectors;
- the Python library, `identity_protocols`, for PersonalID and the vault. A Kotlin library for the
  Android apps comes next (PR1c).

Every implementation passes the same `pure` vectors. PersonalID and the vault each run their own
party's `scenario` vectors.

Section references such as "05 §10" are to the Identity Services design record: 05 is the action
protocol, 06 the device contracts and 07 the server APIs. "(P)" marks a choice made here where those
specs are silent; `schemas/README.md` lists every one.

## Layout

| Path | What it is |
|---|---|
| [`schemas/`](schemas/README.md) | JSON Schema (draft 2020-12) for every document and message, the rules every validator must follow, and how schema failures become codes |
| [`constants/`](constants/) | The built-in strategy IDs (`strategies.json`), every code the protocol names (`codes.json`), its numeric limits (`limits.json`) and the model roles behind `model_sha256` (`model.json`) |
| [`vectors/`](vectors/README.md) | Test vectors: `pure` (for the libraries) and `scenario` (for PersonalID and the vault), the reference matcher for scenarios, and the TEST-ONLY transport key that opens the envelopes. Also a test-only Python distribution, `identity-protocols-vectors` |
| [`src/identity_protocols/`](#the-python-library) | The Python library. Its wheel carries `schemas/` and `constants/`, and no test data |
| `tools/generate_vectors.py` | Generates `vectors/`, and with them every expectation. `tools/frozen.json` holds the values it can't recompute, and pins every envelope |
| `tests/` | The Python library's tests, which run every `pure` vector through it, and the harness: the schemas validate every vector, the scenarios agree with the library, the generator reproduces the committed vectors, and both wheels build and work from their own files |

## Use it

Pin a full commit SHA or a tag, never a branch or a CI artifact (05 §10; D50).

- **From Python** (PersonalID, the vault), install the library, which carries the schemas and
  constants it was tested against, and, in a test dependency group only, the vectors from the same
  commit. The vectors carry the TEST-ONLY transport key, so they never reach a runtime install:

  ```toml
  [project]
  dependencies = [
      "identity-protocols @ git+https://github.com/dimagi/identity-protocols@<commit SHA>",
  ]

  [dependency-groups]
  test = [
      "identity-protocols-vectors @ git+https://github.com/dimagi/identity-protocols@<commit SHA>#subdirectory=vectors",
  ]
  ```

- **From anything else** (the Kotlin library, other tools), read the plain files at fixed paths from
  a checkout: `schemas/`, `constants/` and `vectors/`. For example, add the repo as a git submodule
  pinned to the commit, or fetch a tag in CI with
  `git clone --depth 1 --branch <tag> https://github.com/dimagi/identity-protocols`.

Either way, read `vectors/index.json`'s `format_version` first, and follow the runner rules in
`vectors/README.md`.

## The Python library

`identity_protocols` supports Python 3.11 and later; CI runs 3.11 and 3.13, the versions connect-id
and identity-vault run. It depends on `cryptography`, `jsonschema` and `referencing`. PR1c, the Kotlin
library, is the independent second implementation: both pass the same `pure` vectors, which
`tools/generate_vectors.py` writes without either library's code.

| Module | What it does |
|---|---|
| `encoding` | `loads`, the strict JSON parser of `schemas/README.md`; canonical base64url; `sha256_hex` |
| `schemas` | `is_valid` against a published schema or one of its `$defs`, with the validator rules of `schemas/README.md`. Parse with `encoding.loads` first: a schema can't see a duplicate key. The header's stages, in order |
| `ids` | The ID-scheme loop (05 §1.3), steps 1–5, with `uk-1` registered. A new scheme registers on a registry of your own without touching the loop. Step 6 (slug uniqueness, lookup by full ID) needs a ledger or a vault, so it is the caller's |
| `envelope` | `parse_header` (07 §3.3 steps 5–6), `check_context` (step 10), `open_envelope` through an unwrap callback, and `seal` |
| `records` | `check_record`: a decrypted record against its header and the registered model |
| `metadata` | `check_metadata`: presence, the size cap, canonical text, `meta_sha256` and the allow-list (05 §4) |
| `model` | `model_sha256`, `verify_bundle`, `check_model_config` (`palm_model.json`, read strictly) and `check_register_model` (05 §8) |
| `messages` | `parse_message`, which parses a queue body strictly (`MESSAGE_INVALID`) and then runs `check_message`, the cross-field rules a schema can't state; and `check_command`, the vault's `ARGS_INVALID` rule, to which `check_message` hands an inbox command |
| `errors` | `ProtocolError`, which every refusal raises, and `Code`, every code it carries |
| `actions` | `ActionType`: enroll, verify and delete |
| `resources` | The packaged schemas and constants, as copies or read-only views |

Every refusal raises `ProtocolError`, whose `code` is one of `Code`'s; `errors.py` says what its
message carries and what an error reporter must strip.

**Queue bodies.** Read every queue message with `messages.parse_message(direction, body)`, never
with another JSON parser followed by `check_message`. A body parsed any other way can carry a
duplicate key, NaN, a lone surrogate or NUL, which no schema can see.

**No keys (D50; review B1.8).** `open_envelope(compact, unwrap)` takes a callback,
`unwrap(kid, encrypted_key) -> content key`, which the vault's `local` and `kms` key providers
supply. It is called only with a 384-byte encrypted key beside a 12-byte IV and a 16-byte tag. It
raises `identity_protocols.envelope.UnwrapError` when its key can't unwrap the content key, which is
`DECRYPT_FAILED`. Any other exception, such as a KMS throttle, propagates, so the caller can retry.

PersonalID's order (07 §3.3):

```python
from identity_protocols import envelope, ids, metadata

parsed = envelope.parse_header(compact)                       # steps 5-6
# steps 7-8, the caller's: the replay check, then the Application and the caller's membership
context = ids.SubmissionContext(submitter_uaid=member_uaid)
ids.check_id(parsed.action_id, ids.Role.ACTION_ID, context, application_id_schemes)       # step 9
ids.check_id(parsed.vault_key, ids.Role.for_vault_key(parsed.type), context, application_id_schemes)
envelope.check_context(parsed.header)                         # step 10
# step 11, the caller's: parsed.kid is a transport key of the Application's vault, not retired
metadata.check_metadata(parsed.type, metadata_bytes,          # step 12
                        meta_sha256=parsed.header.get("meta_sha256"),
                        model_sha256=parsed.header.get("model_sha256"))
```

## Develop

Needs [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run python tools/generate_vectors.py --check
```

`pytest` also runs the `--check`, so a vector edited by hand, a generator change without
regenerated vectors, or a change to a frozen envelope fails. It also builds both wheels and imports
each from its own files, so a file missing from a package fails too.

## Releasing

A release is a version number set in the packages and a tag on the commit of `main` that carries
it. Consumers pin that commit (see "Use it"), so a release is how they refer to a change by name.

**When to release.** When a consumer is about to pin a merged change: the vault, PersonalID or the
Kotlin library. A fix or feature PR doesn't change the version. Changes can wait on `main`, and
several can go out in one release.

**Which number changes.** The version is `MAJOR.MINOR.PATCH`. While it is `0.x`:

- **The minor** (`0.1.4` → `0.2.0`) when a peer on the previous release would disagree with this one
  about something a conforming peer sends:
  - something it accepted is now refused;
  - something it refused is now valid. The schemas are closed, so this includes any new field,
    code, command or message type;
  - a limit, ID scheme or envelope rule changes;
  - the vectors' `format_version` changes.

  Every party moves to such a release together.
- **The patch** (`0.1.0` → `0.1.1`) for everything else:
  - a fix that makes the library do what the schemas and specs already say, including refusing input
    no conforming peer sends (0.1.1 refuses NUL characters);
  - new vectors for existing rules;
  - changes to the library alone;
  - docs.

A message's `ver` and a schema's `.v1` are the wire format's own versions. They change only with a
new wire format, which is always a minor release. `1.0.0` waits until the protocol is settled past
the PoC; from then, a change that needs every party to move bumps the major.

**How to release.**

1. On a branch from `main`, set `__version__` to the new version in both
   `src/identity_protocols/__init__.py` and `vectors/identity_protocols_vectors/__init__.py`. Do it
   in one commit, `chore(release): set the version to X.Y.Z`, with nothing else in it.
   `tests/test_packaging.py` fails if the two packages' versions differ.
2. Open a PR, have it reviewed and merge it with a merge commit.
3. Tag the merge commit with an annotated tag, and push the tag:

   ```bash
   git fetch origin
   git tag -a vX.Y.Z <merge commit SHA> -m "identity-protocols X.Y.Z: <what changed since the last release>"
   git push origin vX.Y.Z
   ```

4. Consumers pin the merge commit's full SHA, with the tag beside it in a comment.

A tag is never moved or reused. A mistake gets a new patch release.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server.
- [identity-vault](https://github.com/dimagi/identity-vault): the isolated service that stores
  templates and does the matching.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. The schemas, constants, vectors and the Python library are in place; the Kotlin
library (PR1c) comes next.
