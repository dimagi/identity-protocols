# identity-protocols

An extension project for [connect-id](https://github.com/dimagi/connect-id), the PersonalID
server.

This repo defines the identity action protocol used by PersonalID Identity Services. It is the
single source of truth for what passes between the identity app, CommCare, PersonalID and the
identity vault. It holds:

- the schemas for identity actions (enrol, verify, delete), their metadata, results, the model
  bundle manifest, the Application config and the vault's queue messages;
- the identifier formats and their validation rules;
- the sealed envelope format that keeps biometric data unreadable to everything but the vault;
- shared test vectors;
- implementations in Python, for PersonalID and the vault, and in Kotlin, for the Android apps
  (to come).

Every implementation must pass the same test vectors.

## Layout

| Path | What it is |
|---|---|
| [`schemas/`](schemas/README.md) | JSON Schema (draft 2020-12) for every document and message, and the rules for turning schema errors into codes |
| [`constants/`](constants/) | The built-in strategy IDs (`strategies.json`) and every code the protocol names (`codes.json`) |
| [`vectors/`](vectors/README.md) | Test vectors: `pure` (for the libraries) and `scenario` (for PersonalID and the vault), with the TEST-ONLY transport key that opens them |
| `tools/generate_vectors.py` | Generates `vectors/`. `tools/frozen.json` holds the values it can't recompute |
| `tests/` | The harness: the schemas validate every vector, and each vector's expectations agree with independent cross-checks |

## Use it

Pin a tag, not a branch or a CI artifact (05 §10). The schemas, constants and vectors are plain
files, so any language can read them from the tagged checkout.

## Develop

Needs [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run python tools/generate_vectors.py --check
```

`pytest` also runs the `--check`, so a vector edited by hand, or a generator change without
regenerated vectors, fails.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server.
- [identity-vault](https://github.com/dimagi/identity-vault): the isolated service that stores
  templates and does the matching.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. The schemas and vectors (PR1a) are in review; the Python and Kotlin
implementations (PR1b, PR1c) come next.
