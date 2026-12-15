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
- implementations in Python, for PersonalID and the vault, and in Kotlin, for the Android apps
  (to come).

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
| [`vectors/`](vectors/README.md) | Test vectors: `pure` (for the libraries) and `scenario` (for PersonalID and the vault), the reference matcher for scenarios, and the TEST-ONLY transport key that opens the envelopes |
| `tools/generate_vectors.py` | Generates `vectors/`. `tools/frozen.json` holds the values it can't recompute, and pins every envelope |
| `tests/` | The harness: the schemas validate every vector, each vector's expectations agree with independent cross-checks, and the generator reproduces the committed vectors |

## Use it

Pin a tag, never a branch or a CI artifact (05 §10). Everything is plain files at fixed paths, read
from a checkout of the tag: `schemas/`, `constants/` and `vectors/`. For example, add the repo as a
git submodule pinned to the tag, or fetch it in CI with
`git clone --depth 1 --branch <tag> https://github.com/dimagi/identity-protocols`. Read
`vectors/index.json`'s `format_version` first, and follow the runner rules in `vectors/README.md`.

## Develop

Needs [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run python tools/generate_vectors.py --check
```

`pytest` also runs the `--check`, so a vector edited by hand, a generator change without
regenerated vectors, or a change to a frozen envelope fails.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server.
- [identity-vault](https://github.com/dimagi/identity-vault): the isolated service that stores
  templates and does the matching.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. The schemas, constants and vectors are in place; the Python and Kotlin
implementations (PR1b, PR1c) come next.
