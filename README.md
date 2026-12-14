# identity-protocols

An extension project for [connect-id](https://github.com/dimagi/connect-id), the PersonalID
server.

This repo defines the identity action protocol used by PersonalID Identity Services. It is the
single source of truth for what passes between the identity app, CommCare, PersonalID and the
identity vault. It holds:

- the schemas for identity actions (enrol, verify, delete) and their results;
- the identifier formats and their validation rules;
- the sealed envelope format that keeps biometric data unreadable to everything but the vault;
- shared test vectors;
- implementations in Python, for PersonalID and the vault, and in Kotlin, for the Android apps.

Every implementation must pass the same test vectors.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server.
- [identity-vault](https://github.com/dimagi/identity-vault): the isolated service that stores
  templates and does the matching.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. Nothing here is ready for use yet.
