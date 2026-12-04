# Changelog

All notable changes to `refresh-tokens-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Opaque refresh tokens, digested at rest (SHA-256/384/512, optional HMAC pepper) with the PHP
  twin's table, token format and digests.
- One-time rotation with reuse detection: a replayed token revokes its whole family; an optional
  rotation grace keeps a losing concurrent refresh benign (`attempt()`: `Superseded` / `Refused`).
- Device sessions: list, find, revoke one, others, all-except and all, with persisted reasons,
  sealing of sessions caught mid-rotation, and device/location enrichment.
- Absolute session lifetime, `refresh-tokens:prune` with a one-day floor, `HasRefreshTokens` for
  host models, events, the access-token revoker seam and `RefreshTokensFake`.
