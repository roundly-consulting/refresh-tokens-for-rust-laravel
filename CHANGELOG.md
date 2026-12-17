# Changelog

All notable changes to `refresh-tokens-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`), with `package-toolkit-for-rust-laravel`,
  `crypto-for-rust-laravel` (now on `aws-lc-rs`) and `enums-for-rust-laravel` 0.2.
- **Breaking:** with `ulid-keys`, `HostKey` is `laravel::str::Ulid` (the toolkit's `LowerUlid` is gone).
  Owner keys still bind, store and print lower case, as PHP's `HasUlids` writes them; a key spelled all
  upper or all lower case names the same owner, and a mixed-case key is still `UnsupportedOwnerKey`.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction`.
- With `ulid-keys`, `HostKey` is the toolkit's `LowerUlid`: `owner_id` is bound and stored lower case,
  as PHP's `HasUlids` writes it, so rows the PHP twin wrote match on PostgreSQL and SQLite.
- `HasRefreshTokens` builds on the toolkit's `SoftDeletable` (re-exported): the soft-delete column moves
  from `HasRefreshTokens::DELETED_AT` to `impl SoftDeletable for User { const DELETED_AT … }`, and every
  owner model adds `impl SoftDeletable for User {}` (breaking). One declaration serves every crate.

### Fixed

- `issue()` and `rotate()` refuse an `ip_address` longer than the 45-byte column (`InvalidTokenConfiguration::IpAddressTooLong`) before any query, so a rotation never spends the presented token.
- An owner model on a named connection is looked up on that connection when a token is redeemed, so its rotations no longer come back refused.
- `refresh_tokens()` and the container lookups return an error outside an application instead of
  panicking; `RefreshTokensConfig::current()` gives the defaults there.
- An owner whose key is a canonical integer string (`"5"`) is accepted; `"05"`, `"+5"` and `" 5"`
  stay `UnsupportedOwnerKey`.
- The blank-pepper rule uses PHP `trim()`'s character set: an NBSP-only key is a pepper, a NUL-only key is
  none, as in PHP.
- A host `AccessTokenRevoker` that fails to resolve fails the revoke instead of reporting success.
- `token_hash` is a `TokenHash` with a redacted `Debug` (breaking: the field was a `String`).
- The `issue_for` doc example compiles.
- `RedemptionResult::owner_model()` finds an owner keyed by a string.

### Added

- UUID and ULID owner keys (`REFRESH_TOKENS_KEY_TYPE=uuid|ulid`, as in PHP) with the `uuid-keys` /
  `ulid-keys` feature; `HostKey` and `host_key_type()` name the build's type, and a mismatched
  `REFRESH_TOKENS_KEY_TYPE` stops the boot. CI runs the string-key builds on SQLite and PostgreSQL.
- `ModelRef`, `RefKey`, `async_trait` and the enums' `Helpers` re-exported at the crate root.
- `schema::columns()` / `schema::add_session_columns()` (the PHP `RefreshTokenBlueprint`) for a host
  migration that adopts an existing tokens table.
- Opaque refresh tokens, digested at rest (SHA-256/384/512, optional HMAC pepper) with the PHP
  twin's table, token format and digests.
- One-time rotation with reuse detection: a replayed token revokes its whole family; an optional
  rotation grace keeps a losing concurrent refresh benign (`attempt()`: `Superseded` / `Refused`).
- Device sessions: list, find, revoke one, others, all-except and all, with persisted reasons,
  sealing of sessions caught mid-rotation, and device/location enrichment.
- Absolute session lifetime, `refresh-tokens:prune` with a one-day floor, `HasRefreshTokens` for
  host models, events, the access-token revoker seam and `RefreshTokensFake`.
