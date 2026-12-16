<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/refresh-tokens-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=refresh-tokens-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/refresh-tokens-for-rust-laravel/main/art/hero.png" alt="Refresh Tokens for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/refresh-tokens-for-rust-laravel"><img src="https://img.shields.io/crates/v/refresh-tokens-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/refresh-tokens-for-rust-laravel"><img src="https://img.shields.io/docsrs/refresh-tokens-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/refresh-tokens-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/refresh-tokens-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/refresh-tokens-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/refresh-tokens-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=refresh-tokens-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Refresh Tokens for Rust Laravel

Rotating, revocable refresh tokens for Laravel Rust APIs: one-time rotation with reuse detection
that ends a stolen session, device sessions with "log out everywhere else", and digests only at
rest. The twin of `refresh-tokens-for-laravel`, sharing its table and token format.

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add refresh-tokens-for-rust-laravel
```

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build. `ModelRef`, `RefKey` and `async_trait` (for your own
`AccessTokenRevoker`) are re-exported at the crate root. Owners keyed by UUID or ULID
(`REFRESH_TOKENS_KEY_TYPE`) enable one feature in `Cargo.toml`:

```toml
refresh-tokens-for-rust-laravel = { version = "0.1", features = ["uuid-keys"] } # or "ulid-keys"
```

## Usage

Register the provider with every model that holds sessions:

```rust
use refresh_tokens_for_rust_laravel::{HasRefreshTokens, RefreshTokensServiceProvider, SoftDeletable};

Application::configure().with_providers(|providers| {
    providers.add(RefreshTokensServiceProvider::new().owner::<User>());
});

impl HasRefreshTokens for User {}
impl SoftDeletable for User {} // or `const DELETED_AT`: a trashed owner can't redeem
```

At login, mint your access token, then issue a refresh token linked to it. On refresh the owner is
known only once `rotate()` returns, so pick the new access token's id first:

```rust
use refresh_tokens_for_rust_laravel::{RevocationReason, RotationContext, issue_for, refresh_tokens, sessions};

let owner = user.refresh_token_owner();
let new = issue_for(&owner).linked_to(Some(&access_jti)).issue().await?;
new.plain_text.expose();                 // hand to the client ONCE — never stored

let jti = laravel::str::uuid().to_string(); // the next access token's id
let tokens = refresh_tokens().await?;
let rotation = tokens.rotate(new.plain_text.expose(), RotationContext::new().access_reference(&jti)).await?;
// None means "log in again"; otherwise mint the access token for rotation.owner with jti
let rotation = rotation.expect("rotated");
rotation.new_refresh_token.plain_text.expose(); // the replacement refresh token

tokens.rotate(new.plain_text.expose(), RotationContext::new()).await?; // None — a replay revokes the session
```

Manage device sessions:

```rust
sessions(&owner).all().await?;                                        // active sessions, newest first
sessions(&owner).revoke_all_except(Some(&family_id), RevocationReason::LogoutAll).await?;
tokens.revoke(&plain_from_client, RevocationReason::Logout).await?;  // logout with the token in hand
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/refresh-tokens-for-rust-laravel](https://roundly-consulting.com/open-source/docs/refresh-tokens-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=refresh-tokens-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=refresh-tokens-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=refresh-tokens-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
