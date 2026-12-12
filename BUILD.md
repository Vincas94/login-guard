# Build receipt

What produced `login_guard.hmod` 0.1.0, and how to reproduce it.

## Package

| | |
| --- | --- |
| id | `login_guard` |
| version | `0.1.0` |
| kind | `native-mod` (native source package, format `native-1/f1bb66f353cf67f2aa4665293fc75c8d91186fc7/e59da9094f0c2fdda6c627fe9eff22dec6a906f0`) |
| game | `26.3` |
| side | `server` |
| bytes | 66732 |
| SHA-256 | `34b10b862c485afef6c017be66c83ed3d5a1525898f9721e918bbc3589914dda` |
| signature | none (the project has no minisign key) |

## Pinned SDK

`horizon-mod.toml` pins `[native]`:

- `game = "26.3"`
- `horizon = "f1bb66f353cf67f2aa4665293fc75c8d91186fc7"`
- `mixins = "e59da9094f0c2fdda6c627fe9eff22dec6a906f0"`

The SDK fetched at `.horizon/sdk/` is the signed release for that commit:

| | |
| --- | --- |
| build commit | `f1bb66f353cf67f2aa4665293fc75c8d91186fc7` |
| SDK release date | 2026-11-22 |
| package format | 6 |
| content API | 0.2 |
| Mixins | `e59da9094f0c2fdda6c627fe9eff22dec6a906f0` |
| Rust toolchain | 1.99.1 |

The package's own `uses.json` records the pin its API hashes were taken at:
`"schema": 1`, `"made_for": "f1bb66f353cf67f2aa4665293fc75c8d91186fc7"`.

## Commands

Run in this repository at commit `98ddf61` (the source the release file was built from), with the pinned SDK in `.horizon/sdk/`:

```sh
cargo horizon-mod build
cargo horizon-mod check target/horizon-mod/login_guard.hmod --kind native-mod
cargo build --locked
cargo test --locked
```

Local toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`.

`cargo horizon-mod build` output:

```text
SDK f1bb66f (build f1bb66f353cf67f2aa4665293fc75c8d91186fc7) in ./.horizon/sdk
Built ./target/horizon-mod/login_guard.hmod
```

`cargo horizon-mod check` output:

```text
login_guard 0.1.0 (native-mod, format native-1/f1bb66f353cf67f2aa4665293fc75c8d91186fc7/e59da9094f0c2fdda6c627fe9eff22dec6a906f0, for 26.3)
  66732 bytes, SHA-256 34b10b862c485afef6c017be66c83ed3d5a1525898f9721e918bbc3589914dda, unsigned
  native source: unsandboxed; not executed by the registry check. Compile and test against the exact pinned Horizon and Mixins revisions before review.
```

`cargo build --locked`:

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.12s
```

`cargo test --locked`:

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.51s
     Running unittests src/lib.rs (target/debug/deps/mod_login_guard-ff57ec3caa0a68e4)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Launcher native build record

The same source tree was compiled by Horizon Launcher against the pinned prebuilt SDK:

```text
Checking 1 mod
Using the mod tools for the Nov 22 update kept from an earlier build
Prebuilt game: only the mods compile (optimized)
Compiling the mods against the prebuilt game
Native mod adds 12 registry crates
Registry dependencies are native code. Their build scripts and proc macros run during compilation, before the game starts.

Build scripts: generic-array 0.14.7

Proc macros: None
Installing the build
Your mods are built (took 1 s).
native-f1bb66f-1aa4a4ebd367 built and selected for its instance.
```

The launcher's `native-mods.json` for that build:

```json
{
  "base": "nightly-2026-11-22-f1bb66f",
  "horizon": "f1bb66f353cf67f2aa4665293fc75c8d91186fc7",
  "horizon_mixins": "e59da9094f0c2fdda6c627fe9eff22dec6a906f0",
  "rust": "1.99.1",
  "profile": "optimized",
  "route": "prebuilt",
  "left_out": [],
  "target": "client",
  "rust_target": null,
  "secs": 0,
  "mods": [
    {
      "id": "login_guard",
      "version": "0.1.0",
      "sha256": "e850d4f46edfa4e463438a62729325706ff77a586ced22c9e7579946d6d6d97a",
      "internals": []
    }
  ],
  "libraries": [
    {
      "file": "libmod_login_guard.dylib",
      "sha256": "7071b041d96f7b89949e87cce1ef6304ea2dc80bafc2112756993a7863672bf6",
      "kind": "mod",
      "mod": "login_guard",
      "identity": "f1bb66f353cf67f2aa4665293fc75c8d91186fc7 login_guard 0.1.0 1.99.1"
    }
  ]
}
```

The record says `target: client` because this build host is a macOS client, where Horizon has no server game package; the launcher's source-package build and compile are host-independent, and `horizon-mod.toml` declares the mod `side = "server"`. The package shipped to the registry is source-only; a server install's launcher compiles that source for its own server target against the same pinned SDK. The compile result above is the same `libmod_login_guard.dylib` content hash produced by every earlier build of this tree at this pin (`7071b041…`).

## Source files in the package

The `.hmod` holds exactly these files:

| File | SHA-256 |
| --- | --- |
| `horizon-mod.toml` | `a176f4089783539a1e6cadc7f1a6e7c9c7417de3f928488a86042a2f8a873eca` |
| `Cargo.toml` | `751d50bffa3273eb8a5969a80405af745b034bc158910e9245a3c886476f4ac1` |
| `Cargo.lock` | `fcfad27458765abdf782d74eeacf4036d25213b3601d239b7f1e137b26bf7feb` |
| `LICENSE` | `9a158bcd878bd7fd83de2789b4352fdd04d15c0c7cd7c8016ce486c836b7d49e` |
| `README.md` | `112fa86616da29a96ed58556862a01516536b42f5eccaf8ed93f030a45452346` |
| `icon.png` | `b9eb7aef64177bd8bc48e2ce488e8676ff00aa582c8c6d38dff1140ede50e422` |
| `src/lib.rs` | `ee409916eb7394adf3833b2b964e063a60ab04b64658b35049dc1d32a00c84ef` |
| `assets/login_guard/en.lang` | `97b55bdb8643ed730fa4153f0e1c8208910f6e5899e6e17106c2b8c2df6b8ffc` |
| `assets/login_guard/lt.lang` | `82b35309819df5f56206d898bd1620eba0d2db8312ff04822cacad6a0726f468` |
| `uses.json` (generated) | `59c4664c516b344de5defa3664fee2d4a40d12129045e719d9a1ad5ebc4bb2fa` |

To reproduce: check out this commit, run the two `cargo horizon-mod` commands, and compare
`sha256sum target/horizon-mod/login_guard.hmod` with `34b10b862c485afef6c017be66c83ed3d5a1525898f9721e918bbc3589914dda`.
