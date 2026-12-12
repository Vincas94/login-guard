# Login Guard

A server-side password login and registration gate for **Horizon 26.3** Minecraft servers.

Players must authenticate before they can play. Until then they are held in a sealed limbo box, set to Adventure, made invulnerable, hidden from other players, and blocked from chat, commands, containers, block and entity interactions, item use, item pickup, teleports, flight, and game-mode changes. Passwords are stored as Argon2id hashes. The gate is designed for offline-mode servers where the server itself cannot verify Mojang accounts.

## Features

- `/register` and `/login` with Argon2id password hashes
- Open registration by default, or registration-code mode
- First-join registration prompt in English or Lithuanian
- Configurable limbo box, login timeout, reminders, and lockout
- `/changepassword`, `/logout`, and operator account tools
- Per-IP cooldowns and per-account failed-attempt lockout
- Hides unauthenticated players from the tab list and world tracking
- Blocks pending players from:
  - chat and commands (except `/login`, `/register`, `/logout`)
  - containers and ender chests
  - breaking, placing, and using blocks
  - attacking, item use, mounts, trades, and entity interactions
  - picking up items, item pickup, beds, spawn points, gateways, and portals
  - ender pearls, chorus fruit, flight, and game-mode changes
- English and Lithuanian built in; external language files for other languages
- Fail-closed account-file handling and a startup warning when the account file is unreadable

## Requirements

- Horizon **26.3**
- The Horizon launcher, or a prepared `horizon-server` with the pinned 26.3 resources
- Rust toolchain for building the native mod (the launcher supplies its own pin)

## Build and install

The straightforward path is the Horizon launcher:

```sh
horizon-launcher native-build ~/horizon-login-mod \
  --instance "My Horizon instance" \
  --trust-native-code
```

The launcher compiles the mod against its pinned SDK and selects the resulting native build for that instance.

For development, the pinned SDK can be fetched into `.horizon/sdk/`:

```sh
cargo horizon-mod check
cargo test
cargo check
```

Then build and verify the package:

```sh
cargo horizon-mod build
cargo horizon-mod check target/horizon-mod/login_guard.hmod
```

> Native mods execute with the server's privileges. Build only trusted source.

## Configuration

The mod creates `config/login_guard.toml` in the server folder on first start:

```toml
# false: /register <password> <password>
# true:  /register <code> <password> <password>
require_code = false
registration_code = "CHANGE_ME"
language = "en"

min_password_length = 8
max_attempts = 5
lockout_seconds = 60
login_timeout_seconds = 120
reminder_seconds = 5

# Sealed barrier box where unauthenticated players wait.
limbo_x = 0
limbo_y = 300
limbo_z = 0
```

- `language`: `en` or `lt`, or any installed language code.
- `limbo_y` is clamped to `1..=317`; the box is three blocks tall with a floor and ceiling.
- The limbo coordinates should be in a loaded chunk and away from player builds.
- `/auth reload` re-reads the config, account file, language files, and limbo box.

See [docs/SERVER-SETUP.md](docs/SERVER-SETUP.md) for deployment notes.

## Commands

| Command | Permission | Purpose |
|---------|------------|---------|
| `/login <password>` | everyone | Authenticate |
| `/register <password> <password>` | everyone | Create an account (open registration) |
| `/register <code> <password> <password>` | everyone | Create an account when `require_code = true` |
| `/logout` | everyone | Disconnect and require login next time |
| `/changepassword <old> <new>` | authenticated | Change your password |
| `/auth reset <player>` | level 4 | Delete a player's account |
| `/auth unregister <player>` | level 4 | Alias for reset |
| `/auth register <player> <password>` | level 4 | Create an account for someone |
| `/auth code` | level 4 | Show the registration code |
| `/auth setcode <code>` | level 4 | Set the registration code |
| `/auth list` | level 4 | List account names |
| `/auth reload` | level 4 | Reload config, accounts, and language |
| `/auth lang [code]` | level 4 | List or switch languages |

Full command details: [docs/COMMANDS.md](docs/COMMANDS.md).

## Languages

Built in:

| Code | Language |
|------|----------|
| `en` | English |
| `lt` | Lithuanian |

The shipped default is English. A server can choose its own default:

```toml
language = "lt"
```

or switch live as an operator:

```text
/auth lang lt
/auth lang en
/auth lang
```

Language files are written to `config/login_guard/lang/`. To add a language, copy `en.lang` to `xx.lang`, translate the values, and select `xx`; no rebuild is needed. See [TRANSLATING.md](TRANSLATING.md).

## Security notes

This mod is the authentication boundary for an offline-mode server. Read [docs/SECURITY.md](docs/SECURITY.md) before exposing the server.

Most important:

- Offline mode does **not** encrypt the Java connection. Passwords sent with `/login` are plaintext on the network. Use a VPN/TLS tunnel or an authenticating proxy if players are not on a trusted LAN.
- In offline mode, anyone can choose any name. Pre-register every operator name. This mod refuses open registration for privileged names, but an unregistered operator name is still a takeover risk on a server without that protection.
- The duplicate-name kick is a Horizon server-core behavior. The mod can reject a second login, but Horizon may kick the existing session before the mod sees it. Use a proxy/whitelist or a server-core change if this matters.
- Keep `accounts.tsv` and backups private. Use strong, unique passwords, especially for operators.
- The mod does not add 2FA, network encryption, or a whitelist.

## Project layout

```text
horizon-mod.toml        Mod identity and pinned Horizon build
Cargo.toml              Native mod crate
src/lib.rs              Hooks, limbo, auth, commands, language loader
assets/login_guard/     Built-in en.lang and lt.lang
TRANSLATING.md          Translation guide
docs/                   Server setup, commands, security
.github/workflows/      CI build check
```

## Development

The SDK is pinned to Horizon `f1bb66f353cf67f2aa4665293fc75c8d91186fc7` in `horizon-mod.toml`. Do not add a `rust-toolchain.toml`; the pinned SDK controls the toolchain.

```sh
cargo horizon-mod check   # fetch the pinned SDK into .horizon/sdk
cargo test
cargo horizon-mod build
```

## License

MIT. See [LICENSE](LICENSE).
