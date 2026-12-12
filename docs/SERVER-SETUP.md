# Server setup

This guide is for a dedicated Horizon 26.3 server, including a Raspberry Pi or another always-on host.

## 1. Build the mod

On a development machine with the Horizon launcher and the 26.3 instance:

```sh
horizon-launcher native-build ~/horizon-login-mod \
  --instance "My Horizon instance" \
  --trust-native-code
```

The launcher selects the resulting native build for that instance. For a standalone server, point `server.toml` at the same build's `horizon-client` executable.

## 2. Install the account gate

Start once, then edit:

```text
<server folder>/config/login_guard.toml
```

A sane starting point:

```toml
require_code = false
language = "lt"          # or "en"
min_password_length = 12 # default is 8; 12 or more is recommended
max_attempts = 5
lockout_seconds = 60
login_timeout_seconds = 120
reminder_seconds = 5

limbo_x = 0
limbo_y = 300
limbo_z = 0
```

The limbo box is built from barrier blocks at `limbo_x/y/z`. Keep it in a loaded chunk (the default `0,300,0` is in the spawn chunk) and away from player builds. `limbo_y` is clamped to `1..=317`.

Then:

```text
/auth reload
```

## 3. Pre-register operator names

In offline mode, a name in `ops.json` carries op permission before login. This mod refuses open `/register` for privileged names, but you should still create their accounts explicitly.

From the server console:

```text
/auth register AdminName 'a-long-unique-password'
```

or add the account by editing `accounts.tsv` only if you know the format. Prefer the console command.

If a name is in `ops.json` and has no account, that name cannot self-register and needs an operator/console to create it.

## 4. Language

The repository default is English. Set the server default with:

```toml
language = "lt"
```

Switch live:

```text
/auth lang lt
/auth lang en
/auth lang
```

Language files are in `config/login_guard/lang/`. Add a language by copying `en.lang` to `<code>.lang`, translating the values, and selecting it. No rebuild is required. See [../TRANSLATING.md](../TRANSLATING.md).

## 5. Network exposure

Read [SECURITY.md](SECURITY.md). At minimum:

- Do not expose the server port directly to the public internet.
- Use a VPN (Tailscale/WireGuard) or an authenticating proxy for remote players.
- Offline mode has no transport encryption; `/login` passwords are plaintext on the wire.
- Use SSH keys, not a weak SSH password.
- Keep `accounts.tsv`, its backups, and the server folder private.

## 6. Accounts and backups

Accounts live in:

```text
<world>/horizon-mod-data/login_guard/accounts.tsv
```

The file is tab-separated:

```text
<uuid-hex>  <name>  <argon2id-hash>  <created-unix-seconds>
```

Do not edit it while the server is running. Use `/auth` commands or stop the server first.

Back up the world folder and the account file together. Treat the account file as a credential database.

## 7. Resetting a test world

For a disposable test world:

1. Stop the server.
2. Delete the world folder (which removes accounts and player data).
3. Keep the `config/` folder if you want the same settings.
4. Start the server again.

The mod writes a fresh `accounts.tsv` with the first registration.

## 8. Health checks

```sh
# server status, TPS, players
horizon-server --dir <server folder> status

# read the account count from the log
grep '\[login_guard\]' <server folder>/logs/latest.log

# list accounts from the console
horizon-server --dir <server folder> cmd auth list
```

If the account file is unreadable, the mod refuses account changes and logins until it is fixed. Check the log for `[login_guard] the account file did not load`.
