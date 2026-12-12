# Security model

Login Guard is an authentication gate for **offline-mode** Horizon servers. In offline mode the server does not verify Mojang accounts, so a player's name is not proof of identity. This mod adds a password layer on top of that.

## What the gate protects

Until a player authenticates:

- they are moved to a sealed barrier box and set to Adventure
- they are invulnerable and cannot die
- they are hidden from the tab list and world tracking
- they have maximum darkness
- they cannot chat or run commands except `/login`, `/register`, and `/logout`
- they cannot open containers or ender chests
- they cannot break, place, or use blocks
- they cannot attack, use items, mount entities, trade, or interact with entities
- they cannot pick up items, use beds, set spawn, cross gateways/portals, use ender pearls or chorus fruit, fly, or change game mode

Passwords are stored as Argon2id hashes with random salts. Failures are rate-limited per IP and locked out per account name.

`/register` refuses names that already have operator permission. Open registration is therefore not a direct path to operator access for a name that is already in `ops.json`.

## Important limitations

### Offline mode has no transport encryption

`online-mode=false` means the Java connection is not encrypted. A `/login` password travels in plaintext over the network. Anyone on the path (same LAN/Wi-Fi, or an exposed port) can capture it.

Use one of:

- a VPN such as Tailscale or WireGuard
- a TLS tunnel
- an authenticating proxy in front of the server
- online mode with a proxy that supports your clients

Do not expose the server port directly to the internet.

### Names are not identities

Anyone can join with any name. This allows:

- name squatting before the real player registers
- impersonation in the tab list and join messages
- repeated join/leave attempts against a known name

Pre-register every operator name and consider a whitelist or an authenticating proxy.

### Duplicate-name kick is a server-core behavior

Horizon can kick an existing session with **“You logged in from another location”** when a second connection uses the same UUID. The network-layer duplicate check may run before the mod's `player_login` hook, so the mod cannot reliably prevent the existing player from being kicked.

The mod does:

- reject a second login that races before either session is placed
- prune stale pre-placement logins
- reject privileged names from open `/register`

The mod does **not** fix the core kick. Use a proxy/whitelist or a server-core change if pre-auth kicking matters for your threat model.

### Open registration is a tradeoff

With `require_code = false`, anyone who can reach the server can create an account for an unused name. This is convenient for a private server but enables name squatting and account spam. For a public or semi-public server, prefer:

```toml
require_code = true
```

and a long random code, or a whitelist/proxy.

### Account lockout is a denial-of-service tradeoff

Five failed attempts lock an account name for 60 seconds. An attacker who knows a player's name can keep that account locked out. This is the cost of stopping online password guessing. Adjust `max_attempts` and `lockout_seconds` for your community, or put authentication behind a proxy.

### Pending players can still read public chat

They are hidden from the tab list and world tracking, but public chat is broadcast to them. Do not put secrets in global chat. A login world or chat-recipient filtering would be needed to fully hide it.

Darkness is also client-side; a modified client can ignore it. Darkness is not a security boundary.

### Other operational risks

- Pending players count against `max-players`; an attacker can occupy slots for the login timeout.
- Argon2 work runs in the command path and can cause tick lag under distributed attempts.
- Account files and backups contain password hashes. Protect them.
- There is no 2FA, audit log, or IP ban integration.
- If the mod fails to load entirely, the server is open under its normal offline-mode rules. Keep a whitelist or separate fail-closed check if that matters.

## Hardening checklist

- [ ] Pre-register every operator name.
- [ ] Use strong, unique operator passwords.
- [ ] Set `min_password_length` to at least 12.
- [ ] Set `language` appropriately for your server.
- [ ] Do not expose the server port to the internet; use a VPN.
- [ ] Disable password SSH; use keys.
- [ ] Back up the world and account file privately.
- [ ] Keep `require_code = true` for public servers, or use a whitelist/proxy.
- [ ] Monitor `logs/latest.log` and account changes.
- [ ] Test the gate after every mod or server update.

## Reporting

If you find a security issue, do not open a public issue with exploit details. Contact the maintainer privately and include the version, configuration, and reproduction steps.
