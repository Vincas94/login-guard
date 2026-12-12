# Commands

Command syntax is always English. Player-facing messages follow the server language.

## Players

### `/login <password>`

Authenticates the current session. The password must match the account registered for the current name.

- Rate-limited per IP.
- Five failures by default trigger a temporary lockout.
- On success the player is restored to their saved position and game mode, darkness is cleared, and they are shown again.

### `/register <password> <password>`

Creates an account for the current name when open registration is enabled.

With `require_code = true`, use:

```text
/register <code> <password> <password>
```

The two passwords must match. The default minimum length is 8 characters; 12 or more is recommended.

### `/logout`

Removes the authenticated state and disconnects the player. They must log in again when they rejoin. This is intentionally a disconnect, not merely a state flag.

### `/changepassword <old> <new>`

Changes the password of the authenticated account. The old password is required. The new password follows the same minimum/maximum and no-whitespace rules as registration.

## Operators — `/auth`

All `/auth` subcommands require permission level 4.

### `/auth reset <player>` / `/auth unregister <player>`

Deletes the named account and disconnects that player if they are online. The player can register again if open registration is enabled.

### `/auth register <player> <password>`

Creates an account for a name, even if that player is offline. This is the recommended way to create operator accounts.

### `/auth code`

Prints the current registration code. Only relevant when `require_code = true`.

### `/auth setcode <code>`

Sets the registration code. The code must be 8–32 ASCII letters or digits.

### `/auth list`

Lists account names.

### `/auth reload`

Reloads:

- `config/login_guard.toml`
- `accounts.tsv`
- language files
- the limbo box

If the account file is unreadable, the mod keeps the broken state and refuses account changes.

### `/auth lang [code]`

- `/auth lang` lists available language codes and the current one.
- `/auth lang en` switches to English.
- `/auth lang lt` switches to Lithuanian.
- `/auth lang xx` loads `config/login_guard/lang/xx.lang`.

The language is server-wide. It changes immediately for new messages. The setting is saved to the config.

## Permission summary

| Command | Level |
|---------|-------|
| `/login`, `/register`, `/logout`, `/changepassword` | everyone |
| `/auth ...` | 4 |
