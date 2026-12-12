# Login Guard languages

The mod ships with **English** (`en`) and **Lithuanian** (`lt`) and can load any
other language from the server's config folder without rebuilding. The shipped
default is English; each server chooses its own default in the config.

## Files

On first start the mod writes the built-in templates here:

```text
<server folder>/config/login_guard/lang/en.lang
<server folder>/config/login_guard/lang/lt.lang
```

The `.lang` files are plain UTF-8 text:

```text
key = value
key_with_placeholder = Hello, {name}!
```

- One message per line.
- Lines starting with `#` are comments.
- Do not rename keys or remove placeholders such as `{name}`, `{seconds}`,
  `{error}`, `{count}`, `{names}`, `{code}`, `{left}`, `{min}`, `{max}`.
- Command names (`/login`, `/register`, `/auth ...`) stay in English.
- Missing keys fall back to English.

## Switch language

In `config/login_guard.toml`:

```toml
language = "lt"
```

or, in game as an operator:

```text
/auth lang lt
/auth lang
/auth lang en
```

`/auth lang` with no code lists the available languages and the current one.
`/auth reload` also re-reads the language files and the config.

## Add another language

1. Copy `en.lang` to `<server folder>/config/login_guard/lang/de.lang`.
2. Translate the **values** only. Keep the keys and placeholders.
3. Set `language = "de"` in `config/login_guard.toml`, or run `/auth lang de`.
4. No recompile and no server restart is needed if you use `/auth lang de`.

You can also drop a new `xx.lang` into the folder and select it with
`/auth lang xx`. The code must be 1–16 ASCII letters, digits, `_` or `-`.

## Built-in languages

| Code | Language  |
|------|-----------|
| en   | English   |
| lt   | Lithuanian |
