//! Login and registration gate for Horizon servers.
//!
//! A player who joins must authenticate before playing. Until they do they are
//! held in Adventure mode, made invulnerable, frozen in place, and blocked from
//! chat, commands, containers and interactions. Accounts are stored as Argon2id
//! password hashes in the world's `horizon-mod-data/login_guard/accounts.tsv`.
//!
//! Commands:
//!   /login <password>
//!   /register <password> <confirm>
//!   /logout
//!   /changepassword <old> <new>
//!   /auth reset|unregister|register|code|setcode|list|reload (op level 4)
//!
//! First-time players create their account with `/register <password> <confirm>`;
//! no registration code is needed by default.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use mod_api::{
    BlockUpdateFlags, Command, CommandArgumentValue, CommandInvocation, CommandSource, ConfigPath,
    Flow, GameMode, Hooks, PermissionLevel, PlayerRef, ServerHost, Text,
};

const ACCOUNTS_FILE: &str = "accounts.tsv";
const CONFIG_FILE: &str = "login_guard.toml";
const LANG_EN: &str = include_str!("../assets/login_guard/en.lang");
const LANG_LT: &str = include_str!("../assets/login_guard/lt.lang");
const MAX_PASSWORD: usize = 64;
const TICKS_PER_SECOND: u64 = 20;
/// How long a login may stay pre-placement before its `joining` entry is pruned.
const JOINING_TIMEOUT_TICKS: u64 = 10 * TICKS_PER_SECOND;

#[derive(Clone, Debug)]
struct Account {
    name: String,
    uuid: u128,
    hash: String,
    created: u64,
}

#[derive(Clone, Debug)]
struct Pending {
    name: String,
    game_mode: GameMode,
    invulnerable: bool,
    position: [f64; 3],
    dimension: String,
    rotation: [f32; 2],
    joined_tick: u64,
    last_reminder_tick: u64,
    locked_until_tick: u64,
    restore_position: bool,
}

#[derive(Clone, Copy, Default)]
struct Attempts {
    failures: u32,
    locked_until_tick: u64,
    last_tick: u64,
}

#[derive(Clone, Debug)]
struct Config {
    require_code: bool,
    registration_code: String,
    language: String,
    min_password_length: usize,
    max_attempts: u32,
    lockout_seconds: u64,
    login_timeout_seconds: u64,
    reminder_seconds: u64,
    limbo_x: i32,
    limbo_y: i32,
    limbo_z: i32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            require_code: false,
            registration_code: String::new(),
            language: "en".to_owned(),
            min_password_length: 8,
            max_attempts: 5,
            lockout_seconds: 60,
            login_timeout_seconds: 120,
            reminder_seconds: 5,
            limbo_x: 0,
            limbo_y: 300,
            limbo_z: 0,
        }
    }
}

struct State {
    config: Config,
    accounts: HashMap<String, Account>,
    pending: HashMap<u128, Pending>,
    authed: HashSet<u128>,
    joining: HashMap<u128, u64>,
    respawn_pending: Vec<u128>,
    pending_entities: HashSet<i32>,
    limbo_ready: bool,
    /// Why the account file did not load. While set, account changes are refused
    /// so a bad read cannot overwrite a recoverable file.
    accounts_broken: Option<String>,
    /// Failed password attempts and lockouts, by lowercased account name.
    /// Kept across reconnects, unlike the per-session pending entry.
    login_failures: HashMap<String, Attempts>,
    /// Earliest tick a login or registration attempt is accepted, by address.
    ip_cooldown: HashMap<String, u64>,
    tick: u64,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static LANG: Mutex<Option<Lang>> = Mutex::new(None);
/// Set while the mod itself changes a held player's mode, so the
/// `player_game_mode_changed` guard does not cancel the hold.
static ALLOW_MODE_CHANGE: AtomicBool = AtomicBool::new(false);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().map(f)
}

fn is_pending(uuid: u128) -> bool {
    // Fail closed: before the mod has state, every player is treated as held.
    with_state(|s| s.pending.contains_key(&uuid)).unwrap_or(true)
}

fn is_authed(uuid: u128) -> bool {
    with_state(|s| s.authed.contains(&uuid)).unwrap_or(false)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn feedback(host: &mut dyn ServerHost, line: &str) {
    let _ = host.commands().feedback(Text::literal(line.to_owned()));
}

fn tell(host: &mut dyn ServerHost, uuid: u128, line: &str) {
    if let Some(player) = host.player(uuid) {
        let _ = player.tell(host, Text::literal(line.to_owned()));
    }
}

/// One attempt a second per address. This caps Argon2 work and makes code
/// guessing slow even before an account lockout.
fn ip_cooldown_ok(host: &mut dyn ServerHost, player: PlayerRef) -> bool {
    let address = player.address(host).unwrap_or_default();
    let now = with_state(|s| s.tick).unwrap_or(0);
    let blocked = with_state(|s| {
        s.ip_cooldown
            .get(&address)
            .is_some_and(|next| *next > now)
    })
    .unwrap_or(false);
    if blocked {
        return false;
    }
    with_state(|s| {
        s.ip_cooldown
            .insert(address, now.saturating_add(TICKS_PER_SECOND));
    });
    true
}

fn refuse_if_accounts_broken(host: &mut dyn ServerHost) -> bool {
    let Some(error) = with_state(|s| s.accounts_broken.clone()).flatten() else {
        return false;
    };
    feedback(
        host,
        &tr_args("accounts_broken", &[("error", error)]),
    );
    true
}

fn login_failed(host: &mut dyn ServerHost, uuid: u128, key: &str, max_attempts: u32) {
    let (locked_now, left, locked_until) = with_state(|s| {
        let lockout_ticks = s.config.lockout_seconds.saturating_mul(TICKS_PER_SECOND);
        let entry = s.login_failures.entry(key.to_owned()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        entry.last_tick = s.tick;
        if entry.failures >= max_attempts {
            entry.failures = 0;
            entry.locked_until_tick = s.tick.saturating_add(lockout_ticks);
            (true, 0, entry.locked_until_tick)
        } else {
            (
                false,
                max_attempts.saturating_sub(entry.failures),
                entry.locked_until_tick,
            )
        }
    })
    .unwrap_or((false, 0, 0));
    with_state(|s| {
        if let Some(pending) = s.pending.get_mut(&uuid) {
            pending.locked_until_tick = locked_until;
        }
    });
    if locked_now {
        feedback(host, &tr("feedback_too_many_locked"));
    } else {
        feedback(
            host,
            &tr_args("feedback_invalid_credentials", &[("left", left.to_string())]),
        );
    }
}

fn config_path(host: &dyn mod_api::Host) -> PathBuf {
    host.instance_dir().join("config").join(CONFIG_FILE)
}

struct Lang {
    code: String,
    messages: HashMap<String, String>,
}

fn lang_dir(host: &dyn mod_api::Host) -> PathBuf {
    host.instance_dir()
        .join("config")
        .join("login_guard")
        .join("lang")
}

/// Writes the built-in English and Lithuanian templates once, so server
/// owners and translators can copy and edit them without rebuilding.
fn ensure_lang_files(host: &dyn mod_api::Host) {
    let dir = lang_dir(host);
    let _ = fs::create_dir_all(&dir);
    for (code, text) in [("en", LANG_EN), ("lt", LANG_LT)] {
        let path = dir.join(format!("{code}.lang"));
        if !path.exists() {
            let _ = fs::write(&path, text);
        }
    }
}

fn normalize_language_code(code: &str) -> Option<String> {
    let code = code.trim().to_lowercase();
    if code.is_empty() || code.len() > 16 {
        return None;
    }
    if !code
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(code)
}

fn parse_lang(text: &str) -> HashMap<String, String> {
    let mut messages = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !key.is_empty() {
            messages.insert(key.to_owned(), value.trim().to_owned());
        }
    }
    messages
}

fn builtin_lang(code: &str) -> Option<&'static str> {
    match code {
        "en" => Some(LANG_EN),
        "lt" => Some(LANG_LT),
        _ => None,
    }
}

fn load_lang(host: &dyn mod_api::Host, code: &str) -> Lang {
    let code = normalize_language_code(code).unwrap_or_else(|| "en".to_owned());
    let mut messages = parse_lang(LANG_EN);
    let dir = lang_dir(host);
    // A server owner may edit the on-disk English template.
    if let Ok(text) = fs::read_to_string(dir.join("en.lang")) {
        messages.extend(parse_lang(&text));
    }
    if code != "en" {
        let path = dir.join(format!("{code}.lang"));
        if let Ok(text) = fs::read_to_string(&path) {
            messages.extend(parse_lang(&text));
        } else if let Some(text) = builtin_lang(&code) {
            messages.extend(parse_lang(text));
        } else {
            eprintln!("[login_guard] language {code} not found; using English");
            return Lang {
                code: "en".to_owned(),
                messages,
            };
        }
    }
    Lang { code, messages }
}

fn install_lang(host: &dyn mod_api::Host, code: &str) {
    let lang = load_lang(host, code);
    eprintln!("[login_guard] language: {}", lang.code);
    *LANG.lock().unwrap_or_else(|e| e.into_inner()) = Some(lang);
}

fn tr(key: &str) -> String {
    let guard = LANG.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(lang) => lang
            .messages
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_owned()),
        None => key.to_owned(),
    }
}

fn tr_args(key: &str, args: &[(&str, String)]) -> String {
    let mut text = tr(key);
    for (name, value) in args {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

fn current_language() -> String {
    LANG.lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|lang| lang.code.clone())
        .unwrap_or_else(|| "en".to_owned())
}

fn available_languages(host: &dyn mod_api::Host) -> Vec<String> {
    let mut codes = vec!["en".to_owned(), "lt".to_owned()];
    if let Ok(entries) = fs::read_dir(lang_dir(host)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) == Some("lang")
                && let Some(stem) = path.file_stem().and_then(|value| value.to_str())
                && let Some(code) = normalize_language_code(stem)
            {
                codes.push(code);
            }
        }
    }
    codes.sort();
    codes.dedup();
    codes
}

fn load_config(host: &dyn mod_api::Host) -> Config {
    let path = config_path(host);
    let existed = path.exists();
    let mut cfg = Config::default();
    if let Ok(text) = fs::read_to_string(&path) {
        parse_config(&text, &mut cfg);
    }
    let mut generated = false;
    if cfg.registration_code.trim().is_empty() {
        cfg.registration_code = random_code(8);
        generated = true;
    }
    let before = cfg.registration_code.clone();
    normalize_config(&mut cfg);
    if cfg.registration_code != before {
        generated = true;
    }
    if !existed || generated {
        save_config(host, &cfg);
    }
    cfg
}

fn parse_config(text: &str, cfg: &mut Config) {
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        match key {
            "require_code" => {
                if let Ok(v) = value.parse::<bool>() {
                    cfg.require_code = v;
                }
            }
            "registration_code" => cfg.registration_code = value.to_owned(),
            "language" => cfg.language = value.to_owned(),
            "min_password_length" => {
                if let Ok(v) = value.parse::<usize>() {
                    cfg.min_password_length = v;
                }
            }
            "max_attempts" => {
                if let Ok(v) = value.parse::<u32>() {
                    cfg.max_attempts = v;
                }
            }
            "lockout_seconds" => {
                if let Ok(v) = value.parse::<u64>() {
                    cfg.lockout_seconds = v;
                }
            }
            "login_timeout_seconds" => {
                if let Ok(v) = value.parse::<u64>() {
                    cfg.login_timeout_seconds = v;
                }
            }
            "reminder_seconds" => {
                if let Ok(v) = value.parse::<u64>() {
                    cfg.reminder_seconds = v;
                }
            }
            "limbo_x" => {
                if let Ok(v) = value.parse::<i32>() {
                    cfg.limbo_x = v;
                }
            }
            "limbo_y" => {
                if let Ok(v) = value.parse::<i32>() {
                    cfg.limbo_y = v;
                }
            }
            "limbo_z" => {
                if let Ok(v) = value.parse::<i32>() {
                    cfg.limbo_z = v;
                }
            }
            _ => {}
        }
    }
}

fn normalize_config(cfg: &mut Config) {
    cfg.language = normalize_language_code(&cfg.language).unwrap_or_else(|| "en".to_owned());
    cfg.min_password_length = cfg.min_password_length.clamp(4, MAX_PASSWORD);
    cfg.max_attempts = cfg.max_attempts.clamp(1, 100);
    cfg.lockout_seconds = cfg.lockout_seconds.clamp(1, 86_400);
    cfg.login_timeout_seconds = cfg.login_timeout_seconds.clamp(10, 86_400);
    cfg.reminder_seconds = cfg.reminder_seconds.clamp(1, 3_600);
    cfg.limbo_y = cfg.limbo_y.clamp(1, 317);
    if cfg.registration_code.trim().is_empty()
        || cfg.registration_code.chars().count() < 8
    {
        cfg.registration_code = random_code(8);
    }
}

fn save_config(host: &dyn mod_api::Host, cfg: &Config) {
    let path = config_path(host);
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let text = format!(
        "# Login Guard configuration.\n\
         # false: /register <password> <password>; true: /register <code> <password> <password>.\n\
         require_code = {}\n\
         registration_code = \"{}\"\n\
         language = \"{}\"\n\
         min_password_length = {}\n\
         max_attempts = {}\n\
         lockout_seconds = {}\n\
         login_timeout_seconds = {}\n\
         reminder_seconds = {}\n\
         # Sealed barrier box where players wait until they log in.\n\
         limbo_x = {}\n\
         limbo_y = {}\n\
         limbo_z = {}\n",
        cfg.require_code,
        cfg.registration_code,
        cfg.language,
        cfg.min_password_length,
        cfg.max_attempts,
        cfg.lockout_seconds,
        cfg.login_timeout_seconds,
        cfg.reminder_seconds,
        cfg.limbo_x,
        cfg.limbo_y,
        cfg.limbo_z,
    );
    if let Err(e) = fs::write(&path, text) {
        eprintln!("[login_guard] could not write {}: {e}", path.display());
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut file) = fs::File::open("/dev/urandom") {
            if file.read_exact(&mut bytes).is_ok() {
                return bytes;
            }
        }
    }
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ ((std::process::id() as u64) << 32);
    for byte in &mut bytes {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = (seed & 0xff) as u8;
    }
    bytes
}

fn random_code(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    random_bytes(len)
        .into_iter()
        .map(|b| ALPHABET[b as usize % ALPHABET.len()] as char)
        .collect()
}

fn parse_accounts(bytes: &[u8]) -> Result<HashMap<String, Account>, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut accounts = HashMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let number = index + 1;
        let mut parts = line.split('\t');
        let (Some(uuid), Some(name), Some(hash), Some(created)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(format!("line {number} does not have four fields"));
        };
        if parts.next().is_some() {
            return Err(format!("line {number} has extra fields"));
        }
        if name.is_empty() {
            return Err(format!("line {number} has an empty name"));
        }
        if !hash.starts_with("$argon2") {
            return Err(format!("line {number} does not hold an Argon2 hash"));
        }
        let uuid = u128::from_str_radix(uuid, 16)
            .map_err(|_| format!("line {number} has an invalid UUID"))?;
        let created = created
            .parse::<u64>()
            .map_err(|_| format!("line {number} has an invalid timestamp"))?;
        let key = name.to_lowercase();
        let account = Account {
            name: name.to_owned(),
            uuid,
            hash: hash.to_owned(),
            created,
        };
        if accounts.insert(key, account).is_some() {
            return Err(format!("line {number} repeats a name"));
        }
    }
    Ok(accounts)
}

fn load_accounts(host: &mut dyn ServerHost) -> Result<HashMap<String, Account>, String> {
    let path = ConfigPath::new(ACCOUNTS_FILE).map_err(|e| e.to_string())?;
    match host.world_data_files().read(&path) {
        Ok(bytes) => parse_accounts(&bytes),
        Err(mod_api::ConfigFileError::NotFound) => Ok(HashMap::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_accounts(
    host: &mut dyn ServerHost,
    accounts: &HashMap<String, Account>,
) -> Result<(), String> {
    if with_state(|s| s.accounts_broken.clone()).flatten().is_some() {
        return Err(
            "the account file did not load; fix it and use /auth reload before changing accounts"
                .to_owned(),
        );
    }
    let mut lines: Vec<String> = accounts
        .values()
        .map(|a| format!("{:032x}\t{}\t{}\t{}", a.uuid, a.name, a.hash, a.created))
        .collect();
    lines.sort();
    let text = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    let path = ConfigPath::new(ACCOUNTS_FILE).map_err(|e| e.to_string())?;
    host.world_data_files()
        .write(&path, text.as_bytes())
        .map_err(|e| e.to_string())
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt_bytes = random_bytes(16);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| e.to_string())
}

fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn password_error(cfg: &Config, password: &str, confirm: &str) -> Option<String> {
    if password.chars().count() < cfg.min_password_length {
        return Some(tr_args(
            "password_min",
            &[("min", cfg.min_password_length.to_string())],
        ));
    }
    if password.chars().count() > MAX_PASSWORD {
        return Some(tr_args(
            "password_max",
            &[("max", MAX_PASSWORD.to_string())],
        ));
    }
    if password.chars().any(char::is_whitespace) {
        return Some(tr("password_no_spaces"));
    }
    if password != confirm {
        return Some(tr("passwords_mismatch"));
    }
    None
}

fn account_in_use(host: &mut dyn ServerHost, uuid: u128, name: &str) -> bool {
    host.players().server_players().into_iter().any(|other| {
        other.uuid() != uuid
            && is_authed(other.uuid())
            && other
                .name(host)
                .is_some_and(|other_name| other_name.eq_ignore_ascii_case(name))
    })
}

fn source_player(source: &CommandSource) -> Option<PlayerRef> {
    match source {
        CommandSource::Player { player, .. } => Some(*player),
        _ => None,
    }
}

fn arg_word<'a>(invocation: &'a CommandInvocation, name: &str) -> Option<&'a str> {
    match invocation.argument(name)? {
        CommandArgumentValue::String(value) => Some(value),
        _ => None,
    }
}

fn arg_text<'a>(invocation: &'a CommandInvocation, name: &str) -> Option<&'a str> {
    match invocation.argument(name)? {
        CommandArgumentValue::String(value) => {
            let value = value.trim();
            (!value.is_empty()).then_some(value)
        }
        _ => None,
    }
}

/// Splits a greedy `<passwords:text>` into two whitespace-separated words.
fn split_two(text: &str) -> Option<(&str, &str)> {
    let mut parts = text.splitn(2, char::is_whitespace);
    let first = parts.next()?.trim();
    let second = parts.next()?.trim();
    (!first.is_empty() && !second.is_empty()).then_some((first, second))
}

fn limbo_coords() -> (i32, i32, i32) {
    with_state(|s| {
        (
            s.config.limbo_x,
            s.config.limbo_y,
            s.config.limbo_z,
        )
    })
    .unwrap_or((0, 300, 0))
}

/// Builds the sealed barrier box pending players wait in. The box is hollow:
/// a floor, a two-block air gap with walls, and a ceiling. Barrier blocks are
/// invisible and unbreakable in Survival, and the player is also invulnerable.
fn build_limbo(host: &mut dyn ServerHost, level: mod_api::LevelRef) -> bool {
    let (x, y, z) = limbo_coords();
    let (Some(barrier), Some(air)) = (
        host.block_state_id("minecraft:barrier"),
        host.block_state_id("minecraft:air"),
    ) else {
        return false;
    };
    let flags = BlockUpdateFlags::NEIGHBORS | BlockUpdateFlags::CLIENTS;
    let mut ok = true;
    for dx in -1i32..=1 {
        for dy in -1i32..=2 {
            for dz in -1i32..=1 {
                let boundary = dx.abs() == 1 || dz.abs() == 1 || dy == -1 || dy == 2;
                let state = if boundary { barrier } else { air };
                if level
                    .set_block(host, [x + dx, y + dy, z + dz], state, flags)
                    .is_err()
                {
                    ok = false;
                }
            }
        }
    }
    ok
}

fn ensure_limbo(host: &mut dyn ServerHost) -> bool {
    let (x, y, z) = limbo_coords();
    let Some(level) = host
        .levels()
        .list_levels()
        .into_iter()
        .find(|level| level.dimension_id() == "minecraft:overworld")
    else {
        with_state(|s| {
            s.limbo_ready = false;
        });
        return false;
    };
    let ok = build_limbo(host, level);
    with_state(|s| {
        // Once the box exists, later verification passes must not clear it.
        s.limbo_ready = ok || s.limbo_ready;
    });
    if !ok {
        eprintln!(
            "[login_guard] could not build the limbo box at {x} {y} {z}; \
             falling back to the world spawn. Set limbo_x/y/z in config/login_guard.toml \
             to a loaded area."
        );
    }
    ok
}

/// Whether the floor, walls and ceiling are actually there. A player's own
/// level is in place, where a level from `list_levels` may not be.
fn limbo_intact(host: &mut dyn ServerHost, player: PlayerRef) -> bool {
    let (x, y, z) = limbo_coords();
    let Some(level) = player.level(host) else {
        return false;
    };
    if level.dimension_id() != "minecraft:overworld" {
        return false;
    }
    let Some(barrier) = host.block_state_id("minecraft:barrier") else {
        return false;
    };
    let Some(air) = host.block_state_id("minecraft:air") else {
        return false;
    };
    [
        [x, y - 1, z],
        [x - 1, y, z],
        [x + 1, y, z],
        [x, y, z - 1],
        [x, y, z + 1],
        [x, y + 2, z],
    ]
    .iter()
    .all(|pos| level.block_state(host, *pos) == Some(barrier))
        && level.block_state(host, [x, y, z]) == Some(air)
        && level.block_state(host, [x, y + 1, z]) == Some(air)
}

fn world_spawn(host: &mut dyn ServerHost) -> Option<(String, [f64; 3], [f32; 2])> {
    let overworld = host
        .levels()
        .list_levels()
        .into_iter()
        .find(|level| level.dimension_id() == "minecraft:overworld")?;
    let spawn = overworld.respawn_data(host)?;
    Some((
        "minecraft:overworld".to_owned(),
        [
            f64::from(spawn.pos[0]) + 0.5,
            f64::from(spawn.pos[1]) + 0.1,
            f64::from(spawn.pos[2]) + 0.5,
        ],
        [spawn.yaw, spawn.pitch],
    ))
}

/// The sealed limbo box, or the world spawn when the box could not be built.
fn limbo(host: &mut dyn ServerHost) -> Option<(String, [f64; 3], [f32; 2])> {
    let (ready, x, y, z) = with_state(|s| {
        (
            s.limbo_ready,
            s.config.limbo_x,
            s.config.limbo_y,
            s.config.limbo_z,
        )
    })
    .unwrap_or((false, 0, 300, 0));
    if ready {
        return Some((
            "minecraft:overworld".to_owned(),
            [f64::from(x) + 0.5, f64::from(y), f64::from(z) + 0.5],
            [0.0, 0.0],
        ));
    }
    world_spawn(host)
}

fn set_mode(host: &mut dyn ServerHost, player: PlayerRef, mode: GameMode) -> bool {
    ALLOW_MODE_CHANGE.store(true, Ordering::Relaxed);
    let changed = player.set_game_mode(host, mode);
    ALLOW_MODE_CHANGE.store(false, Ordering::Relaxed);
    changed
}

/// Puts a held player in Adventure and verifies it. If the game refuses (for
/// example because another mod cancels the change), disconnect rather than
/// leave an unauthenticated player in Creative or Spectator.
fn enforce_held_mode(host: &mut dyn ServerHost, player: PlayerRef) -> bool {
    let _ = set_mode(host, player, GameMode::Adventure);
    match player.game_mode(host) {
        Some(GameMode::Adventure) => true,
        Some(mode) => {
            eprintln!(
                "[login_guard] could not put a held player in Adventure (still {mode:?}); disconnecting"
            );
            let _ = player.disconnect(
                host,
                Text::literal(tr("disconnect_session_unsecure")),
            );
            false
        }
        None => false,
    }
}

/// Max-strength darkness while a player waits at the login gate.
fn apply_darkness(host: &mut dyn ServerHost, player: PlayerRef) {
    let Some(key) = host.effect_key("minecraft:darkness") else {
        return;
    };
    let Some(living) = host.living(player.entity()) else {
        return;
    };
    if living.potion_affected(host, key) {
        return;
    }
    let effect = mod_api::ActiveEffect::new(key, -1, 255, true, false, false);
    let _ = living.add_effect(host, &effect);
}

fn clear_darkness(host: &mut dyn ServerHost, player: PlayerRef) {
    let Some(key) = host.effect_key("minecraft:darkness") else {
        return;
    };
    let Some(living) = host.living(player.entity()) else {
        return;
    };
    let _ = living.remove_effect(host, key);
}

fn hold_player(host: &mut dyn ServerHost, player: PlayerRef) {
    // Hide the unauthenticated player from everyone (level 5 is above every
    // permission level), including the tab list and join/leave tracking.
    let _ = player.hide(host, Some(5));
    let entity_id = player.entity().id() as i32;
    with_state(|s| {
        s.pending_entities.insert(entity_id);
    });
    let _ = player.entity().set_invulnerable(host, true);
    if let Some((dimension, pos, rotation)) = limbo(host) {
        let _ = player
            .entity()
            .teleport_to_level(host, &dimension, pos, Some(rotation));
    }
    // A world that was not fully loaded at startup can have only part of the
    // box. With the player standing there, its chunk is loaded, so repair it.
    if !limbo_intact(host, player)
        && let Some(level) = player.level(host)
        && level.dimension_id() == "minecraft:overworld"
    {
        let _ = build_limbo(host, level);
    }
    if !enforce_held_mode(host, player) {
        return;
    }
    apply_darkness(host, player);
}

fn restore_player(host: &mut dyn ServerHost, uuid: u128, pending: &Pending) {
    let Some(player) = host.player(uuid) else {
        return;
    };
    if pending.restore_position {
        let mut dimension = pending.dimension.clone();
        let mut position = pending.position;
        let mut rotation = pending.rotation;
        // A hard crash can save a held player at the limbo box. Do not release
        // them back into the sealed box after login.
        let (lx, ly, lz) = limbo_coords();
        // A held player can drift or fall a little out of the 3x3x4 box (the
        // Bedrock proxy relays their movement), so treat a wide vertical band
        // around the box as limbo. Without this, a session that crashed while
        // held saves the limbo spot and the next login restores it forever.
        let near_limbo = dimension == "minecraft:overworld"
            && (position[0] - (f64::from(lx) + 0.5)).abs() <= 2.5
            && (position[2] - (f64::from(lz) + 0.5)).abs() <= 2.5
            && position[1] >= f64::from(ly) - 32.0
            && position[1] <= f64::from(ly) + 8.0;
        if near_limbo && let Some((dim, pos, rot)) = world_spawn(host) {
            dimension = dim;
            position = pos;
            rotation = rot;
        }
        let moved = player.entity().teleport_to_level(
            host,
            &dimension,
            position,
            Some(rotation),
        );
        if !moved {
            let _ = player
                .entity()
                .teleport_to(host, position, Some(rotation));
        }
    }
    let _ = set_mode(host, player, pending.game_mode);
    let _ = player
        .entity()
        .set_invulnerable(host, pending.invulnerable);
    let _ = player.hide(host, None);
    clear_darkness(host, player);
    let entity_id = player.entity().id() as i32;
    with_state(|s| {
        s.pending_entities.remove(&entity_id);
    });
}

fn prompt(host: &mut dyn ServerHost, uuid: u128, has_account: bool) {
    if has_account {
        tell(
            host,
            uuid,
            &tr("prompt_login"),
        );
    } else {
        tell(
            host,
            uuid,
            &tr("prompt_register"),
        );
    }
}

#[derive(Default)]
struct LoginGuard;

#[mod_api::horizon_mod]
impl Hooks for LoginGuard {
    fn server_started(
        &self,
        host: &mut dyn ServerHost,
        _event: &mut mod_api::ServerStartedEvent,
    ) {
        let config = load_config(host);
        ensure_lang_files(host);
        install_lang(host, &config.language);
        let (accounts, accounts_broken) = match load_accounts(host) {
            Ok(accounts) => (accounts, None),
            Err(error) => {
                eprintln!(
                    "[login_guard] the account file did not load: {error}. \
                     Account changes are refused until it is fixed and /auth reload succeeds."
                );
                (HashMap::new(), Some(error))
            }
        };
        eprintln!(
            "[login_guard] loaded {} account(s); {}.",
            accounts.len(),
            if config.require_code {
                "registration code required"
            } else {
                "open registration (no code)"
            }
        );
        *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(State {
            config,
            accounts,
            pending: HashMap::new(),
            authed: HashSet::new(),
            joining: HashMap::new(),
            respawn_pending: Vec::new(),
            pending_entities: HashSet::new(),
            limbo_ready: false,
            accounts_broken,
            login_failures: HashMap::new(),
            ip_cooldown: HashMap::new(),
            tick: 0,
        });
        ensure_limbo(host);
    }

    // State is replaced in `server_started`. Do not clear it in
    // `server_stopping`: that runs before `player_leaving`, which still needs
    // the pending entries to restore players before the final save.

    fn register_commands(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::RegisterCommandsEvent<'_>,
    ) {
        event.commands.push(Command::new("login <password:text>"));
        event
            .commands
            .push(Command::new("register <passwords:text>"));
        event.commands.push(Command::new("logout"));
        event
            .commands
            .push(Command::new("changepassword <passwords:text>"));
        event
            .commands
            .push(Command::op("auth reset <player:word>", 4));
        event
            .commands
            .push(Command::op("auth unregister <player:word>", 4));
        event
            .commands
            .push(Command::op("auth register <player:word> <password:text>", 4));
        event.commands.push(Command::op("auth code", 4));
        event
            .commands
            .push(Command::op("auth setcode <code:word>", 4));
        event.commands.push(Command::op("auth list", 4));
        event.commands.push(Command::op("auth reload", 4));
        event
            .commands
            .push(Command::op("auth lang [language:word]", 4));
    }

    fn player_login(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerLoginEvent<'_>,
    ) -> Flow {
        // Horizon's network layer can kick an existing session for a duplicate
        // UUID before this hook runs ("You logged in from another location"),
        // so the mod cannot stop that pre-auth kick. This check does refuse a
        // second login that races before either is placed, and the timeout
        // keeps a never-placed login from blocking the name forever. A proxy,
        // a whitelist, or a server-core change is needed for the kick itself.
        let now = with_state(|s| s.tick).unwrap_or(0);
        let already_online = host.player(event.player).is_some();
        let inserted = with_state(|s| {
            if s.joining
                .get(&event.player)
                .is_some_and(|deadline| *deadline > now)
            {
                return false;
            }
            s.joining
                .insert(event.player, now.saturating_add(JOINING_TIMEOUT_TICKS));
            true
        })
        .unwrap_or(false);
        if already_online || !inserted {
            *event.reason = Some(Text::literal(tr("disconnect_duplicate_login")));
            return Flow::Cancel;
        }
        Flow::Continue
    }

    fn player_logged_in(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerLoggedInEvent<'_>,
    ) {
        let uuid = event.player;
        let name = event.name.to_owned();
        let key = name.to_lowercase();
        let has_account =
            with_state(|s| s.accounts.contains_key(&key)).unwrap_or(false);

        let Some(player) = host.player(uuid) else {
            return;
        };
        // `server_tick` may already have saved their real state and moved them
        // to the limbo box before the first damage tick.
        if with_state(|s| s.pending.contains_key(&uuid)).unwrap_or(false) {
            hold_player(host, player);
            prompt(host, uuid, has_account);
            return;
        }
        let game_mode = player.game_mode(host).unwrap_or(GameMode::Survival);
        let invulnerable = player
            .entity()
            .permanently_invulnerable(host)
            .unwrap_or(false);
        let position = player
            .entity()
            .position(host)
            .unwrap_or([0.0, 64.0, 0.0]);
        let dimension = player
            .dimension(host)
            .map(|d| d.to_string())
            .unwrap_or_else(|| "minecraft:overworld".to_owned());
        let rotation = player.entity().rotation(host).unwrap_or([0.0, 0.0]);
        let joined_tick = with_state(|s| s.tick).unwrap_or(0);

        with_state(|s| {
            s.authed.remove(&uuid);
            s.joining.remove(&uuid);
            s.pending.insert(
                uuid,
                Pending {
                    name,
                    game_mode,
                    invulnerable,
                    position,
                    dimension,
                    rotation,
                    joined_tick,
                    last_reminder_tick: joined_tick,
                    locked_until_tick: 0,
                    restore_position: true,
                },
            );
        });

        hold_player(host, player);
        prompt(host, uuid, has_account);
    }

    fn player_leaving(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerLeavingEvent<'_>,
    ) {
        // The held mode is Adventure. If they leave before logging in, put their
        // real mode back before Horizon saves them, so a later join does not
        // mistake the held mode for their own.
        let uuid = event.player;
        with_state(|s| {
            s.joining.remove(&uuid);
        });
        let Some(pending) = with_state(|s| s.pending.get(&uuid).cloned()).flatten() else {
            return;
        };
        // Put them back where they really were, with their real mode, before
        // Horizon saves them. Otherwise the limbo spawn would become their
        // saved position and Adventure their saved mode.
        restore_player(host, uuid, &pending);
        with_state(|s| {
            s.pending.remove(&uuid);
            s.authed.remove(&uuid);
            s.respawn_pending.retain(|queued| *queued != uuid);
        });
    }

    fn player_logged_out(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerLoggedOutEvent<'_>,
    ) {
        // A newer session with the same UUID may already be online. Its
        // logout event must not clear the new session's state.
        if host.player(event.player).is_some() {
            return;
        }
        let uuid = event.player;
        let online: HashSet<i32> = host
            .players()
            .server_players()
            .iter()
            .map(|p| p.entity().id() as i32)
            .collect();
        with_state(|s| {
            s.pending.remove(&uuid);
            s.authed.remove(&uuid);
            s.joining.remove(&uuid);
            s.respawn_pending.retain(|queued| *queued != uuid);
            s.pending_entities.retain(|id| online.contains(id));
        });
    }

    fn player_died(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerDiedEvent<'_>,
    ) {
        let uuid = event.player;
        with_state(|s| {
            if (s.pending.contains_key(&uuid) || s.joining.contains_key(&uuid))
                && !s.respawn_pending.contains(&uuid)
            {
                s.respawn_pending.push(uuid);
            }
        });
    }

    fn living_incoming_damage(
        &self,
        _level: &mut dyn mod_api::LevelRandomHost,
        event: &mut mod_api::LivingIncomingDamageEvent<'_>,
    ) -> Flow {
        if with_state(|s| s.pending_entities.contains(&event.entity)).unwrap_or(false) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_respawned(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerRespawnedEvent<'_>,
    ) {
        let uuid = event.player;
        let Some(mut pending) = with_state(|s| s.pending.get(&uuid).cloned()).flatten() else {
            return;
        };
        let Some(player) = host.player(uuid) else {
            return;
        };
        // Release them at the respawn point (usually the world spawn) after
        // login, not back at the place that killed them.
        pending.restore_position = true;
        pending.position = player
            .entity()
            .position(host)
            .unwrap_or(pending.position);
        pending.dimension = player
            .dimension(host)
            .map(|d| d.to_string())
            .unwrap_or(pending.dimension);
        pending.rotation = player.entity().rotation(host).unwrap_or(pending.rotation);
        pending.locked_until_tick = 0;
        with_state(|s| {
            s.pending.insert(uuid, pending);
            s.joining.remove(&uuid);
            s.respawn_pending.retain(|queued| *queued != uuid);
        });
        hold_player(host, player);
        tell(
            host,
            uuid,
            &tr("prompt_respawn"),
        );
    }

    fn player_move(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerMoveEvent,
    ) -> Flow {
        if !is_pending(event.player) {
            return Flow::Continue;
        }
        // Let a player who joined in mid-air fall, so the server's floating check
        // does not kick them. Block horizontal drift and jumping.
        let drifted = event.to[0] != event.from[0] || event.to[2] != event.from[2];
        let rose = event.to[1] > event.from[1];
        if drifted || rose {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn server_chat(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::ServerChatEvent<'_>,
    ) -> Flow {
        if !is_pending(event.player) {
            return Flow::Continue;
        }
        event.replies.push(Text::literal(tr("chat_locked")));
        Flow::Cancel
    }

    fn player_game_mode_changed(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerGameModeChangedEvent<'_>,
    ) -> Flow {
        if ALLOW_MODE_CHANGE.load(Ordering::Relaxed) {
            return Flow::Continue;
        }
        if is_pending(event.player) {
            // F3+F4 must not let a held player become Creative or Spectator.
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn item_consumption_teleport(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::ItemConsumptionTeleportEvent<'_>,
    ) -> Flow {
        if with_state(|s| s.pending_entities.contains(&(event.consumer.id() as i32)))
            .unwrap_or(false)
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn ender_pearl_teleport(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::EnderPearlTeleportEvent<'_>,
    ) -> Flow {
        if with_state(|s| s.pending_entities.contains(&(event.owner.id() as i32)))
            .unwrap_or(false)
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_toggle_flight(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerToggleFlightEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_command(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerCommandEvent<'_>,
    ) -> Flow {
        if !is_pending(event.player) {
            return Flow::Continue;
        }
        let root = event
            .command
            .split_whitespace()
            .next()
            .unwrap_or_default();
        if matches!(root, "login" | "register" | "logout") {
            return Flow::Continue;
        }
        // Operators are held too. A pending op must not reach /auth: in
        // offline mode, joining with an op's name grants the op's level, so
        // allowing it would let an impersonator reset accounts and change the
        // registration code without knowing the password.
        event.replies.push(Text::literal(tr("commands_locked")));
        Flow::Cancel
    }

    fn container_opened(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::ContainerOpenedEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            event.cancelled = true;
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn break_block(
        &self,
        host: &mut dyn ServerHost,
        _event: &mut mod_api::BreakBlockEvent<'_>,
    ) -> Flow {
        if host
            .players()
            .acting_player()
            .is_some_and(|p| is_pending(p.uuid()))
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn attack_entity(
        &self,
        host: &mut dyn ServerHost,
        _event: &mut mod_api::AttackEntityEvent<'_>,
    ) -> Flow {
        if host
            .players()
            .acting_player()
            .is_some_and(|p| is_pending(p.uuid()))
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn right_click_block(
        &self,
        host: mod_api::HostSide<'_>,
        event: &mut mod_api::RightClickBlockEvent<'_>,
    ) -> Flow {
        if matches!(host, mod_api::HostSide::Server(_)) && is_pending(event.click.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn use_item_on_block(
        &self,
        host: mod_api::HostSide<'_>,
        event: &mut mod_api::UseItemOnBlockEvent<'_>,
    ) -> Flow {
        if matches!(host, mod_api::HostSide::Server(_)) && is_pending(event.click.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn item_toss(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::ItemTossEvent,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn right_click_item(
        &self,
        host: mod_api::HostSide<'_>,
        event: &mut mod_api::RightClickItemEvent<'_>,
    ) -> Flow {
        if matches!(host, mod_api::HostSide::Server(_)) && is_pending(event.click.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn left_click_block(
        &self,
        host: &mut dyn ServerHost,
        _event: &mut mod_api::LeftClickBlockEvent,
    ) -> Flow {
        if host
            .players()
            .acting_player()
            .is_some_and(|p| is_pending(p.uuid()))
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn entity_interact(
        &self,
        host: mod_api::HostSide<'_>,
        _event: &mut mod_api::EntityInteractEvent<'_>,
    ) -> Option<mod_api::InteractionResult> {
        if let mod_api::HostSide::Server(server) = host
            && server
                .players()
                .acting_player()
                .is_some_and(|p| is_pending(p.uuid()))
        {
            return Some(mod_api::InteractionResult::Consume);
        }
        None
    }

    fn entity_interact_specific(
        &self,
        host: &mut dyn ServerHost,
        _event: &mut mod_api::EntityInteractSpecificEvent<'_>,
    ) -> Flow {
        if host
            .players()
            .acting_player()
            .is_some_and(|p| is_pending(p.uuid()))
        {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn item_picked_up(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::ItemPickedUpEvent<'_>,
    ) {
        if is_pending(event.player) {
            *event.can_pickup = mod_api::TriState::False;
        }
    }

    fn player_pick_item(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerPickItemEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_bed_enter(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerBedEnterEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_set_spawn(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerSetSpawnEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_teleport_end_gateway(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerTeleportEndGatewayEvent<'_>,
    ) -> Flow {
        if is_pending(event.player) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn player_passage_cross(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut mod_api::PlayerPassageCrossEvent,
    ) -> Flow {
        if is_pending(event.player.uuid()) {
            Flow::Cancel
        } else {
            Flow::Continue
        }
    }

    fn server_tick(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::ServerTickEvent<'_>,
    ) {
        // This hook fires at both the start and the end of a server tick. Advance
        // the clock only at the start, or every second would count twice.
        if !matches!(
            event.phase,
            mod_api::ServerTickPhase::ServerTickStart {
                world_running: true
            }
        ) {
            return;
        }

        let needs_limbo = with_state(|s| {
            !s.limbo_ready && s.tick % TICKS_PER_SECOND == 0
        })
        .unwrap_or(false);
        if needs_limbo {
            ensure_limbo(host);
        }

        // A player can be placed before `player_logged_in` runs. At the start
        // of the tick, before any level ticks, save their real state and move
        // them to the limbo box.
        let now = with_state(|s| s.tick).unwrap_or(0);
        let joining: Vec<(u128, u64)> = with_state(|s| {
            s.joining
                .iter()
                .map(|(uuid, deadline)| (*uuid, *deadline))
                .collect()
        })
        .unwrap_or_default();
        for (uuid, deadline) in joining {
            let Some(player) = host.player(uuid) else {
                // A login that failed before placement never reaches
                // `player_logged_out`; prune it rather than retrying forever.
                if now >= deadline {
                    with_state(|s| {
                        s.joining.remove(&uuid);
                    });
                }
                continue;
            };
            let already = with_state(|s| s.pending.contains_key(&uuid)).unwrap_or(false);
            if !already {
                let name = player.name(host).unwrap_or_default();
                let game_mode = player.game_mode(host).unwrap_or(GameMode::Survival);
                let invulnerable = player
                    .entity()
                    .permanently_invulnerable(host)
                    .unwrap_or(false);
                let position = player
                    .entity()
                    .position(host)
                    .unwrap_or([0.0, 64.0, 0.0]);
                let dimension = player
                    .dimension(host)
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "minecraft:overworld".to_owned());
                let rotation = player.entity().rotation(host).unwrap_or([0.0, 0.0]);
                let joined_tick = with_state(|s| s.tick).unwrap_or(0);
                with_state(|s| {
                    s.pending.entry(uuid).or_insert(Pending {
                        name,
                        game_mode,
                        invulnerable,
                        position,
                        dimension,
                        rotation,
                        joined_tick,
                        last_reminder_tick: joined_tick,
                        locked_until_tick: 0,
                        restore_position: true,
                    });
                    s.joining.remove(&uuid);
                });
            } else {
                with_state(|s| {
                    s.joining.remove(&uuid);
                });
            }
            hold_player(host, player);
        }

        let Some((tick, timeout_ticks, reminder_ticks)) = with_state(|s| {
            s.tick = s.tick.saturating_add(1);
            (
                s.tick,
                s.config.login_timeout_seconds.saturating_mul(TICKS_PER_SECOND),
                s.config.reminder_seconds.saturating_mul(TICKS_PER_SECOND),
            )
        }) else {
            return;
        };

        let mut reminders = Vec::new();
        let mut kicks = Vec::new();
        with_state(|s| {
            for (uuid, pending) in s.pending.iter_mut() {
                if tick.saturating_sub(pending.joined_tick) > timeout_ticks {
                    kicks.push((*uuid, pending.name.clone()));
                    continue;
                }
                if tick.saturating_sub(pending.last_reminder_tick) >= reminder_ticks {
                    pending.last_reminder_tick = tick;
                    reminders.push((*uuid, pending.name.clone(), pending.locked_until_tick));
                }
            }
        });

        let respawn_due =
            with_state(|s| std::mem::take(&mut s.respawn_pending)).unwrap_or_default();
        for uuid in respawn_due {
            if let Some(player) = host.player(uuid) {
                let _ = player.respawn(host);
            }
        }

        for (uuid, _name, locked_until) in reminders {
            if locked_until > tick {
                let seconds = (locked_until - tick) / TICKS_PER_SECOND;
                tell(
                    host,
                    uuid,
                    &tr_args("locked_out_seconds", &[("seconds", seconds.to_string())]),
                );
            } else {
                tell(host, uuid, &tr("prompt_login_or_register"));
            }
        }

        if tick % TICKS_PER_SECOND == 0 {
            let (pending, limbo_ready) = with_state(|s| {
                (
                    s.pending.keys().copied().collect::<Vec<_>>(),
                    s.limbo_ready,
                )
            })
            .unwrap_or_default();
            for uuid in pending {
                if let Some(player) = host.player(uuid) {
                    if limbo_ready {
                        // Move them into the sealed box if they were held
                        // before it existed.
                        hold_player(host, player);
                    } else {
                        if !enforce_held_mode(host, player) {
                            continue;
                        }
                        let _ = player.entity().set_invulnerable(host, true);
                    }
                }
            }
        }

        for (uuid, name) in kicks {
            if let Some(player) = host.player(uuid) {
                let line = tr_args("kick_login_timeout", &[("name", name)]);
                let _ = player.disconnect(host, Text::literal(line));
            }
            // `player_leaving` restores the real mode and removes the pending entry
            // before Horizon saves the player; removing it here would leave them held.
        }

        if tick % (TICKS_PER_SECOND * 60) == 0 {
            with_state(|s| {
                let now = s.tick;
                let day = 86_400u64.saturating_mul(TICKS_PER_SECOND);
                s.login_failures.retain(|_, attempts| {
                    attempts.locked_until_tick > now
                        || (attempts.failures > 0
                            && now.saturating_sub(attempts.last_tick) < day)
                });
                s.ip_cooldown.retain(|_, next| *next > now);
            });
        }
    }

    fn run_mod_command(
        &self,
        host: &mut dyn ServerHost,
        event: &mut mod_api::RunModCommandEvent<'_>,
    ) -> Flow {
        let literals: Vec<&str> = event.command.literals.iter().map(String::as_str).collect();
        match literals.as_slice() {
            ["login"] => {
                handle_login(host, event.source, event.command);
                Flow::Cancel
            }
            ["register"] => {
                handle_register(host, event.source, event.command);
                Flow::Cancel
            }
            ["logout"] => {
                handle_logout(host, event.source);
                Flow::Cancel
            }
            ["changepassword"] => {
                handle_change_password(host, event.source, event.command);
                Flow::Cancel
            }
            ["auth", rest @ ..] => {
                handle_auth(host, event.source, event.command, rest);
                Flow::Cancel
            }
            _ => Flow::Continue,
        }
    }
}

fn handle_login(host: &mut dyn ServerHost, source: &CommandSource, invocation: &CommandInvocation) {
    let Some(player) = source_player(source) else {
        feedback(host, &tr("only_player_login"));
        return;
    };
    let uuid = player.uuid();
    if is_authed(uuid) {
        feedback(host, &tr("already_logged_in"));
        return;
    }
    if refuse_if_accounts_broken(host) {
        return;
    }
    let Some(pending) = with_state(|s| s.pending.get(&uuid).cloned()).flatten() else {
        feedback(host, &tr("session_expired"));
        return;
    };
    let Some(password) = arg_text(invocation, "password") else {
        feedback(host, &tr("usage_login"));
        return;
    };

    let key = pending.name.to_lowercase();
    let (tick, attempts, max_attempts) = with_state(|s| {
        (
            s.tick,
            s.login_failures.get(&key).copied().unwrap_or_default(),
            s.config.max_attempts,
        )
    })
    .unwrap_or((0, Attempts::default(), 5));
    if attempts.locked_until_tick > tick {
        let seconds = (attempts.locked_until_tick - tick) / TICKS_PER_SECOND;
        with_state(|s| {
            if let Some(pending) = s.pending.get_mut(&uuid) {
                pending.locked_until_tick = attempts.locked_until_tick;
            }
        });
        feedback(
            host,
            &tr_args("too_many_try_again", &[("seconds", seconds.to_string())]),
        );
        return;
    }

    if !ip_cooldown_ok(host, player) {
        feedback(host, &tr("wait_a_moment"));
        return;
    }
    if password.chars().count() > MAX_PASSWORD {
        login_failed(host, uuid, &key, max_attempts);
        return;
    }

    let Some(account) = with_state(|s| s.accounts.get(&key).cloned()).flatten() else {
        login_failed(host, uuid, &key, max_attempts);
        return;
    };

    if verify_password(password, &account.hash) {
        if account_in_use(host, uuid, &pending.name) {
            feedback(host, &tr("account_in_use"));
            return;
        }
        let pending = with_state(|s| {
            s.login_failures.remove(&key);
            s.authed.insert(uuid);
            s.pending.remove(&uuid)
        })
        .flatten()
        .unwrap_or(pending);
        restore_player(host, uuid, &pending);
        tell(host, uuid, &tr("logged_in_welcome"));
        return;
    }

    login_failed(host, uuid, &key, max_attempts);
}

fn handle_register(
    host: &mut dyn ServerHost,
    source: &CommandSource,
    invocation: &CommandInvocation,
) {
    let Some(player) = source_player(source) else {
        feedback(host, &tr("only_player_register"));
        return;
    };
    let uuid = player.uuid();
    if is_authed(uuid) {
        feedback(host, &tr("already_logged_in"));
        return;
    }
    if refuse_if_accounts_broken(host) {
        return;
    }
    let Some(pending) = with_state(|s| s.pending.get(&uuid).cloned()).flatten() else {
        feedback(host, &tr("session_expired"));
        return;
    };
    // In offline mode an operator's name already carries op permission before
    // login. Open registration must never let that name self-register.
    if player.permission_level(host).unwrap_or(0) >= 3
        || source.permission() >= PermissionLevel::Admins
    {
        feedback(
            host,
            &tr("privileged_name"),
        );
        return;
    }
    if !ip_cooldown_ok(host, player) {
        feedback(host, &tr("wait_a_moment"));
        return;
    }
    let key = pending.name.to_lowercase();
    let (cfg, exists) = with_state(|s| {
        (
            s.config.clone(),
            s.accounts.contains_key(&key),
        )
    })
    .unwrap_or((Config::default(), false));
    if exists {
        feedback(host, &tr("name_has_account"));
        return;
    }
    let usage = if cfg.require_code {
        tr("usage_register_code")
    } else {
        tr("usage_register")
    };
    let Some(passwords) = arg_text(invocation, "passwords") else {
        feedback(host, &usage);
        return;
    };
    // Open registration (the default) treats the whole argument as the two
    // passwords. With require_code on, the first word is the code instead.
    let passwords = if cfg.require_code {
        let Some((code, rest)) = passwords.split_once(char::is_whitespace) else {
            feedback(host, &usage);
            return;
        };
        if !code.trim().eq_ignore_ascii_case(&cfg.registration_code) {
            feedback(host, &tr("invalid_code"));
            return;
        }
        rest.trim()
    } else {
        passwords
    };
    let Some((password, confirm)) = split_two(passwords) else {
        feedback(host, &usage);
        return;
    };

    if let Some(error) = password_error(&cfg, password, confirm) {
        feedback(host, &error);
        return;
    }

    let hash = match hash_password(password) {
        Ok(hash) => hash,
        Err(e) => {
            feedback(host, &tr_args("hash_error", &[("error", e)]));
            return;
        }
    };
    let account = Account {
        name: pending.name.clone(),
        uuid,
        hash,
        created: now_secs(),
    };

    let mut accounts = with_state(|s| s.accounts.clone()).unwrap_or_default();
    accounts.insert(key.clone(), account.clone());
    if let Err(e) = save_accounts(host, &accounts) {
        feedback(host, &tr_args("save_account_error", &[("error", e)]));
        return;
    }
    let pending = with_state(|s| {
        s.accounts.insert(key.clone(), account);
        s.login_failures.remove(&key);
        s.authed.insert(uuid);
        s.pending.remove(&uuid)
    })
    .flatten()
    .unwrap_or(pending);
    restore_player(host, uuid, &pending);
    tell(
        host,
        uuid,
        &tr("registered"),
    );
}

fn handle_logout(host: &mut dyn ServerHost, source: &CommandSource) {
    let Some(player) = source_player(source) else {
        feedback(host, &tr("only_player_logout"));
        return;
    };
    let uuid = player.uuid();
    if !is_authed(uuid) {
        feedback(host, &tr("not_logged_in"));
        return;
    }
    with_state(|s| {
        s.authed.remove(&uuid);
        s.pending.remove(&uuid);
    });
    if let Some(player) = host.player(uuid) {
        let _ = player.disconnect(host, Text::literal(tr("disconnect_logged_out")));
    }
}

fn handle_change_password(
    host: &mut dyn ServerHost,
    source: &CommandSource,
    invocation: &CommandInvocation,
) {
    let Some(player) = source_player(source) else {
        feedback(host, &tr("only_player_changepassword"));
        return;
    };
    let uuid = player.uuid();
    if !is_authed(uuid) {
        feedback(host, &tr("log_in_first"));
        return;
    }
    if refuse_if_accounts_broken(host) {
        return;
    }
    let Some(passwords) = arg_text(invocation, "passwords") else {
        feedback(host, &tr("usage_changepassword"));
        return;
    };
    let Some((old, new)) = split_two(passwords) else {
        feedback(host, &tr("usage_changepassword"));
        return;
    };
    let Some(name) = player.name(host) else {
        feedback(host, &tr("could_not_read_name"));
        return;
    };
    if !ip_cooldown_ok(host, player) {
        feedback(host, &tr("wait_a_moment"));
        return;
    }
    let key = name.to_lowercase();
    let Some(account) = with_state(|s| s.accounts.get(&key).cloned()).flatten() else {
        feedback(host, &tr("no_account_found"));
        return;
    };
    if !verify_password(old, &account.hash) {
        feedback(host, &tr("wrong_current_password"));
        return;
    }
    let cfg = with_state(|s| s.config.clone()).unwrap_or_default();
    if let Some(error) = password_error(&cfg, new, new) {
        feedback(host, &error);
        return;
    }
    let hash = match hash_password(new) {
        Ok(hash) => hash,
        Err(e) => {
            feedback(host, &tr_args("hash_error", &[("error", e)]));
            return;
        }
    };
    let mut updated = account.clone();
    updated.hash = hash;
    let mut accounts = with_state(|s| s.accounts.clone()).unwrap_or_default();
    accounts.insert(key.clone(), updated.clone());
    if let Err(e) = save_accounts(host, &accounts) {
        feedback(host, &tr_args("save_password_error", &[("error", e)]));
        return;
    }
    with_state(|s| {
        s.accounts.insert(key, updated);
    });
    feedback(host, &tr("password_changed"));
}

fn handle_auth(
    host: &mut dyn ServerHost,
    source: &CommandSource,
    invocation: &CommandInvocation,
    rest: &[&str],
) {
    if source.permission() < PermissionLevel::Owners {
        feedback(host, &tr("auth_no_permission"));
        return;
    }
    match rest {
        ["reset"] | ["unregister"] => {
            if refuse_if_accounts_broken(host) {
                return;
            }
            let Some(name) = arg_word(invocation, "player") else {
                feedback(host, &tr("usage_auth_reset"));
                return;
            };
            let key = name.to_lowercase();
            let mut accounts = with_state(|s| s.accounts.clone()).unwrap_or_default();
            let removed = accounts.remove(&key).is_some();
            if !removed {
                feedback(host, &tr_args("no_account_for", &[("name", name.to_owned())]));
                return;
            }
            if let Err(e) = save_accounts(host, &accounts) {
                feedback(host, &tr_args("save_error", &[("error", e)]));
                return;
            }
            with_state(|s| {
                s.accounts.remove(&key);
                s.login_failures.remove(&key);
            });
            if let Some(target) = host.players().player_by_name(name) {
                let target_uuid = target.uuid();
                with_state(|s| {
                    s.authed.remove(&target_uuid);
                });
                let _ = target.disconnect(
                    host,
                    Text::literal(tr("disconnect_account_reset")),
                );
            }
            feedback(host, &tr_args("account_reset_for", &[("name", name.to_owned())]));
        }
        ["register"] => {
            if refuse_if_accounts_broken(host) {
                return;
            }
            let Some(name) = arg_word(invocation, "player") else {
                feedback(host, &tr("usage_auth_register"));
                return;
            };
            let Some(password) = arg_text(invocation, "password") else {
                feedback(host, &tr("usage_auth_register"));
                return;
            };
            let key = name.to_lowercase();
            if with_state(|s| s.accounts.contains_key(&key)).unwrap_or(false) {
                feedback(host, &tr_args("account_exists_for", &[("name", name.to_owned())]));
                return;
            }
            let cfg = with_state(|s| s.config.clone()).unwrap_or_default();
            if let Some(error) = password_error(&cfg, password, password) {
                feedback(host, &error);
                return;
            }
            let online = host.players().player_by_name(name);
            let (canonical, uuid) = online
                .and_then(|p| p.name(host).map(|n| (n, p.uuid())))
                .unwrap_or_else(|| (name.to_owned(), 0));
            let hash = match hash_password(password) {
                Ok(hash) => hash,
                Err(e) => {
                    feedback(host, &tr_args("hash_error", &[("error", e)]));
                    return;
                }
            };
            let account = Account {
                name: canonical,
                uuid,
                hash,
                created: now_secs(),
            };
            let mut accounts = with_state(|s| s.accounts.clone()).unwrap_or_default();
            accounts.insert(key.clone(), account.clone());
            if let Err(e) = save_accounts(host, &accounts) {
                feedback(host, &tr_args("save_error", &[("error", e)]));
                return;
            }
            with_state(|s| {
                s.accounts.insert(key.clone(), account);
                s.login_failures.remove(&key);
            });
            feedback(host, &tr_args("account_created_for", &[("name", name.to_owned())]));
        }
        ["code"] => {
            let code = with_state(|s| s.config.registration_code.clone()).unwrap_or_default();
            feedback(host, &tr_args("registration_code", &[("code", code)]));
        }
        ["setcode"] => {
            let Some(code) = arg_word(invocation, "code") else {
                feedback(host, &tr("usage_auth_setcode"));
                return;
            };
            if code.len() < 8 || code.len() > 32 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
                feedback(host, &tr("code_format"));
                return;
            }
            let mut cfg = with_state(|s| s.config.clone()).unwrap_or_default();
            cfg.registration_code = code.to_owned();
            save_config(host, &cfg);
            with_state(|s| {
                s.config.registration_code = code.to_owned();
            });
            feedback(host, &tr_args("code_set", &[("code", code.to_owned())]));
        }
        ["list"] => {
            let names: Vec<String> = with_state(|s| {
                let mut names: Vec<String> =
                    s.accounts.values().map(|a| a.name.clone()).collect();
                names.sort();
                names
            })
            .unwrap_or_default();
            if names.is_empty() {
                feedback(host, &tr("no_accounts"));
            } else {
                feedback(host, &tr_args("accounts_list", &[("count", names.len().to_string()), ("names", names.join(", "))]));
            }
        }
        ["lang"] => {
            let Some(code) = arg_word(invocation, "language") else {
                let languages = available_languages(&*host).join(", ");
                let current = current_language();
                feedback(
                    host,
                    &tr_args(
                        "lang_list",
                        &[("languages", languages), ("current", current)],
                    ),
                );
                return;
            };
            let Some(code) = normalize_language_code(code) else {
                let languages = available_languages(&*host).join(", ");
                feedback(
                    host,
                    &tr_args(
                        "lang_unknown",
                        &[("code", code.to_owned()), ("languages", languages)],
                    ),
                );
                return;
            };
            let path = lang_dir(&*host).join(format!("{code}.lang"));
            if !path.exists() && builtin_lang(&code).is_none() {
                let languages = available_languages(&*host).join(", ");
                feedback(
                    host,
                    &tr_args(
                        "lang_unknown",
                        &[("code", code.clone()), ("languages", languages)],
                    ),
                );
                return;
            }
            let mut cfg = with_state(|s| s.config.clone()).unwrap_or_default();
            cfg.language = code.clone();
            save_config(host, &cfg);
            with_state(|s| {
                s.config.language = code.clone();
            });
            install_lang(&*host, &code);
            feedback(host, &tr_args("lang_set", &[("code", code)]));
        }
        ["reload"] => {
            let cfg = load_config(host);
            ensure_lang_files(host);
            install_lang(host, &cfg.language);
            let code = cfg.registration_code.clone();
            let loaded = load_accounts(host);
            let (accounts, broken) = match loaded {
                Ok(accounts) => (Some(accounts), None),
                Err(error) => (None, Some(error)),
            };
            with_state(|s| {
                s.config = cfg;
                if let Some(accounts) = accounts {
                    s.accounts = accounts;
                    s.accounts_broken = None;
                } else {
                    s.accounts_broken = broken.clone();
                }
            });
            ensure_limbo(host);
            match broken {
                Some(error) => feedback(
                    host,
                    &tr_args("config_reload_failed", &[("error", error)]),
                ),
                None => feedback(
                    host,
                    &tr_args("config_reloaded_code", &[("code", code)]),
                ),
            }
        }
        _ => feedback(
            host,
            &tr("usage_auth"),
        ),
    }
}
