//! Guards the Tauri ACL configuration required for the frontend to use core APIs.
//!
//! Tauri 2 always enforces the ACL on core plugin commands (`plugin:event|listen`,
//! `plugin:webview|*`, `plugin:window|*`, ...), and the ACL is default-deny. The app's
//! own commands (`select_file`, `get_file_info`, ...) are only enforced once an app
//! permission manifest exists, which is why a missing capability file silently broke
//! `listen()` — and therefore native drag & drop plus progress events — while the
//! "Browse" button kept working.
//!
//! These tests fail loudly if the capability is removed, renamed, or if it stops
//! matching the window label declared in `tauri.conf.json`.

use serde_json::Value;
use std::path::{Path, PathBuf};

fn src_tauri_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: &Path) -> Value {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {} as JSON: {e}", path.display()))
}

fn default_capability() -> Value {
    read_json(&src_tauri_dir().join("capabilities").join("default.json"))
}

fn permissions(capability: &Value) -> Vec<String> {
    capability["permissions"]
        .as_array()
        .expect("capability must declare a `permissions` array")
        .iter()
        .map(|p| {
            p.as_str()
                .map(str::to_string)
                // permissions may also be objects: { "identifier": "...", "allow": [...] }
                .or_else(|| p["identifier"].as_str().map(str::to_string))
                .expect("permission entry must be a string or have an `identifier`")
        })
        .collect()
}

#[test]
fn test_capability_file_exists() {
    let path = src_tauri_dir().join("capabilities").join("default.json");
    assert!(
        path.is_file(),
        "missing {}: without a capability the ACL denies every core command, \
         including `plugin:event|listen` used by drag & drop and progress events",
        path.display()
    );
}

#[test]
fn test_capability_grants_core_default() {
    let capability = default_capability();
    let permissions = permissions(&capability);

    assert!(
        permissions.iter().any(|p| p == "core:default"),
        "capability must grant `core:default` (or at least `core:event:default`) so the \
         frontend can call `listen()`; found {permissions:?}"
    );
}

#[test]
fn test_capability_targets_configured_window_labels() {
    let capability = default_capability();
    let config = read_json(&src_tauri_dir().join("tauri.conf.json"));

    let granted: Vec<&str> = capability["windows"]
        .as_array()
        .expect("capability must declare a `windows` array")
        .iter()
        .map(|w| w.as_str().expect("window label must be a string"))
        .collect();
    assert!(
        !granted.is_empty(),
        "capability must target at least one window label"
    );

    let configured = config["app"]["windows"]
        .as_array()
        .expect("tauri.conf.json must declare app.windows");

    for window in configured {
        let label = window["label"]
            .as_str()
            .expect("every configured window needs an explicit label");
        assert!(
            granted.iter().any(|pattern| glob_matches(pattern, label)),
            "window `{label}` from tauri.conf.json is not covered by the capability \
             windows {granted:?}; its webview would be denied all core commands"
        );
    }
}

#[test]
fn test_capability_is_local() {
    let capability = default_capability();

    // `local` defaults to true when omitted; only an explicit `false` is a problem.
    assert_ne!(
        capability["local"],
        Value::Bool(false),
        "capability must apply to the local (bundled) frontend"
    );
    assert!(
        capability.get("remote").is_none(),
        "this offline app must not grant IPC access to remote origins"
    );
}

#[test]
fn test_drag_drop_stays_enabled_on_every_window() {
    let config = read_json(&src_tauri_dir().join("tauri.conf.json"));
    let windows = config["app"]["windows"]
        .as_array()
        .expect("tauri.conf.json must declare app.windows");

    for window in windows {
        let label = window["label"].as_str().unwrap_or("<unlabeled>");
        assert_eq!(
            window["dragDropEnabled"],
            Value::Bool(true),
            "window `{label}` must keep `dragDropEnabled: true`; the native handler is \
             the only source of real filesystem paths on Windows"
        );
    }
}

/// Minimal glob matcher covering the `*`/`?` syntax Tauri allows in capability
/// window/webview patterns.
fn glob_matches(pattern: &str, value: &str) -> bool {
    fn matches(pattern: &[u8], value: &[u8]) -> bool {
        match pattern.first() {
            None => value.is_empty(),
            Some(b'*') => {
                matches(&pattern[1..], value)
                    || (!value.is_empty() && matches(pattern, &value[1..]))
            }
            Some(b'?') => !value.is_empty() && matches(&pattern[1..], &value[1..]),
            Some(c) => value.first() == Some(c) && matches(&pattern[1..], &value[1..]),
        }
    }

    matches(pattern.as_bytes(), value.as_bytes())
}

// ---------------------------------------------------------------------------
// End-to-end ACL resolution
//
// The tests above only check the shape of the JSON. These run Tauri's real
// resolver over the committed `acl-manifests.json` + `capabilities/`, so they
// fail if the capability stops actually granting the commands the UI calls —
// even if the file itself still looks plausible.
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;
use tauri::utils::acl::{
    capability::{Capability, CapabilityFile},
    manifest::Manifest,
    resolved::Resolved,
};
use tauri::utils::platform::Target;

/// Commands the frontend dispatches through `invoke()` (see `src/lib.rs` and `ui/app.js`).
const APP_COMMANDS: &[&str] = &[
    "encrypt_file",
    "decrypt_file",
    "inspect_container",
    "verify_container",
    "rotate_container",
    "quorum_split",
    "quorum_reconstruct",
    "generate_keypair",
    "generate_pq_keypair",
    "cancel_job",
    "get_hardware_info",
    "select_file",
    "select_save_file",
    "get_file_info",
    "open_in_folder",
    "is_portable_mode",
    "open_url",
];

fn resolve_acl() -> Resolved {
    let acl: BTreeMap<String, Manifest> = serde_json::from_str(
        &std::fs::read_to_string(
            src_tauri_dir()
                .join("gen")
                .join("schemas")
                .join("acl-manifests.json"),
        )
        .expect("gen/schemas/acl-manifests.json must exist; run a build first"),
    )
    .expect("failed to deserialize acl-manifests.json");

    let mut capabilities: BTreeMap<String, Capability> = BTreeMap::new();
    for entry in std::fs::read_dir(src_tauri_dir().join("capabilities"))
        .expect("capabilities/ directory must exist")
    {
        let path = entry.expect("readable dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        match CapabilityFile::load(&path)
            .unwrap_or_else(|e| panic!("failed to load {}: {e}", path.display()))
        {
            CapabilityFile::Capability(c) => {
                capabilities.insert(c.identifier.clone(), c);
            }
            CapabilityFile::List(list) | CapabilityFile::NamedList { capabilities: list } => {
                for c in list {
                    capabilities.insert(c.identifier.clone(), c);
                }
            }
        }
    }
    assert!(
        !capabilities.is_empty(),
        "no capabilities were parsed; the ACL would deny every core command"
    );

    Resolved::resolve(&acl, capabilities, Target::current()).expect("ACL resolution must succeed")
}

fn assert_allowed_for_main(resolved: &Resolved, command: &str) {
    let allowed = resolved.allowed_commands.get(command).unwrap_or_else(|| {
        panic!(
            "`{command}` is not in the resolved ACL allow-list; the webview would get \
             an \"not allowed\" IPC error. Allowed core event commands: {:?}",
            resolved
                .allowed_commands
                .keys()
                .filter(|k| k.starts_with("plugin:event|"))
                .collect::<Vec<_>>()
        )
    });

    assert!(
        allowed
            .iter()
            .any(|cmd| cmd.windows.iter().any(|w| w.matches("main"))
                || cmd.webviews.iter().any(|w| w.matches("main"))),
        "`{command}` is allowed, but not for the `main` window/webview"
    );
}

#[test]
fn test_resolved_acl_allows_event_listen_on_main_window() {
    let resolved = resolve_acl();

    // `listen`/`unlisten` back both `getCurrentWebview().onDragDropEvent()` and the
    // explicit `listen('tauri://drag-drop')` / `listen('progress-event')` calls.
    assert_allowed_for_main(&resolved, "plugin:event|listen");
    assert_allowed_for_main(&resolved, "plugin:event|unlisten");
}

#[test]
fn test_resolved_acl_denies_nothing_used_by_the_ui() {
    let resolved = resolve_acl();

    for command in resolved.denied_commands.keys() {
        assert!(
            !command.starts_with("plugin:event|"),
            "`{command}` is explicitly denied; the frontend event bus would break"
        );
    }
}

#[test]
fn test_resolved_acl_keeps_app_commands_invokable() {
    let resolved = resolve_acl();

    // App commands are only ACL-checked once an app manifest exists (`__app-acl__`,
    // created by a `src-tauri/permissions/` directory). While there is none, every
    // app command is implicitly allowed. If one is ever added, each command the UI
    // invokes must be granted explicitly, or "Browse", encrypt and decrypt break.
    if !resolved.has_app_acl {
        return;
    }

    for command in APP_COMMANDS {
        assert_allowed_for_main(&resolved, command);
    }
}
