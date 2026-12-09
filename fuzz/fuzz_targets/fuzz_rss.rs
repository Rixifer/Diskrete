#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use bt_core::DEFAULT_MAX_RSS_FEED_BYTES;
use bt_core::automation::{
    ExternalHookConfig, ExternalHookRunner, HookEvent, HookMetadata, extract_season_episode,
    parse_rss_or_atom,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Safe XML/RSS/Atom parser (XXE/billion-laughs refusal, CDATA, entities, bounds).
    let _ = parse_rss_or_atom(data, DEFAULT_MAX_RSS_FEED_BYTES);
    let _ = parse_rss_or_atom(data, 512);

    if let Ok(text) = core::str::from_utf8(data) {
        // 2. Regex-bounded episode token & title extractor (`SxxExx`, `1x02`, `Ep 3`, etc.).
        let _ = extract_season_episode(text);

        // 3. Argv-only external hook placeholder substitution & NUL/shell-wrapper refusal.
        let half = text.len() / 2;
        let split_at = (0..=half)
            .rev()
            .find(|&idx| text.is_char_boundary(idx))
            .unwrap_or(0);
        let (left, right) = text.split_at(split_at);

        let mut env = BTreeMap::new();
        env.insert("BT_TITLE".to_owned(), right.to_owned());

        let cfg = ExternalHookConfig {
            event: HookEvent::TorrentCompleted,
            program: PathBuf::from(if left.is_empty() {
                "/usr/bin/notify-send"
            } else {
                left
            }),
            args: vec![
                "--name=%N".to_owned(),
                "--tracker={tracker}".to_owned(),
                "%F".to_owned(),
                "{category}".to_owned(),
                right.to_owned(),
            ],
            allow_script_wrappers: false,
            allow_leading_dash_args: false,
            timeout_ms: 5_000,
            env,
        };
        let meta = HookMetadata {
            name: text.to_owned(),
            tracker: left.to_owned(),
            save_path: format!("/downloads/{right}"),
            info_hash_v1: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            info_hash_v2: String::new(),
            category: left.to_owned(),
            tags: right.to_owned(),
            total_size: u64::try_from(data.len()).unwrap_or(0),
        };
        let _ = ExternalHookRunner::resolve_argv(&cfg, &meta);
    }
});
