//! Property tests for config parsing and backend resolution.

use proptest::prelude::*;

use mkbox_core::{Availability, BackendSelection, Config, Platform, SandboxPolicy, resolve};

fn fuzz_like_config_inputs() {
    let base = "version: 1\nfilesystem:\n  deny_read: ['~/.ssh']\n  allow_write: ['.']\nnetwork:\n  allowed_domains: ['example.com']\n";
    let alphabet: Vec<char> = " abc:-[]{}'\"0123456789\n\t,.*".chars().collect();
    let mut state = 1_234_567_890_123_456_789_u64;
    for _ in 0..500 {
        let mut random = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        let mut text = base.to_owned();
        for _ in 0..16 {
            let position = usize::try_from(random()).unwrap_or(0) % text.len();
            let character = usize::try_from(random()).unwrap_or(0) % alphabet.len();
            text.insert(position, alphabet[character]);
        }
        let _ = serde_saphyr::from_str::<Config>(&text);
    }
}

#[test]
fn mutated_configs_never_panic_the_parser() {
    fuzz_like_config_inputs();
}

proptest! {
    #[test]
    fn arbitrary_text_never_panics_the_config_parser(text in "[\\s\\S]{0,512}") {
        let _ = serde_saphyr::from_str::<Config>(&text);
    }


    #[test]
    fn arbitrary_text_never_panics_the_json_config_parser(text in "[\\s\\S]{0,512}") {
        let _ = serde_json::from_str::<Config>(&text);
    }

    #[test]
    fn auto_resolution_never_panics(
        platform in prop_oneof![
            Just(Platform::Linux),
            Just(Platform::Macos),
            Just(Platform::Windows),
        ],
        bwrap in any::<bool>(),
        landlock in any::<bool>(),
        psec in any::<bool>(),
        elevated in any::<bool>(),
        read_deny in any::<bool>(),
        write_deny in any::<bool>(),
    ) {
        let availability = Availability {
            psec,
            elevated_provisioned: elevated,
            bwrap,
            landlock,
        };
        let mut policy = SandboxPolicy::default();
        if read_deny {
            policy.filesystem.deny_read.push(mkbox_core::PathEntry::literal("/secret"));
        }
        if write_deny {
            policy.filesystem.deny_write.push(mkbox_core::PathEntry::literal("/locked"));
        }
        let _ = resolve(BackendSelection::Auto, platform, availability, &policy);
    }
}
