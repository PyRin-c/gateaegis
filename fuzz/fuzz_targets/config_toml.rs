#![no_main]

use gateaegis_core::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(src) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(cfg) = Config::from_toml_str(src) {
        let _ = cfg.validate();
        let _ = cfg.parsed_trusted_proxies();
    }
});
