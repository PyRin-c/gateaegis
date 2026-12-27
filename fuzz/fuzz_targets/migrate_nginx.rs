#![no_main]

use gateaegis_core::migrate_nginx_conf;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(src) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(report) = migrate_nginx_conf(src) {
        let _ = report.has_manual_actions();
        let _ = report.has_warnings();
        let _ = report.config.validate();
    }
});
