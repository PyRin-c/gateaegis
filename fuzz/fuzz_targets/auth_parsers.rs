#![no_main]

use gateaegis_core::auth::{
    AuthJwtConfig, CompiledJwtAuth, validate_password_hash_format, verify_password_hash,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 32 * 1024 {
        return;
    }
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    if let Ok(iters) = validate_password_hash_format(text) {
        if iters <= 256 {
            let _ = verify_password_hash("fuzz-password", text);
        }
    }

    let jwt_cfg = AuthJwtConfig {
        jwks_json: Some(text.to_string()),
        ..AuthJwtConfig::default()
    };
    let _ = CompiledJwtAuth::compile(&jwt_cfg);
});
