#![no_main]

use gateaegis_core::{WasmCapability, WasmPluginConfig, WasmPluginRuntime};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let cfg = WasmPluginConfig {
        module_path: None,
        plugin_store: None,
        plugin_trust_store: None,
        max_fuel: 10_000,
        max_memory_bytes: 64 * 1024,
        max_concurrent_invocations: 4,
        allowed_capabilities: vec![
            WasmCapability::ReadRequest,
            WasmCapability::MutateRequestHeaders,
            WasmCapability::MutateResponseHeaders,
            WasmCapability::ShortCircuitResponse,
        ],
        fail_open: false,
        cache_pure: false,
    };

    let _ = WasmPluginRuntime::from_bytes("fuzz".to_string(), &cfg, data);
});
