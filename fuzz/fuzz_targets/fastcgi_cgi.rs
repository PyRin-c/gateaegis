#![no_main]

use std::path::{Component, Path};

use bytes::BytesMut;
use gateaegis_core::fastcgi::{
    FastCgiEndpoint, FastCgiRouteParams, encode_fcgi_nv_pair, parse_cgi_header_block,
    resolve_confined_script_path, validate_safe_fs_segment,
};
use gateaegis_core::static_files::build_safe_relative_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }

    if let Ok((status, _headers)) = parse_cgi_header_block(data) {
        assert!((200..=599).contains(&status.as_u16()));
    }

    let split = data.len() / 2;
    let mut nv = BytesMut::new();
    encode_fcgi_nv_pair(&mut nv, &data[..split], &data[split..]);

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = FastCgiEndpoint::parse(text);
        let _ = validate_safe_fs_segment(text);

        if let Ok(rel) = build_safe_relative_path(text, "index.html") {
            for comp in rel.components() {
                assert!(
                    !matches!(
                        comp,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    ),
                    "unsafe path component leaked: {comp:?}"
                );
            }
        }

        let root = Path::new("/srv/www");
        let params = FastCgiRouteParams {
            root: root.to_path_buf(),
            index: Some("index.php".to_string()),
            split_path_info: true,
            verify_local_root: false,
        };
        if let Ok((_script_name, _path_info, script_filename)) =
            resolve_confined_script_path(root, text, &params)
        {
            assert!(script_filename.starts_with("/srv/www"));
        }
    }
});
