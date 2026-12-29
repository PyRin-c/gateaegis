//! Identify nginx source semantics that a comparison of the two TOML configurations cannot prove.

use serde::Serialize;

use super::Statement;

/// An unverified source behavior identified by a fixed code and a line number.
#[derive(Debug, Serialize)]
pub struct SourceSecurityUnknown {
    /// One-based line in the source.
    pub line: usize,
    /// Stable coverage code. It carries no source text.
    pub code: &'static str,
}

pub(super) fn collect(statements: &[Statement], unknowns: &mut Vec<SourceSecurityUnknown>) {
    for statement in statements {
        let args = &statement.args;
        if statement.name == "access_log"
            && args
                .first()
                .is_some_and(|arg| arg.contains('$') || arg.starts_with("syslog:"))
        {
            unknowns.push(SourceSecurityUnknown {
                line: statement.line,
                code: "nginx_access_log_destination",
            });
        }
        let code = match statement.name.as_str() {
            "include" => "nginx_included_configuration",
            "listen"
                if args
                    .iter()
                    .any(|arg| matches!(arg.as_str(), "default" | "default_server")) =>
            {
                "nginx_default_server_selection"
            }
            "server_name"
                if args.iter().any(|arg| {
                    arg == "_" || arg.contains(['*', '$']) || arg.starts_with(['~', '.'])
                }) =>
            {
                "nginx_special_server_name"
            }
            "location"
                if args
                    .first()
                    .is_some_and(|arg| matches!(arg.as_str(), "~" | "~*")) =>
            {
                "nginx_regex_location"
            }
            "location"
                if location_prefix(args)
                    .is_some_and(|path| path.starts_with('/') && !path.ends_with('/')) =>
            {
                "nginx_location_prefix_boundary"
            }
            "ssl_verify_client" | "ssl_client_certificate" => "nginx_client_certificate_policy",
            "auth_request" | "satisfy" | "limit_except" => "nginx_conditional_access_policy",
            "real_ip_header" | "real_ip_recursive" | "set_real_ip_from" => "nginx_client_ip_policy",
            "access_log"
                if args
                    .iter()
                    .skip(1)
                    .any(|arg| arg.contains('=') || arg.contains('$')) =>
            {
                "nginx_access_log_conditions"
            }
            "log_format" => "nginx_access_log_format",
            "proxy_pass"
                if args
                    .iter()
                    .any(|arg| arg.contains('$') || arg.starts_with("https://")) =>
            {
                "nginx_upstream_selection_or_verification"
            }
            "proxy_ssl_verify" | "proxy_ssl_trusted_certificate" | "proxy_ssl_name" => {
                "nginx_upstream_verification"
            }
            "if" | "error_page" | "rewrite" | "try_files" => "nginx_dynamic_request_handling",
            "return" => "nginx_rewrite_phase_return",
            "stream" => "nginx_stream_coverage",
            _ => "",
        };
        if !code.is_empty() {
            unknowns.push(SourceSecurityUnknown {
                line: statement.line,
                code,
            });
        }
        if let Some(children) = &statement.block {
            collect(children, unknowns);
        }
    }
}

fn location_prefix(args: &[String]) -> Option<&str> {
    match args {
        [path] => Some(path),
        [modifier, path] if modifier == "^~" => Some(path),
        _ => None,
    }
}
