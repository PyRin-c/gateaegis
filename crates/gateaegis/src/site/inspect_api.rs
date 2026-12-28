use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use gateaegis_core::{
    Config, RouteTable,
    config::{ListenerConfig, ListenerProtocol, RouteConfig},
    http_sec::{extract_and_validate_host, validate_and_normalize_path},
};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};

use super::Result;

const MAX_OPENAPI_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const DESCRIPTION: &str = "Compare a local OpenAPI 3.0 or 3.1 JSON document with a validated GateAegis configuration and write a versioned JSON report to stdout. Confirmed coverage requires a concrete path, an unambiguous exact route, and an explicit method policy. Templates, unresolved references, and server base paths other than / require review.";
const METHODS: [(&str, &str); 8] = [
    ("delete", "DELETE"),
    ("get", "GET"),
    ("head", "HEAD"),
    ("options", "OPTIONS"),
    ("patch", "PATCH"),
    ("post", "POST"),
    ("put", "PUT"),
    ("trace", "TRACE"),
];

#[derive(Debug, Args)]
#[command(
    after_help = "Example command\n  gateaegis site inspect-api --input openapi.json --config gateaegis.toml --listener https --host api.example.test --strict\n\nExample policy for an explicitly named orders route\n  [server.api_access.orders.GET]\n  role_header = \"X-Verified-Role\"\n  roles = [\"reader\", \"admin\"]\n\nMap a signed JWT string claim through auth_jwt.forward_claims with the issuer and API audience configured and expiration required, or copy one verified header through auth_request.copy_headers. Each role is a case-sensitive ASCII token. List every allowed method explicitly, including HEAD or OPTIONS if needed. An unlisted method receives 405 after applicable request checks. A verified identity without an allowed role receives 403."
)]
pub struct Options {
    /// Local `OpenAPI` JSON document up to 4 MiB.
    #[arg(long)]
    input: PathBuf,
    /// Local GateAegis TOML, including any configured local fragments.
    #[arg(long)]
    config: PathBuf,
    /// Select one host. Inferred only when the listener has a single concrete host.
    #[arg(long)]
    host: Option<String>,
    /// Select one listener by ID. Required to resolve multiple listeners.
    #[arg(long)]
    listener: Option<String>,
    /// Return a nonzero exit status for any mismatch or unresolved operation, after writing JSON.
    #[arg(long)]
    strict: bool,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Protected,
    Unprotected,
    MissingPolicy,
    Ambiguous,
    Unsupported,
}

#[derive(Serialize)]
struct OperationRow<'a> {
    path: Option<&'a str>,
    method: Option<&'static str>,
    operation_id: Option<&'a str>,
    route_id: Option<String>,
    status: Status,
    reason: &'static str,
}

#[derive(Serialize)]
struct ExtraPolicy<'a> {
    route_id: &'a str,
    method: &'a str,
}

#[derive(Serialize)]
struct Report<'a> {
    schema_version: u8,
    operations: Vec<OperationRow<'a>>,
    extra_policies: Vec<ExtraPolicy<'a>>,
    issues: Vec<&'static str>,
    matches: bool,
}

pub(super) fn run(opts: &Options) -> Result<()> {
    let document = read_openapi(&opts.input)?;
    let config = Config::load_file(&opts.config)
        .map_err(|_| "could not load a valid GateAegis configuration")?;
    let report = compare(&document, &config, opts)?;
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &report)?;
    writeln!(stdout)?;
    stdout.flush()?;
    if opts.strict && !report.matches {
        return Err("OpenAPI coverage differs from API access policies".into());
    }
    Ok(())
}

fn read_openapi(path: &Path) -> Result<Value> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_OPENAPI_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| "could not read the local OpenAPI document")?;
    if bytes.len() as u64 > MAX_OPENAPI_BYTES {
        return Err("OpenAPI input exceeds 4 MiB".into());
    }
    let Json(value) = serde_json::from_slice(&bytes)
        .map_err(|_| "expected OpenAPI JSON with unique object keys")?;
    Ok(value)
}

struct Scope<'a> {
    listener: &'a ListenerConfig,
    host: String,
    table: RouteTable,
    routes_by_id: HashMap<String, &'a RouteConfig>,
    exact_paths: HashMap<(String, &'a str), usize>,
}

impl<'a> Scope<'a> {
    fn resolve(config: &'a Config, opts: &Options) -> std::result::Result<Self, &'static str> {
        let listener = if let Some(id) = &opts.listener {
            config
                .listeners
                .iter()
                .find(|listener| listener.id == *id)
                .ok_or("unknown_listener")?
        } else if let [only] = &config.listeners[..] {
            only
        } else {
            return Err("ambiguous_listener");
        };
        let host = if let Some(host) = &opts.host {
            normalized_host(host).ok_or("invalid_host")?
        } else {
            let hosts: BTreeSet<_> = config
                .routes
                .iter()
                .filter(|route| route.listener == listener.id)
                .map(|route| route_host(&route.host))
                .collect();
            if hosts.len() != 1 {
                return Err("ambiguous_host");
            }
            normalized_host(hosts.first().ok_or("ambiguous_host")?).ok_or("ambiguous_host")?
        };
        let mut routes_by_id = HashMap::new();
        let mut exact_paths = HashMap::new();
        for (index, route) in config.routes.iter().enumerate() {
            if route.listener == listener.id {
                routes_by_id.insert(
                    route.id.clone().unwrap_or_else(|| format!("route_{index}")),
                    route,
                );
                if let Some(path) = route.path_exact.as_deref() {
                    *exact_paths
                        .entry((route_host(&route.host), path))
                        .or_default() += 1;
                }
            }
        }
        Ok(Self {
            listener,
            host,
            table: RouteTable::compile(&config.routes),
            routes_by_id,
            exact_paths,
        })
    }

    fn route(&self, path: &str) -> Option<(&str, &RouteConfig)> {
        let matched = self
            .table
            .match_request(&self.listener.id, &self.host, path)?;
        self.routes_by_id
            .get_key_value(matched.id)
            .map(|(id, route)| (id.as_str(), *route))
    }

    fn includes_host(&self, host: &str) -> bool {
        let host = route_host(host);
        host == "*"
            || host == self.host
            || host.strip_prefix("*.").is_some_and(|suffix| {
                self.host
                    .split_once('.')
                    .is_some_and(|(_, parent)| parent == suffix)
            })
    }
}

fn route_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalized_host(host: &str) -> Option<String> {
    let request = http::Request::builder()
        .header(http::header::HOST, host)
        .body(())
        .ok()?;
    extract_and_validate_host(&request).ok()
}

fn compare<'a>(document: &'a Value, config: &'a Config, opts: &Options) -> Result<Report<'a>> {
    let version = document["openapi"]
        .as_str()
        .ok_or("expected OpenAPI 3.0 or 3.1")?;
    let version = version
        .strip_prefix("3.0.")
        .map(|patch| (false, patch))
        .or_else(|| version.strip_prefix("3.1.").map(|patch| (true, patch)));
    let (is_31, _) = version
        .filter(|(_, patch)| !patch.is_empty() && patch.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or("expected OpenAPI 3.0 or 3.1")?;
    let paths = match document.get("paths") {
        Some(paths) => Some(
            paths
                .as_object()
                .ok_or("OpenAPI paths must be a JSON object")?,
        ),
        None if is_31 => None,
        None => return Err("OpenAPI paths is required".into()),
    };

    let scope = Scope::resolve(config, opts);
    let mut issues = Vec::new();
    if let Err(reason) = scope.as_ref() {
        issues.push(*reason);
    }
    if document.get("$ref").is_some() || paths.is_some_and(|paths| paths.contains_key("$ref")) {
        issues.push("unresolved_document_reference");
    }
    if document.get("webhooks").is_some() {
        issues.push("unsupported_webhooks");
    }
    let operations = inspect_paths(document, paths, scope.as_ref().ok(), config);
    let extra_policies = scope.as_ref().ok().map_or_else(Vec::new, |scope| {
        find_extra_policies(&operations, scope, config)
    });
    let matches = issues.is_empty()
        && extra_policies.is_empty()
        && operations
            .iter()
            .all(|operation| operation.status == Status::Protected);
    Ok(Report {
        schema_version: 1,
        operations,
        extra_policies,
        issues,
        matches,
    })
}

fn inspect_paths<'a>(
    document: &'a Value,
    paths: Option<&'a Map<String, Value>>,
    scope: Option<&Scope<'_>>,
    config: &Config,
) -> Vec<OperationRow<'a>> {
    let mut operations = Vec::new();
    for (path, item) in paths.into_iter().flatten() {
        if path.starts_with("x-") || path == "$ref" {
            continue;
        }
        let path = reportable_path(path);
        let documented_methods = METHODS
            .iter()
            .filter_map(|&(key, method)| Some((method, item.get(key)?)));
        let mut found = false;
        for (method, operation) in documented_methods {
            found = true;
            operations.push(inspect_operation(
                document, item, operation, path, method, scope, config,
            ));
        }
        let unknown_fields = item.as_object().is_some_and(|fields| {
            fields.keys().any(|key| {
                !key.starts_with("x-")
                    && !matches!(
                        key.as_str(),
                        "$ref" | "summary" | "description" | "servers" | "parameters"
                    )
                    && !METHODS.iter().any(|(name, _)| key == name)
            })
        });
        if unknown_fields
            || (!found && (!item.is_object() || path.is_none() || item.get("$ref").is_some()))
        {
            operations.push(OperationRow {
                path,
                method: None,
                operation_id: None,
                route_id: None,
                status: Status::Unsupported,
                reason: "unresolved_path_item",
            });
        }
    }
    mark_duplicate_ids(&mut operations);
    operations
}

fn find_extra_policies<'a>(
    operations: &[OperationRow<'_>],
    scope: &Scope<'_>,
    config: &'a Config,
) -> Vec<ExtraPolicy<'a>> {
    let documented: HashSet<_> = operations
        .iter()
        .filter_map(|row| Some((row.route_id.as_deref()?, row.method?)))
        .collect();
    config
        .server
        .api_access
        .iter()
        .filter(|(id, _)| {
            scope
                .routes_by_id
                .get(id.as_str())
                .is_some_and(|route| scope.includes_host(&route.host))
        })
        .flat_map(|(id, methods)| {
            methods.keys().map(move |method| ExtraPolicy {
                route_id: id,
                method,
            })
        })
        .filter(|entry| !documented.contains(&(entry.route_id, entry.method)))
        .collect()
}

fn reportable_path(path: &str) -> Option<&str> {
    (path.starts_with('/') && !path.contains(['?', '#']) && !path.chars().any(char::is_control))
        .then_some(path)
}

fn inspect_operation<'a>(
    document: &'a Value,
    item: &'a Value,
    operation: &'a Value,
    path: Option<&'a str>,
    method: &'static str,
    scope: Option<&Scope<'_>>,
    config: &Config,
) -> OperationRow<'a> {
    let operation_id = operation
        .get("operationId")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.trim().is_empty()
                && !id.contains("://")
                && !id.contains(['?', '#'])
                && !id
                    .chars()
                    .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
        });
    let mut row = OperationRow {
        path,
        method: Some(method),
        operation_id,
        route_id: None,
        status: Status::Unsupported,
        reason: "invalid_or_templated_path",
    };
    let Some(path) = path.filter(|path| {
        !path.contains(['{', '}'])
            && validate_and_normalize_path(path).is_ok_and(|normalized| normalized == *path)
    }) else {
        return row;
    };
    if !operation.is_object() || (operation.get("operationId").is_some() && operation_id.is_none())
    {
        row.reason = "invalid_operation";
        return row;
    }
    if document.get("$ref").is_some()
        || document["paths"].get("$ref").is_some()
        || item.get("$ref").is_some()
        || operation.get("$ref").is_some()
        || has_unresolved_reference(operation, document)
        || item
            .get("parameters")
            .is_some_and(|value| has_unresolved_reference(value, document))
    {
        row.reason = "unresolved_reference";
        return row;
    }
    if operation.get("callbacks").is_some() {
        row.reason = "unsupported_callbacks";
        return row;
    }
    let Some(scope) = scope else {
        row.status = Status::Ambiguous;
        row.reason = "unresolved_scope";
        return row;
    };
    if scope.listener.protocol == ListenerProtocol::Http
        && path.starts_with("/.well-known/acme-challenge/")
        && !config.acme.is_empty()
    {
        row.reason = "reserved_challenge_path";
        return row;
    }
    if let Some(servers) = [operation, item, document]
        .into_iter()
        .filter_map(|object| object.get("servers"))
        .find(|servers| !servers.as_array().is_some_and(Vec::is_empty))
        && let Err((status, reason)) = check_servers(servers, scope)
    {
        row.status = status;
        row.reason = reason;
        return row;
    }
    let Some((id, route)) = scope.route(path) else {
        row.status = Status::Unprotected;
        row.reason = "no_matching_route";
        return row;
    };
    row.route_id = Some(id.to_owned());
    (row.status, row.reason) = if route.path_exact.as_deref() != Some(path) {
        (Status::Unsupported, "non_exact_route")
    } else if scope
        .exact_paths
        .get(&(route_host(&route.host), path))
        .copied()
        .unwrap_or(0)
        > 1
    {
        (Status::Ambiguous, "duplicate_exact_routes")
    } else {
        match config.server.api_access.get(id) {
            Some(methods) if methods.contains_key(method) => (Status::Protected, "explicit_policy"),
            Some(_) => (Status::MissingPolicy, "method_has_no_policy"),
            None => (Status::Unprotected, "route_has_no_policy"),
        }
    };
    row
}

fn check_servers(
    servers: &Value,
    scope: &Scope<'_>,
) -> std::result::Result<(), (Status, &'static str)> {
    let unsupported = (Status::Unsupported, "unsupported_server_url");
    let Some(servers) = servers.as_array() else {
        return Err(unsupported);
    };
    let server = match servers.as_slice() {
        [] => return Ok(()),
        [server] => server,
        _ => return Err((Status::Ambiguous, "multiple_servers")),
    };
    let url = server["url"].as_str().ok_or(unsupported)?;
    if server.get("$ref").is_some() || url.contains(['{', '}', '?', '#']) {
        return Err(unsupported);
    }
    if url == "/" {
        return Ok(());
    }
    let uri = url.parse::<http::Uri>().map_err(|_| unsupported)?;
    let (scheme, default_port) = match scope.listener.protocol {
        ListenerProtocol::Http => ("http", 80),
        ListenerProtocol::Https => ("https", 443),
    };
    let authority = uri.authority().ok_or(unsupported)?;
    if uri.path() != "/" {
        return Err(unsupported);
    }
    if uri.scheme_str() != Some(scheme)
        || normalized_host(authority.as_str()).as_deref() != Some(&scope.host)
        || authority.port_u16().unwrap_or(default_port) != scope.listener.bind.port()
    {
        return Err((Status::Ambiguous, "server_outside_scope"));
    }
    Ok(())
}

fn mark_duplicate_ids(operations: &mut [OperationRow<'_>]) {
    let mut ids = HashMap::new();
    for row in operations.iter() {
        if let Some(id) = row.operation_id {
            *ids.entry(id).or_insert(0usize) += 1;
        }
    }
    for row in operations {
        if let Some(id) = row.operation_id
            && ids[&id] > 1
            && row.status == Status::Protected
        {
            row.status = Status::Ambiguous;
            row.reason = "duplicate_operation_id";
        }
    }
}

fn has_unresolved_reference(value: &Value, document: &Value) -> bool {
    let mut visited = HashSet::new();
    let mut pending = vec![value];
    // Bound the local traversal as well as input size. Each JSON pointer is followed once.
    for _ in 0..8192 {
        match pending.pop() {
            None => return false,
            Some(Value::Array(values)) => pending.extend(values),
            Some(Value::Object(values)) => {
                if values.contains_key("$dynamicRef") || values.contains_key("$recursiveRef") {
                    return true;
                }
                if let Some(reference) = values.get("$ref") {
                    let Some(pointer) = reference
                        .as_str()
                        .and_then(|value| value.strip_prefix('#'))
                        .filter(|pointer| pointer.starts_with('/') && !pointer.contains('%'))
                    else {
                        return true;
                    };
                    if visited.insert(pointer) {
                        let Some(target) = document.pointer(pointer) else {
                            return true;
                        };
                        pending.push(target);
                    }
                }
                pending.extend(values.values());
            }
            Some(_) => {}
        }
    }
    true
}

// serde_json::Value alone silently keeps the final copy of repeated keys.
// Duplicate path, operation, or scope keys would invalidate the comparison.
struct Json(Value);

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> de::Visitor<'de> for JsonVisitor {
            type Value = Json;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON with unique object keys")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Json, E> {
                Ok(Json(Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Json, E> {
                Ok(Json(value.into()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Json, E> {
                Ok(Json(value.into()))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Json, E> {
                Ok(Json(value.into()))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Json, E> {
                Ok(Json(Value::String(value.to_owned())))
            }

            fn visit_unit<E: de::Error>(self) -> std::result::Result<Json, E> {
                Ok(Json(Value::Null))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut values = Vec::new();
                while let Some(Json(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Json(Value::Array(values)))
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut values = Map::new();
                while let Some((key, Json(value))) = map.next_entry()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Json(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(JsonVisitor)
    }
}
