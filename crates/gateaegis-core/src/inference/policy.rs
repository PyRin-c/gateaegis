//! Bounded request validation for the inference route's text-only API profile.

use std::fmt;

use http::{HeaderMap, StatusCode, header};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::Api;

pub(crate) const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 24;
const MAX_JSON_NODES: usize = 4096;
const MAX_CONTAINER_ENTRIES: usize = 256;
const MAX_TOOL_ARGUMENT_BYTES: usize = 16 * 1024;
const MAX_TOOL_COUNT: usize = 32;
const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_SCHEMA_NODES: usize = 128;

const BAD_REQUEST: StatusCode = StatusCode::BAD_REQUEST;
const TOO_LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
type PolicyResult<T = ()> = Result<T, StatusCode>;
type Object = Map<String, Value>;

pub(crate) struct Limits<'a> {
    pub api: Api,
    pub allowed_models: &'a [String],
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub max_choices: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Checked {
    pub model: String,
    pub streaming: bool,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// The envelope must describe the same UTF-8 bytes that admission and the upstream parse.
pub(crate) fn check_headers(headers: &HeaderMap) -> PolicyResult {
    const UNSUPPORTED: StatusCode = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let content_type = types
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(UNSUPPORTED)?;
    let mut parts = content_type.split(';');
    let is_json = parts
        .next()
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    let is_utf8 = parts.next().is_none_or(|parameter| {
        parameter.split_once('=').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("charset")
                && ["utf-8", "\"utf-8\""]
                    .iter()
                    .any(|charset| value.trim().eq_ignore_ascii_case(charset))
        })
    });
    if !is_json || !is_utf8 || parts.next().is_some() || types.next().is_some() {
        return Err(UNSUPPORTED);
    }

    let mut encodings = headers.get_all(header::CONTENT_ENCODING).iter();
    let identity = encodings.next().is_none_or(|encoding| {
        encoding
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
    });
    if !identity || encodings.next().is_some() || headers.contains_key("content-transfer-encoding")
    {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

/// `trusted_count` must describe the complete prompt for these exact bytes, pinned model,
/// tokenizer, and upstream template. It must come from trusted code, never a client header.
/// When absent, the reservation assumes byte-based tokenization and a bounded engine template
/// (64 fixed tokens and 16 per JSON node). Deployments with larger or expanding templates
/// need an authoritative count. Counting the request envelope also charges non-prompt fields.
pub(crate) fn check(
    bytes: &[u8],
    limits: &Limits<'_>,
    trusted_count: Option<u64>,
) -> PolicyResult<Checked> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(TOO_LARGE);
    }
    let (value, nodes) = parse_json(bytes)?;
    let request = object(&value, request_fields(limits.api))?;
    let model = string(required(request, "model")?)?;
    require(!model.is_empty())?;
    if !limits.allowed_models.iter().any(|allowed| allowed == model) {
        return Err(StatusCode::FORBIDDEN);
    }

    let streaming = request
        .get("stream")
        .map(boolean)
        .transpose()?
        .unwrap_or(false);
    let output_tokens = output_reservation(request, limits)?;
    validate_request(request, limits.api, streaming)?;

    let input_tokens = trusted_count.unwrap_or_else(|| {
        // A template may serialize structured input with ASCII JSON escapes. UTF-8 and
        // its surrogate-pair form require at most three output bytes per source byte.
        let escaped_extra = bytes.iter().filter(|byte| !byte.is_ascii()).count() * 2;
        (64 + bytes.len() + escaped_extra + nodes * 16) as u64
    });
    require(input_tokens > 0)?;
    if input_tokens > limits.max_input_tokens {
        return Err(TOO_LARGE);
    }
    Ok(Checked {
        model: model.to_owned(),
        streaming,
        input_tokens,
        output_tokens,
    })
}

fn request_fields(api: Api) -> &'static [&'static str] {
    match api {
        Api::Chat => &[
            "model",
            "messages",
            "max_tokens",
            "max_completion_tokens",
            "n",
            "stream",
            "stream_options",
            "temperature",
            "top_p",
            "stop",
            "frequency_penalty",
            "presence_penalty",
            "seed",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "response_format",
            "store",
        ],
        Api::Responses => &[
            "model",
            "input",
            "instructions",
            "max_output_tokens",
            "stream",
            "temperature",
            "top_p",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "text",
            "store",
        ],
        Api::Messages => &[
            "model",
            "messages",
            "max_tokens",
            "system",
            "stream",
            "temperature",
            "top_p",
            "top_k",
            "stop_sequences",
            "tools",
            "tool_choice",
        ],
        Api::Embeddings => &["model", "input", "encoding_format", "dimensions"],
    }
}

fn output_reservation(request: &Object, limits: &Limits<'_>) -> PolicyResult<u64> {
    let cap = match limits.api {
        Api::Chat => match (
            request.get("max_tokens"),
            request.get("max_completion_tokens"),
        ) {
            (Some(cap), None) | (None, Some(cap)) => cap,
            _ => return Err(BAD_REQUEST),
        },
        Api::Responses => required(request, "max_output_tokens")?,
        Api::Messages => required(request, "max_tokens")?,
        Api::Embeddings => return Ok(0),
    };
    let max_tokens = positive_integer(cap)?;
    let choices = request
        .get("n")
        .map(positive_integer)
        .transpose()?
        .unwrap_or(1);
    let output_tokens = max_tokens.checked_mul(choices).ok_or(TOO_LARGE)?;
    if choices > u64::from(limits.max_choices) || output_tokens > limits.max_output_tokens {
        return Err(TOO_LARGE);
    }
    Ok(output_tokens)
}

fn validate_request(request: &Object, api: Api, streaming: bool) -> PolicyResult {
    optional(request, "temperature", |value| {
        number_in(value, 0.0, if api == Api::Messages { 1.0 } else { 2.0 })
    })?;
    optional(request, "top_p", |value| number_in(value, 0.0, 1.0))?;

    match api {
        Api::Chat => {
            for message in array(required(request, "messages")?)? {
                chat_message(message)?;
            }
            optional(request, "stream_options", |value| {
                require(streaming)?;
                let options = object(value, &["include_usage", "continuous_usage_stats"])?;
                let include_usage = options.get("include_usage").map(boolean).transpose()?;
                optional(options, "continuous_usage_stats", |value| {
                    boolean(value)?;
                    require(include_usage == Some(true))
                })
            })?;
            optional(request, "store", require_false)?;
            optional(request, "frequency_penalty", |value| {
                number_in(value, -2.0, 2.0)
            })?;
            optional(request, "presence_penalty", |value| {
                number_in(value, -2.0, 2.0)
            })?;
            optional(request, "seed", |value| require(value.as_i64().is_some()))?;
            optional(request, "stop", |value| {
                if let Some(text) = value.as_str() {
                    return stop_sequence(text);
                }
                stop_sequences(value)
            })?;
            optional(request, "response_format", |value| {
                response_format(value, api)
            })?;
        }
        Api::Responses => {
            // The Responses API defaults to storing the response.
            require_false(required(request, "store")?)?;
            let input = required(request, "input")?;
            if !input.is_string() {
                for item in array(input)? {
                    response_item(item)?;
                }
            }
            optional(request, "instructions", |value| string(value).map(drop))?;
            optional(request, "text", |value| {
                let text = object(value, &["format"])?;
                optional(text, "format", |value| response_format(value, api))
            })?;
        }
        Api::Messages => {
            for message in array(required(request, "messages")?)? {
                anthropic_message(message)?;
            }
            optional(request, "system", |value| text_content(value, "text"))?;
            optional(request, "top_k", |value| {
                require(positive_integer(value)? <= 1024)
            })?;
            optional(request, "stop_sequences", stop_sequences)?;
        }
        Api::Embeddings => {
            let input = required(request, "input")?;
            if let Some(text) = input.as_str() {
                require(!text.is_empty())?;
            } else {
                for text in array(input)? {
                    require(!string(text)?.is_empty())?;
                }
            }
            optional(request, "encoding_format", |value| {
                require(matches!(string(value)?, "float" | "base64"))
            })?;
            return optional(request, "dimensions", |value| {
                require(positive_integer(value)? <= 4096)
            });
        }
    }
    optional(request, "parallel_tool_calls", require_false)?;
    validate_tools(request, api)
}

fn chat_message(value: &Value) -> PolicyResult {
    let fields = value.as_object().ok_or(BAD_REQUEST)?;
    let role = string(required(fields, "role")?)?;
    match role {
        "user" | "system" | "developer" => {
            let fields = object(value, &["role", "content", "name"])?;
            optional(fields, "name", |value| identifier(value, 64).map(drop))?;
            text_content(required(fields, "content")?, "text")
        }
        "assistant" => {
            let fields = object(value, &["role", "content", "name", "tool_calls"])?;
            optional(fields, "name", |value| identifier(value, 64).map(drop))?;
            let calls = fields.get("tool_calls");
            match fields.get("content") {
                None | Some(Value::Null) => require(calls.is_some())?,
                Some(content) => text_content(content, "text")?,
            }
            if let Some(calls) = calls {
                for call in array(calls)? {
                    let call = object(call, &["id", "type", "function"])?;
                    require(string(required(call, "type")?)? == "function")?;
                    identifier(required(call, "id")?, 128)?;
                    let function = object(required(call, "function")?, &["name", "arguments"])?;
                    function_arguments(function)?;
                }
            }
            Ok(())
        }
        "tool" => {
            let fields = object(value, &["role", "content", "tool_call_id"])?;
            identifier(required(fields, "tool_call_id")?, 128)?;
            text_content(required(fields, "content")?, "text")
        }
        _ => Err(BAD_REQUEST),
    }
}

fn response_item(value: &Value) -> PolicyResult {
    let fields = value.as_object().ok_or(BAD_REQUEST)?;
    match fields
        .get("type")
        .map(string)
        .transpose()?
        .unwrap_or("message")
    {
        "message" => {
            let fields = object(value, &["type", "role", "content"])?;
            let role = string(required(fields, "role")?)?;
            require(matches!(
                role,
                "user" | "system" | "developer" | "assistant"
            ))?;
            let content = required(fields, "content")?;
            if role != "assistant" || content.is_string() {
                return text_content(content, "input_text");
            }
            for item in array(content)? {
                let item = object(item, &["type", "text", "annotations", "logprobs"])?;
                require(string(required(item, "type")?)? == "output_text")?;
                string(required(item, "text")?)?;
                for key in ["annotations", "logprobs"] {
                    optional(item, key, |value| {
                        require(value.as_array().is_some_and(Vec::is_empty))
                    })?;
                }
            }
            Ok(())
        }
        "function_call" => {
            let fields = object(value, &["type", "call_id", "name", "arguments"])?;
            identifier(required(fields, "call_id")?, 128)?;
            function_arguments(fields)
        }
        "function_call_output" => {
            let fields = object(value, &["type", "call_id", "output"])?;
            identifier(required(fields, "call_id")?, 128)?;
            string(required(fields, "output")?).map(drop)
        }
        _ => Err(BAD_REQUEST),
    }
}

fn anthropic_message(value: &Value) -> PolicyResult {
    let fields = object(value, &["role", "content"])?;
    let role = string(required(fields, "role")?)?;
    require(matches!(role, "user" | "assistant"))?;
    let content = required(fields, "content")?;
    if content.is_string() {
        return Ok(());
    }
    for block in array(content)? {
        let fields = block.as_object().ok_or(BAD_REQUEST)?;
        match string(required(fields, "type")?)? {
            "text" => text_block(block, "text")?,
            "tool_use" if role == "assistant" => {
                let fields = object(block, &["type", "id", "name", "input"])?;
                identifier(required(fields, "id")?, 128)?;
                identifier(required(fields, "name")?, 64)?;
                require(required(fields, "input")?.is_object())?;
            }
            "tool_result" if role == "user" => {
                let fields = object(block, &["type", "tool_use_id", "is_error", "content"])?;
                identifier(required(fields, "tool_use_id")?, 128)?;
                optional(fields, "is_error", |value| boolean(value).map(drop))?;
                optional(fields, "content", |value| text_content(value, "text"))?;
            }
            _ => return Err(BAD_REQUEST),
        }
    }
    Ok(())
}

fn text_content(value: &Value, kind: &str) -> PolicyResult {
    if !value.is_string() {
        for part in array(value)? {
            text_block(part, kind)?;
        }
    }
    Ok(())
}

fn text_block(value: &Value, kind: &str) -> PolicyResult {
    let fields = object(value, &["type", "text"])?;
    require(string(required(fields, "type")?)? == kind)?;
    string(required(fields, "text")?).map(drop)
}

fn function_arguments(fields: &Object) -> PolicyResult {
    identifier(required(fields, "name")?, 64)?;
    let arguments = string(required(fields, "arguments")?)?;
    if arguments.len() > MAX_TOOL_ARGUMENT_BYTES {
        return Err(TOO_LARGE);
    }
    require(parse_json(arguments.as_bytes())?.0.is_object())
}

fn validate_tools(request: &Object, api: Api) -> PolicyResult {
    let mut names = Vec::new();
    if let Some(tools) = request.get("tools") {
        let tools = tools.as_array().ok_or(BAD_REQUEST)?;
        if tools.len() > MAX_TOOL_COUNT {
            return Err(TOO_LARGE);
        }
        for tool in tools {
            let definition = match api {
                Api::Chat => {
                    let fields = object(tool, &["type", "function"])?;
                    require(string(required(fields, "type")?)? == "function")?;
                    object(
                        required(fields, "function")?,
                        &["name", "description", "parameters", "strict"],
                    )?
                }
                Api::Responses => {
                    let fields = object(
                        tool,
                        &["type", "name", "description", "parameters", "strict"],
                    )?;
                    require(string(required(fields, "type")?)? == "function")?;
                    fields
                }
                Api::Messages => object(tool, &["name", "description", "input_schema", "strict"])?,
                Api::Embeddings => return Err(BAD_REQUEST),
            };
            let name = identifier(required(definition, "name")?, 64)?;
            require(!names.contains(&name))?;
            names.push(name);
            schema_definition(
                definition,
                if api == Api::Messages {
                    "input_schema"
                } else {
                    "parameters"
                },
            )?;
        }
    }

    optional(request, "tool_choice", |choice| {
        if let Some(kind) = choice.as_str() {
            require(api != Api::Messages)?;
            return match kind {
                "none" | "auto" => Ok(()),
                "required" => require(!names.is_empty()),
                _ => Err(BAD_REQUEST),
            };
        }

        let name = match api {
            Api::Chat => {
                let fields = object(choice, &["type", "function"])?;
                require(string(required(fields, "type")?)? == "function")?;
                let function = object(required(fields, "function")?, &["name"])?;
                identifier(required(function, "name")?, 64)?
            }
            Api::Responses => {
                let fields = object(choice, &["type", "name"])?;
                require(string(required(fields, "type")?)? == "function")?;
                identifier(required(fields, "name")?, 64)?
            }
            Api::Messages => {
                let fields = object(choice, &["type", "name", "disable_parallel_tool_use"])?;
                optional(fields, "disable_parallel_tool_use", |value| {
                    boolean(value).map(drop)
                })?;
                match string(required(fields, "type")?)? {
                    "none" | "auto" => return require(!fields.contains_key("name")),
                    "any" => return require(!names.is_empty() && !fields.contains_key("name")),
                    "tool" => identifier(required(fields, "name")?, 64)?,
                    _ => return Err(BAD_REQUEST),
                }
            }
            Api::Embeddings => return Err(BAD_REQUEST),
        };
        require(names.contains(&name))
    })
}

fn response_format(value: &Value, api: Api) -> PolicyResult {
    let fields = value.as_object().ok_or(BAD_REQUEST)?;
    match string(required(fields, "type")?)? {
        "text" | "json_object" => object(value, &["type"]).map(drop),
        "json_schema" => {
            let definition = if api == Api::Chat {
                let fields = object(value, &["type", "json_schema"])?;
                object(
                    required(fields, "json_schema")?,
                    &["name", "schema", "description", "strict"],
                )?
            } else {
                object(value, &["type", "name", "schema", "description", "strict"])?
            };
            identifier(required(definition, "name")?, 64)?;
            schema_definition(definition, "schema")
        }
        _ => Err(BAD_REQUEST),
    }
}

fn schema_definition(fields: &Object, schema_field: &str) -> PolicyResult {
    optional(fields, "description", |value| {
        require(string(value)?.len() <= 8192)
    })?;
    optional(fields, "strict", |value| boolean(value).map(drop))?;
    let schema = required(fields, schema_field)?;
    let mut remaining = MAX_SCHEMA_NODES;
    validate_schema(schema, 1, &mut remaining)
}

// This subset has no references, regexes, unions, or unbounded repetition counts in the
// schema itself. Property names and enum strings are literal data.
fn validate_schema(value: &Value, depth: usize, remaining: &mut usize) -> PolicyResult {
    if depth > MAX_SCHEMA_DEPTH || *remaining == 0 {
        return Err(TOO_LARGE);
    }
    *remaining -= 1;
    let fields = object(
        value,
        &[
            "type",
            "description",
            "title",
            "properties",
            "required",
            "items",
            "enum",
            "additionalProperties",
        ],
    )?;
    optional(fields, "type", |kind| {
        require(matches!(
            string(kind)?,
            "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
        ))
    })?;
    for key in ["description", "title"] {
        optional(fields, key, |value| require(string(value)?.len() <= 1024))?;
    }
    optional(fields, "additionalProperties", |value| {
        boolean(value).map(drop)
    })?;
    optional(fields, "properties", |value| {
        let properties = value.as_object().ok_or(BAD_REQUEST)?;
        require(properties.len() <= 32)?;
        for (key, schema) in properties {
            require(!key.is_empty() && key.len() <= 128)?;
            validate_schema(schema, depth + 1, remaining)?;
        }
        Ok(())
    })?;
    optional(fields, "required", |value| {
        let keys = value.as_array().ok_or(BAD_REQUEST)?;
        require(keys.len() <= 32)?;
        for key in keys {
            let key = string(key)?;
            require(
                fields
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some_and(|properties| properties.contains_key(key)),
            )?;
        }
        Ok(())
    })?;
    optional(fields, "items", |schema| {
        validate_schema(schema, depth + 1, remaining)
    })?;
    optional(fields, "enum", |value| {
        let values = array(value)?;
        require(values.len() <= 32)?;
        for value in values {
            require(match value {
                Value::String(text) => text.len() <= 512,
                Value::Array(_) | Value::Object(_) => false,
                _ => true,
            })?;
        }
        Ok(())
    })
}

fn stop_sequences(value: &Value) -> PolicyResult {
    let values = array(value)?;
    require(values.len() <= 4)?;
    for value in values {
        stop_sequence(string(value)?)?;
    }
    Ok(())
}

fn stop_sequence(text: &str) -> PolicyResult {
    require(!text.is_empty() && text.len() <= 256)
}

fn require(condition: bool) -> PolicyResult {
    if condition { Ok(()) } else { Err(BAD_REQUEST) }
}

fn required<'a>(fields: &'a Object, key: &str) -> PolicyResult<&'a Value> {
    fields.get(key).ok_or(BAD_REQUEST)
}

fn optional(
    fields: &Object,
    key: &str,
    validate: impl FnOnce(&Value) -> PolicyResult,
) -> PolicyResult {
    if let Some(value) = fields.get(key) {
        validate(value)?;
    }
    Ok(())
}

fn object<'a>(value: &'a Value, fields: &[&str]) -> PolicyResult<&'a Object> {
    let object = value.as_object().ok_or(BAD_REQUEST)?;
    require(object.keys().all(|key| fields.contains(&key.as_str())))?;
    Ok(object)
}

fn array(value: &Value) -> PolicyResult<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .filter(|items| !items.is_empty())
        .ok_or(BAD_REQUEST)
}

fn string(value: &Value) -> PolicyResult<&str> {
    value.as_str().ok_or(BAD_REQUEST)
}

fn identifier(value: &Value, max_len: usize) -> PolicyResult<&str> {
    let text = string(value)?;
    require(
        !text.is_empty()
            && text.len() <= max_len
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
    )?;
    Ok(text)
}

fn boolean(value: &Value) -> PolicyResult<bool> {
    value.as_bool().ok_or(BAD_REQUEST)
}

fn require_false(value: &Value) -> PolicyResult {
    require(!boolean(value)?)
}

fn positive_integer(value: &Value) -> PolicyResult<u64> {
    value
        .as_u64()
        .filter(|number| *number != 0)
        .ok_or(BAD_REQUEST)
}

fn number_in(value: &Value, min: f64, max: f64) -> PolicyResult {
    require(
        value
            .as_f64()
            .is_some_and(|number| (min..=max).contains(&number)),
    )
}

fn parse_json(bytes: &[u8]) -> PolicyResult<(Value, usize)> {
    let mut remaining = MAX_JSON_NODES;
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = StrictJson {
        depth: 1,
        remaining: &mut remaining,
    }
    .deserialize(&mut parser)
    .map_err(|_| BAD_REQUEST)?;
    parser.end().map_err(|_| BAD_REQUEST)?;
    Ok((value, MAX_JSON_NODES - remaining))
}

struct StrictJson<'a> {
    depth: usize,
    remaining: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for StrictJson<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.depth > MAX_JSON_DEPTH || *self.remaining == 0 {
            return Err(de::Error::custom("JSON structure exceeds limit"));
        }
        *self.remaining -= 1;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJson<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictJson {
            depth: self.depth + 1,
            remaining: self.remaining,
        })? {
            if items.len() >= MAX_CONTAINER_ENTRIES {
                return Err(de::Error::custom("JSON array exceeds limit"));
            }
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut items = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if items.len() >= MAX_CONTAINER_ENTRIES || items.contains_key(&key) {
                return Err(de::Error::custom(
                    "JSON object exceeds limit or has a duplicate key",
                ));
            }
            let item = map.next_value_seed(StrictJson {
                depth: self.depth + 1,
                remaining: self.remaining,
            })?;
            items.insert(key, item);
        }
        Ok(Value::Object(items))
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use serde_json::json;

    use super::*;

    fn validate(
        api: Api,
        bytes: &[u8],
        input: u64,
        output: u64,
        choices: u32,
        trusted: Option<u64>,
    ) -> PolicyResult<Checked> {
        check(
            bytes,
            &Limits {
                api,
                allowed_models: &["allowed".to_owned()],
                max_input_tokens: input,
                max_output_tokens: output,
                max_choices: choices,
            },
            trusted,
        )
    }

    #[test]
    fn checks_endpoint_specific_controls_and_reserves_all_choices() {
        let chat = br#"{"messages":[{"role":"user","content":"hello"}],"stream":true,"stream_options":{"include_usage":true},"max_completion_tokens":4,"n":3,"model":"allowed"}"#;
        let expected = Checked {
            model: "allowed".to_owned(),
            streaming: true,
            input_tokens: 42,
            output_tokens: 12,
        };
        assert_eq!(validate(Api::Chat, chat, 42, 12, 3, Some(42)), Ok(expected));
        assert_eq!(
            validate(Api::Chat, chat, 42, 11, 3, Some(42)),
            Err(TOO_LARGE)
        );
        assert_eq!(
            validate(Api::Chat, chat, 42, 12, 2, Some(42)),
            Err(TOO_LARGE)
        );
        assert_eq!(
            validate(Api::Chat, chat, 41, 12, 3, Some(42)),
            Err(TOO_LARGE)
        );
        let responses =
            br#"{"model":"allowed","input":"hello","store":false,"max_output_tokens":7}"#;
        assert!(
            validate(Api::Responses, responses, 1024, 7, 1, None)
                .is_ok_and(|result| !result.streaming && result.output_tokens == 7)
        );
        let messages =
            br#"{"model":"allowed","messages":[{"role":"user","content":"hello"}],"max_tokens":3}"#;
        assert!(
            validate(Api::Messages, messages, 1024, 3, 1, None)
                .is_ok_and(|result| !result.streaming && result.output_tokens == 3)
        );
        let embeddings =
            br#"{"model":"allowed","input":["hello","world"],"encoding_format":"base64"}"#;
        assert!(
            validate(Api::Embeddings, embeddings, 1024, 0, 0, None)
                .is_ok_and(|result| !result.streaming && result.output_tokens == 0)
        );
    }

    #[test]
    fn rejects_ambiguity_and_unrecognized_workload_controls() {
        let template = "\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]";
        for fields in [
            r#""model":"allowed","mo\u0064el":"denied","max_tokens":1"#,
            r#""model":"allowed","max_tokens":1,"max_completion_tokens":1"#,
            r#""model":"allowed","max_tokens":1,"stream":"true""#,
            r#""model":"allowed","max_tokens":1,"stream":null"#,
            r#""model":"allowed","max_tokens":1,"stream_options":{"include_usage":true}"#,
            r#""model":"allowed","max_tokens":1,"best_of":4"#,
            r#""model":"allowed","max_tokens":1,"min_tokens":4"#,
            r#""model":"allowed","max_tokens":1,"chat_template":"foo""#,
            r#""model":"allowed","max_tokens":1,"store":true"#,
            r#""model":"allowed","max_tokens":1,"modalities":["audio"]"#,
            r#""model":"allowed","max_tokens":1,"n":0"#,
            r#""model":"allowed","max_tokens":0"#,
            r#""model":"allowed","max_tokens":1.0"#,
            r#""model":"allowed","max_tokens":1e0"#,
            r#""model":"allowed""#,
        ] {
            let request = format!("{{{template},{fields}}}");
            assert_eq!(
                validate(Api::Chat, request.as_bytes(), 1024, 15, 1, None),
                Err(BAD_REQUEST),
                "{fields}"
            );
        }
        let denied = format!(r#"{{{template},"model":"Allowed","max_tokens":1}}"#);
        assert_eq!(
            validate(Api::Chat, denied.as_bytes(), 1024, 15, 1, None),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate(
                Api::Responses,
                br#"{"model":"allowed","input":"hi","max_output_tokens":1}"#,
                1024,
                15,
                1,
                None
            ),
            Err(BAD_REQUEST)
        );
        assert_eq!(
            validate(
                Api::Embeddings,
                br#"{"model":"allowed","input":[1,2],"stream":false}"#,
                1024,
                15,
                1,
                None
            ),
            Err(BAD_REQUEST)
        );
    }

    #[test]
    fn supports_inline_function_tools_and_rejects_remote_or_nested_duplicates() {
        let request = json!({
            "model": "allowed", "max_tokens": 32,
            "messages": [{"role": "user", "content": "What is https://example.invalid?"}],
            "tools": [{"type":"function", "function": {"name":"refund", "parameters": {
                "type":"object", "properties": {"order":{"type":"integer"}},
                "required":["order"], "additionalProperties":false
            }}}],
            "tool_choice":{"type":"function", "function":{"name":"refund"}}
        });
        assert!(validate(Api::Chat, request.to_string().as_bytes(), 4096, 32, 1, None).is_ok());
        for body in [
            br#"{"model":"allowed","max_tokens":16,"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.invalid/"}}]}]}"#.as_slice(),
            br#"{"model":"allowed","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"x","parameters":{"type":"object","type":"string"}}}]}"#,
            br#"{"model":"allowed","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"x","parameters":{"$ref":"https://example.invalid/"}}}]}"#,
            br#"{"model":"allowed","max_tokens":16,"messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"id","function":{"name":"x","arguments":"{\"a\":1,\"a\":2}"}}]}]}"#,
        ] {
            assert_eq!(validate(Api::Chat, body, 4096, 32, 1, None), Err(BAD_REQUEST));
        }
    }

    #[test]
    fn bounds_parse_work_and_estimates_multibyte_input() {
        let wide = format!("[{}]", ["0"; MAX_CONTAINER_ENTRIES + 1].join(","));
        let deep = format!(
            "{}0{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        let short_array = format!("[{}]", ["0"; MAX_CONTAINER_ENTRIES].join(","));
        let many_nodes = format!("[{}]", vec![short_array; 20].join(","));
        for body in [wide.as_str(), deep.as_str(), many_nodes.as_str(), "{} true"] {
            assert_eq!(parse_json(body.as_bytes()), Err(BAD_REQUEST));
        }
        assert_eq!(
            validate(
                Api::Chat,
                &vec![b' '; MAX_JSON_BYTES + 1],
                u64::MAX,
                32,
                1,
                None
            ),
            Err(TOO_LARGE)
        );
        let request = json!({"model": "allowed", "input": "短文".repeat(300)}).to_string();
        assert_eq!(
            validate(Api::Embeddings, request.as_bytes(), 1000, 0, 1, None),
            Err(TOO_LARGE)
        );
        assert!(validate(Api::Embeddings, request.as_bytes(), 1000, 0, 1, Some(1000)).is_ok());
    }

    #[test]
    fn validates_a_single_json_content_type_and_identity_encoding() {
        use header::{CONTENT_ENCODING, CONTENT_TYPE};
        let mut headers = HeaderMap::new();
        assert_eq!(
            check_headers(&headers),
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=\"UTF-8\""),
        );
        assert!(check_headers(&headers).is_ok());
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("IDentity"));
        assert!(check_headers(&headers).is_ok());
        headers.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(
            check_headers(&headers),
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            check_headers(&headers),
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
        headers.remove(CONTENT_ENCODING);
        headers.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(
            check_headers(&headers),
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
    }
}
