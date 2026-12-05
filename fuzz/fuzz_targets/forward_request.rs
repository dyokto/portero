//! What a forward-auth request carries: method, URI, host and scheme in
//! headers, plus a context header. Every field is attacker-influenced, so the
//! whole mapping and its serialization must hold up.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use portero::config::Config;
use portero::mapping::{Evaluation, Mapper, RequestView, SubjectRef};
use serde::Deserialize;

/// The members the PDP needs, read back without `serde_json::Value`.
/// visado-authzen turns on serde_json's `raw_value` feature, and with it
/// `Value` takes an object whose key is `$serde_json::private::RawValue` for
/// raw JSON text, so a query parameter of that name made a valid body fail to
/// parse. Members not named here are skipped as `IgnoredAny`, which still
/// checks their syntax.
#[allow(dead_code)]
#[derive(Deserialize)]
struct Sent {
    subject: Subject,
    action: Action,
    resource: Resource,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Subject {
    id: String,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Action {
    name: String,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Resource {
    r#type: String,
    id: String,
}

static MAPPER: LazyLock<Option<Mapper>> = LazyLock::new(|| {
    Config::parse(
        r#"
[pdp]
url = "http://pdp.test"
[auth]
mode = "anonymous"
[mapping]
unmatched = "uri"
context_headers = ["x-tenant-id"]
[[mapping.routes]]
path = "/todos/{id}"
resource_type = "todo"
resource_id = "{id}"
[[mapping.routes]]
path = "/orgs/{org}/repos/{repo}"
"#,
    )
    .ok()?
    .mapper()
    .ok()
});

fuzz_target!(|data: &[u8]| {
    let Some(mapper) = MAPPER.as_ref() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut fields = text.split('\n');
    let (Some(method), Some(target), Some(host), Some(scheme)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return;
    };
    let tenant = fields.next().unwrap_or("");
    let headers: &[(&str, &str)] = &[("x-tenant-id", tenant)];
    let view = RequestView { method, scheme, host, target };
    if let Ok(mapped) = mapper.map(view, headers) {
        let eval = Evaluation {
            subject: SubjectRef { kind: "identity", id: "fuzz", properties: None },
            mapped: &mapped,
        };
        // What would go to the PDP is valid JSON with the four members of
        // an AuthZEN 1.0 §6.1 request.
        let body = serde_json::to_vec(&eval).expect("serializes");
        let _: Sent = serde_json::from_slice(&body).expect("valid JSON with the four members");
        assert!(portero::cache::key_of(&eval).is_ok());
    }
});
