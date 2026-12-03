//! Route templates come from the operator and paths from the client: parse
//! a template from the first line and match the rest against it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use portero::route::{Params, Template};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (template, path) = text.split_once('\n').unwrap_or((text, "/"));
    let Ok(template) = Template::parse(template) else {
        return;
    };
    let mut params = Params::new();
    if portero::path::check_path(path).is_ok() && template.matches(path, &mut params) {
        for (_, value) in params.iter() {
            assert!(!value.is_empty() && !value.contains('/'));
        }
    }
});
