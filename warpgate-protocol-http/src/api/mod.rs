use poem_openapi::OpenApi;

mod api_tokens;
pub mod auth;
mod auth_scheme;
pub(crate) mod common;
mod credentials;
pub mod gitops_webhook;
pub mod info;
pub mod logo;
pub mod sign_out;
pub mod sso_backchannel_logout;
pub mod sso_provider_detail;
pub mod sso_provider_list;
pub mod statement_keys;
pub mod targets_list;
pub mod ticket_request_targets;
pub mod ticket_requests;
mod web_clients;
mod web_desktop;
mod web_ssh;

pub fn get() -> impl OpenApi {
    (
        auth::Api,
        sign_out::Api,
        info::Api,
        targets_list::Api,
        sso_provider_list::Api,
        sso_provider_detail::Api,
        sso_backchannel_logout::Api,
        credentials::Api,
        api_tokens::Api,
        ticket_requests::Api,
        ticket_request_targets::Api,
        web_ssh::Api,
        web_desktop::Api,
        statement_keys::Api,
    )
}

#[cfg(test)]
mod tests {
    use poem_openapi::OpenApiService;
    use regex::Regex;

    /// The committed schema the web client is generated from must equal the
    /// spec this crate generates (same construction as `src/main.rs`). The
    /// version string comes from git, so it is left out of the comparison.
    #[test]
    fn committed_openapi_schema_matches_the_code() {
        // Read when the test runs, not at compile time: CI deletes and
        // regenerates this file between its two test runs, and the test
        // binaries must still build while it is gone.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../warpgate-web/src/gateway/lib/openapi-schema.json"
        );
        let committed_text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read the committed schema {path}: {e}"));
        let mut committed: serde_json::Value = serde_json::from_str(&committed_text).unwrap();
        let version = committed["info"]["version"].as_str().unwrap().to_owned();

        let spec = OpenApiService::new(super::get(), "Warpgate HTTP proxy", &version)
            .server("/@warpgate/api")
            .spec();
        let re = Regex::new(r"PaginatedResponse<(?P<name>\w+)>").unwrap();
        let spec = re.replace_all(&spec, "Paginated$name");
        let mut generated: serde_json::Value = serde_json::from_str(&spec).unwrap();

        committed["info"]["version"] = serde_json::Value::Null;
        generated["info"]["version"] = serde_json::Value::Null;
        assert!(
            committed == generated,
            "warpgate-web/src/gateway/lib/openapi-schema.json is out of date with the code. \
             Regenerate it: `cd warpgate-web && npm run openapi:schema:gateway` \
             (or `cargo run -p warpgate-protocol-http > warpgate-web/src/gateway/lib/openapi-schema.json`), \
             then regenerate the client (`npm run openapi:client:gateway`) and commit both."
        );
    }
}
