use poem_openapi::OpenApi;

mod admin_roles;
mod certificate_credentials;
pub mod cluster_notifications;
pub mod cluster_proxy;
mod gitops;
mod secret_backends;
// The per-permission `require` gate, `PermissionGranted`, and the cluster variant are consumed
// by the Stage 3 endpoint migration; until every handler is moved onto these, parts of the
// module are intentionally unused.
#[allow(dead_code)]
mod admin_scheme;
pub(crate) mod common;
pub(crate) use admin_scheme::{
    AdminContext, ClusterOrAdminContext, guard_user_delete, guard_user_mutation,
    guard_user_removal, guard_user_role_add, guard_user_role_remove,
};
pub use common::{admin_permission_set, caller_prefix};
pub use limited_json::SELF_LIMITED_ROUTES;
mod known_hosts_detail;
mod known_hosts_list;
mod ldap_servers;
mod limited_json;
#[cfg(test)]
mod limited_lists_tests;
mod login_protection;
mod logs;
mod network_status;
mod otp_credentials;
#[cfg(test)]
mod page_stream_tests;
mod pagination;
mod parameters;
mod password_credentials;
mod public_key_credentials;
pub mod recordings_detail;
mod roles;
pub mod session_approvals;
mod sessions_detail;
pub mod sessions_list;
mod ssh_connection_test;
mod ssh_keys;
mod sso_credentials;
mod target_groups;
mod target_limits;
mod targets;
#[cfg(test)]
pub(crate) mod test_support;
pub mod ticket_request_details;
mod ticket_requests_detail;
mod ticket_requests_list;
mod tickets_detail;
mod tickets_list;
pub mod users;

pub use warpgate_common::api::AnySecurityScheme;

pub fn get() -> impl OpenApi {
    // The arrangement of brackets here is simply due to
    // the limited number of `impl OpenApi for (T1, T2, ...)` overloads
    // and has no semantic meaning
    (
        (
            (sessions_list::Api, sessions_detail::Api),
            recordings_detail::Api,
            (roles::ListApi, roles::DetailApi),
            (admin_roles::ListApi, admin_roles::DetailApi),
            (tickets_list::Api, tickets_detail::Api),
            (ticket_requests_list::Api, ticket_requests_detail::Api),
            (known_hosts_list::Api, known_hosts_detail::Api),
            ssh_keys::Api,
            logs::Api,
            (targets::ListApi, targets::DetailApi, targets::RolesApi),
            (target_groups::ListApi, target_groups::DetailApi),
            (users::ListApi, users::DetailApi, users::RolesApi),
            (
                password_credentials::ListApi,
                password_credentials::DetailApi,
            ),
        ),
        (
            (sso_credentials::ListApi, sso_credentials::DetailApi),
            (
                public_key_credentials::ListApi,
                public_key_credentials::DetailApi,
            ),
            (otp_credentials::ListApi, otp_credentials::DetailApi),
            (
                ldap_servers::ListApi,
                ldap_servers::DetailApi,
                ldap_servers::QueryApi,
                ldap_servers::ImportApi,
            ),
            parameters::Api,
            (
                ssh_connection_test::Api,
                login_protection::Api,
                network_status::Api,
            ),
            session_approvals::Api,
        ),
        (
            certificate_credentials::ListApi,
            certificate_credentials::DetailApi,
        ),
        (secret_backends::Api, gitops::Api),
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
            "/../warpgate-web/src/admin/lib/openapi-schema.json"
        );
        let committed_text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read the committed schema {path}: {e}"));
        let mut committed: serde_json::Value = serde_json::from_str(&committed_text).unwrap();
        let version = committed["info"]["version"].as_str().unwrap().to_owned();

        let spec = OpenApiService::new(super::get(), "Warpgate Web Admin", &version)
            .server("/@warpgate/admin/api")
            .spec();
        let re = Regex::new(r"PaginatedResponse<(?P<name>\w+)>").unwrap();
        let spec = re.replace_all(&spec, "Paginated$name");
        let mut generated: serde_json::Value = serde_json::from_str(&spec).unwrap();

        committed["info"]["version"] = serde_json::Value::Null;
        generated["info"]["version"] = serde_json::Value::Null;
        assert!(
            committed == generated,
            "warpgate-web/src/admin/lib/openapi-schema.json is out of date with the code. \
             Regenerate it: `cd warpgate-web && npm run openapi:schema:admin` \
             (or `cargo run -p warpgate-admin > warpgate-web/src/admin/lib/openapi-schema.json`), \
             then regenerate the client (`npm run openapi:client:admin`) and commit both."
        );
    }
}
