pub mod api;
pub mod approvals;
pub use api::common::require_admin_permission;
use poem::http::header::CONTENT_SECURITY_POLICY;
use poem::middleware::SetHeader;
use poem::{EndpointExt, IntoEndpoint, Route};
use poem_openapi::OpenApiService;
use warpgate_common_http::WARPGATE_PLAYGROUND_CSP;
use warpgate_core::cluster::{CLOSE_SESSIONS_ROUTE, LIVE_STREAMS_ROUTE, NOTIFICATIONS_ROUTE};
use warpgate_version::warpgate_version;

pub fn admin_api_app() -> impl IntoEndpoint {
    let api_service =
        OpenApiService::new(crate::api::get(), "Warpgate admin API", warpgate_version())
            .server("/@warpgate/admin/api");

    // Stoplight Elements loads its assets from unpkg.com; the gateway's strict
    // default CSP would otherwise blank the playground.
    let ui = api_service
        .stoplight_elements()
        .with(SetHeader::new().overriding(CONTENT_SECURITY_POLICY, WARPGATE_PLAYGROUND_CSP));
    let spec = api_service.spec_endpoint();

    Route::new()
        .nest("", api_service)
        .nest("/playground", ui)
        .nest("/openapi.json", spec)
        .at(
            "/recordings/:id/stream",
            crate::api::recordings_detail::api_get_recording_stream,
        )
        .at(
            "/recordings/:id/tcpdump",
            crate::api::recordings_detail::api_get_recording_tcpdump,
        )
        .at(
            "/recordings/:id/data",
            crate::api::recordings_detail::api_get_recording_data,
        )
        .at(
            "/recordings/:id/index",
            crate::api::recordings_detail::api_get_recording_index,
        )
        .at(
            "/sessions/changes",
            crate::api::sessions_list::api_get_sessions_changes_stream,
        )
        .at(
            "/session-approvals/changes",
            crate::api::session_approvals::api_get_session_approvals_stream,
        )
        .at(
            NOTIFICATIONS_ROUTE,
            crate::api::cluster_notifications::api_post_cluster_notification,
        )
        .at(
            CLOSE_SESSIONS_ROUTE,
            crate::api::cluster_notifications::api_post_cluster_close_sessions,
        )
        .at(
            LIVE_STREAMS_ROUTE,
            crate::api::cluster_notifications::api_post_cluster_live_streams,
        )
}

#[cfg(test)]
mod tests {
    use poem_openapi::OpenApiService;

    /// `http.serve_unbound_http_targets` is read from the config file only:
    /// no admin API operation or schema names it, so the admin API and UI
    /// cannot change it.
    #[test]
    fn the_admin_api_cannot_set_serve_unbound_http_targets() {
        let spec = OpenApiService::new(crate::api::get(), "test", "0").spec();
        assert!(spec.contains("\"paths\""), "not an OpenAPI document");
        assert!(!spec.contains("serve_unbound"));
    }
}
