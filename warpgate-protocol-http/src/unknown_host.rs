//! `http.unknown_host_url`: where a browser goes that opens a page on a host
//! under the base host that nothing is bound to.

use std::sync::Arc;

use poem::http::{Method, StatusCode, header};
use poem::{Endpoint, IntoResponse, Request, Response};
use url::Url;
use warpgate_common::is_hostname_label;
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::ext::is_navigation_request;

use crate::HSTS;
use crate::middleware::{host_names, is_unbound_host, request_hostname};

/// Sends a page load on an unknown host to `http.unknown_host_url`, and
/// passes every other request on to `ep`.
///
/// It wraps the whole app, outside the session cookie, the tickets and
/// Warpgate's own routes, so the answer is the same whatever the request
/// carries: no session is read or stored and no ticket is spent.
pub async fn redirect_unknown_host<E: Endpoint>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Response> {
    match unknown_host_location(&req).await {
        Some(location) => Ok(Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::LOCATION, location.as_str())
            // As on every answer of a TLS listener; a plain-HTTP one has no
            // unknown hosts (`is_unbound_host`).
            .header(header::STRICT_TRANSPORT_SECURITY, HSTS)
            .finish()),
        None => Ok(ep.call(req).await?.into_response()),
    }
}

/// `http.unknown_host_url` with the request's host as its one parameter, or
/// `None` when the request is not redirected: the setting is off, it is not a
/// GET page load, or its host is malformed, the setting's own, or not an
/// unbound one ([`is_unbound_host`]).
async fn unknown_host_location(req: &Request) -> Option<Url> {
    if req.method() != Method::GET
        || req.headers().contains_key(header::UPGRADE)
        || !is_navigation_request(req)
    {
        return None;
    }
    let ctx = req.data::<UnauthenticatedRequestContext>()?;
    // A wrong value was refused when the config was loaded.
    let mut location = {
        let config = ctx.services().config.lock().await;
        config.store.http.unknown_host_url().ok()??
    };
    let host = ctx.trusted_host_header(req)?;
    if !is_well_formed_host(&host)
        || host_names(&host, location.host_str()?)
        || !is_unbound_host(ctx, req).await
    {
        return None;
    }
    location.query_pairs_mut().append_pair("host", &host);
    Some(location)
}

/// Whether `host`, a Host header value, is a DNS name with an optional port.
/// Narrower than [`request_hostname`], which takes any character an authority
/// may hold (`&`, `=`, `%`).
fn is_well_formed_host(host: &str) -> bool {
    let Some(name) = request_hostname(host) else {
        return false;
    };
    let port_ok = host
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(':'))
        .is_none_or(|port| port.parse::<u16>().is_ok());
    let name = name.strip_suffix('.').unwrap_or(name);
    port_ok && name.len() <= 253 && name.split('.').all(is_hostname_label)
}

#[cfg(test)]
mod tests {
    use poem::EndpointExt;
    use poem::endpoint::make_sync;
    use sea_orm::DatabaseConnection;
    use warpgate_common_http::PlainHttpListener;

    use super::*;

    const MAIN_HOST: &str = "gate.example.test";
    const BOUND_HOST: &str = "bound.gate.example.test:8443";
    const FREE_HOST: &str = "free.gate.example.test";
    const URL: &str = "https://www.example.com/unknown";
    const NAVIGATION: [(&str, &str); 2] = [
        ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("sec-fetch-mode", "navigate"),
    ];

    async fn context(url: Option<&str>) -> (UnauthenticatedRequestContext, DatabaseConnection) {
        let db = crate::test_db::memory_db().await;
        crate::test_db::insert_bound_target(&db, BOUND_HOST).await;
        let services = crate::test_db::services(db.clone()).await;
        {
            let mut config = services.config.lock().await;
            config.store.external_host = Some(MAIN_HOST.into());
            config.store.http.unknown_host_url = url.map(Into::into);
        }
        (UnauthenticatedRequestContext::new(services).await, db)
    }

    fn request(method: Method, path: &str, host: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = Request::builder()
            .method(method)
            .uri_str(path)
            .header("host", host);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.finish()
    }

    fn navigation(path: &str, host: &str) -> Request {
        request(Method::GET, path, host, &NAVIGATION)
    }

    /// The redirect's address, or `None` when the request went on to the
    /// app untouched.
    async fn answer(ctx: &UnauthenticatedRequestContext, req: Request) -> Option<String> {
        let app = make_sync(|_| "the app")
            .around(redirect_unknown_host)
            .data(ctx.clone());
        let response = app.call(req).await.unwrap().into_response();
        if response.status() == StatusCode::OK {
            assert_eq!(response.into_body().into_string().await.unwrap(), "the app");
            return None;
        }
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let header = |name| response.headers().get(name).unwrap().to_str().unwrap();
        assert_eq!(header(header::CACHE_CONTROL), "no-store");
        assert_eq!(header(header::STRICT_TRANSPORT_SECURITY), HSTS);
        Some(header(header::LOCATION).to_owned())
    }

    fn redirected(host: &str) -> Option<String> {
        Some(format!("{URL}?host={host}"))
    }

    #[tokio::test]
    async fn off_by_default() {
        let (ctx, _db) = context(None).await;
        for path in ["/", "/app?a=1", "/@warpgate"] {
            assert_eq!(answer(&ctx, navigation(path, FREE_HOST)).await, None);
        }
    }

    /// The address is the setting's: the path, the query and what else the
    /// request names or carries are not in it, on any route.
    #[tokio::test]
    async fn only_the_host_is_passed_on() {
        let (ctx, _db) = context(Some(URL)).await;
        for path in [
            "/",
            "/secret/path?token=secret&host=evil.example",
            "/?warpgate-ticket=secret",
            "//evil.example/x",
            "/@warpgate",
            "/@warpgate/admin",
            "/_warpgate/api/info",
        ] {
            assert_eq!(
                answer(&ctx, navigation(path, FREE_HOST)).await,
                redirected(FREE_HOST),
                "{path}"
            );
        }
        let mut headers = NAVIGATION.to_vec();
        headers.extend([
            ("x-forwarded-host", "evil.example"),
            ("cookie", "__Host-warpgate-http-session=stray"),
            ("x-warpgate-ticket", "secret"),
            ("authorization", "Bearer secret"),
        ]);
        assert_eq!(
            answer(&ctx, request(Method::GET, "/", FREE_HOST, &headers)).await,
            redirected(FREE_HOST)
        );
    }

    /// Only a well-formed name under the base host; the port is kept, encoded.
    #[tokio::test]
    async fn only_well_formed_hosts_under_the_base_host() {
        let (ctx, _db) = context(Some(URL)).await;
        for (host, encoded) in [
            (
                "free.gate.example.test:8443",
                "free.gate.example.test%3A8443",
            ),
            ("a.b.gate.example.test", "a.b.gate.example.test"),
            ("FREE.Gate.example.test.", "FREE.Gate.example.test."),
        ] {
            assert_eq!(
                answer(&ctx, navigation("/", host)).await,
                redirected(encoded),
                "{host}"
            );
        }
        let long = format!("{}.{MAIN_HOST}", "a".repeat(64));
        for host in [
            "elsewhere.test",
            "free.gate.example.test.evil.example",
            "freegate.example.test",
            "192.0.2.1",
            "[2001:db8::1]:8443",
            "localhost",
            "",
            "a&b=c.gate.example.test",
            "a%26b.gate.example.test",
            "a_b.gate.example.test",
            "-a.gate.example.test",
            "a..gate.example.test",
            "user@free.gate.example.test",
            "free.gate.example.test/x",
            "free.gate.example.test:port",
            "free.gate.example.test:99999",
            long.as_str(),
        ] {
            assert_eq!(answer(&ctx, navigation("/", host)).await, None, "{host}");
        }
    }

    #[tokio::test]
    async fn only_get_page_loads() {
        let (ctx, _db) = context(Some(URL)).await;
        for method in [Method::POST, Method::HEAD, Method::PUT, Method::OPTIONS] {
            let req = request(method.clone(), "/", FREE_HOST, &NAVIGATION);
            assert_eq!(answer(&ctx, req).await, None, "{method}");
        }
        let accept = NAVIGATION[0];
        for headers in [
            vec![],
            vec![("accept", "application/json")],
            vec![accept, ("sec-fetch-mode", "cors")],
            vec![accept, ("sec-fetch-mode", "websocket")],
            vec![accept, ("connection", "upgrade"), ("upgrade", "websocket")],
        ] {
            let req = request(Method::GET, "/", FREE_HOST, &headers);
            assert_eq!(answer(&ctx, req).await, None, "{headers:?}");
        }
        // A browser that sends no `Sec-Fetch-Mode`.
        assert_eq!(
            answer(&ctx, request(Method::GET, "/", FREE_HOST, &[accept])).await,
            redirected(FREE_HOST)
        );
    }

    #[tokio::test]
    async fn never_on_warpgates_own_hosts_or_the_settings_host() {
        let (ctx, _db) = context(Some("https://Www.gate.example.test/unknown")).await;
        ctx.services().config.lock().await.store.http.external_host =
            Some("admin.gate.example.test:8443".into());
        for host in [
            "gate.example.test",
            "GATE.example.test:443",
            "admin.gate.example.test",
            "Admin.Gate.Example.Test:8443",
            "www.gate.example.test",
            "WWW.gate.example.test:443",
            "www.gate.example.test.",
        ] {
            assert_eq!(answer(&ctx, navigation("/", host)).await, None, "{host}");
        }
        assert_eq!(
            answer(&ctx, navigation("/", FREE_HOST)).await.as_deref(),
            Some("https://www.gate.example.test/unknown?host=free.gate.example.test")
        );
    }

    /// Whoever asks: nobody is signed in here. An app's name is closed as a
    /// bound host is, so that it does not show whether the app exists.
    #[tokio::test]
    async fn never_on_a_bound_host_or_an_apps_name() {
        let (ctx, _db) = context(Some(URL)).await;
        ctx.services().config.lock().await.store.http.app_domain =
            "apps.gate.example.test".to_owned();
        for host in [
            BOUND_HOST,
            "BOUND.gate.example.test:8443",
            "shop.apps.gate.example.test",
        ] {
            assert_eq!(answer(&ctx, navigation("/", host)).await, None, "{host}");
        }
    }

    #[tokio::test]
    async fn never_on_a_plain_http_listener() {
        let (ctx, _db) = context(Some(URL)).await;
        let mut req = navigation("/", FREE_HOST);
        req.extensions_mut().insert(PlainHttpListener(true));
        assert_eq!(answer(&ctx, req).await, None);
    }
}
