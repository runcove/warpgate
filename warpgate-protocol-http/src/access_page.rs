//! The page a signed-in browser gets, on the control-plane host, when it came
//! from an app's address it may not open: the target is not shared with the
//! user, or nothing has that address. The page is the same for both, to the
//! byte, and does not say which it was, nor the address, the target or its
//! owner. See [`crate::app_names`].

use std::sync::LazyLock;

use data_encoding::BASE64;
use poem::Response;
use poem::http::{StatusCode, header};
use sha2::{Digest, Sha256};

/// Light, or dark where the visitor's computer is set to dark. The
/// not-signed-in page has it too.
pub(crate) const STYLE: &str = "\
:root{color-scheme:light dark}\
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
background:#fff;color:#101828;font:16px/1.5 ui-sans-serif,system-ui,sans-serif}\
main{box-sizing:border-box;width:100%;max-width:30rem;padding:1.5rem;overflow-wrap:anywhere}\
h1{margin:0;font-size:1.25rem;line-height:1.3;font-weight:600}\
p{margin:.6rem 0 0;color:#364153;font-size:.9375rem}\
b{color:#101828;font-weight:600}\
@media(prefers-color-scheme:dark){\
body{background:#101828;color:#f9fafb}\
p{color:#d1d5dc}\
b{color:#f9fafb}}";

/// The page's own style, by its hash, and nothing else: no script runs and
/// nothing is loaded.
static CONTENT_SECURITY_POLICY: LazyLock<String> = LazyLock::new(|| {
    format!(
        "default-src 'none'; style-src 'sha256-{}'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
        BASE64.encode(&Sha256::digest(STYLE.as_bytes())),
    )
});

/// The page for the signed-in user `username`.
pub(crate) fn cannot_open_page(username: &str) -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .content_type("text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            CONTENT_SECURITY_POLICY.as_str(),
        )
        .body(page_html(username))
}

fn page_html(username: &str) -> String {
    let username = html_escape::encode_text(username);
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>You can't open this page</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n\
         <h1>You can't open this page</h1>\n\
         <p>You're signed in as <b>{username}</b>. This address isn't shared with you, or there is nothing here.</p>\n\
         <p>Check the address for typing mistakes. If it's right, ask the person who sent it to share it with <b>{username}</b>.</p>\n\
         </main>\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_page_escapes_the_name_and_loads_nothing() {
        let response = cannot_open_page("<script>x</script>&\"mira");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.header("cache-control"), Some("no-store"));
        let policy = response.header("content-security-policy").unwrap();
        assert!(policy.starts_with("default-src 'none';"), "{policy}");
        let html = response.into_body().into_string().await.unwrap();
        assert!(
            html.contains("&lt;script&gt;x&lt;/script&gt;&amp;"),
            "{html}"
        );
        for loads in ["<script", "/@warpgate", "src=", "href=", "<link", "url("] {
            assert!(!html.contains(loads), "{loads} is on the page: {html}");
        }
        assert!(STYLE.contains("@media(prefers-color-scheme:dark)"));
        assert_eq!(html.matches("<style>").count(), 1);
        assert!(html.contains(&format!("<style>{STYLE}</style>")));
    }
}
