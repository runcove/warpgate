use std::sync::LazyLock;

use data_encoding::BASE64;
use poem::web::Html;

/// The logo, in the page itself: a visitor may get this page on a target's
/// host without a session there, where Warpgate's assets are not served.
static LOGO: LazyLock<String> = LazyLock::new(|| {
    format!(
        "data:image/svg+xml;base64,{}",
        BASE64.encode(include_bytes!("../../warpgate-web/public/assets/brand.svg"))
    )
});

pub fn internal_page(
    heading: &str,
    message: &str,
    detail: Option<&str>,
    refresh_after: Option<u32>,
) -> Html<String> {
    let refresh = refresh_after.map_or_else(String::new, |seconds| {
        format!(r#"<meta http-equiv="refresh" content="{seconds}">"#)
    });
    let heading = html_escape::encode_text(heading);
    let message = html_escape::encode_text(message);
    let detail = detail.map_or_else(String::new, |detail| {
        format!("<p><small>{}</small></p>", html_escape::encode_text(detail))
    });

    Html(format!(
        r#"<!DOCTYPE html>
        {refresh}
        <style>
            :root {{
                color-scheme: light dark;
            }}

            body {{
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Segoe UI Symbol";
            }}

            img {{
                width: 100px;
            }}

            main {{
                width: 400px;
                margin: 200px auto;
            }}

            /* The colours of the other message pages. The logo is black and has no other colour. */
            @media (prefers-color-scheme: dark) {{
                body {{
                    background: #101828;
                    color: #f9fafb;
                }}

                img {{
                    filter: invert(1);
                }}
            }}
        </style>
        <main>
            <img src="{logo}" />
            <h1>{heading}</h1>
            <p>{message}</p>
            {detail}
        </main>
        "#,
        logo = *LOGO,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every part of the page is caller-supplied, and one of them is a target
    /// name an attacker can choose.
    #[test]
    fn every_part_is_escaped() {
        let Html(page) = internal_page(
            "<script>h</script>",
            "<script>m</script>",
            Some("<script>d</script>"),
            None,
        );
        assert!(!page.contains("<script>"), "{page}");
        assert!(page.contains("&lt;script&gt;h"));
        assert!(page.contains("&lt;script&gt;m"));
        assert!(page.contains("&lt;script&gt;d"));
    }

    /// The page loads nothing: its logo is part of it, as its policy allows.
    #[test]
    fn the_page_loads_nothing() {
        let Html(page) = internal_page("Heading", "Message", Some("Detail"), None);
        assert!(!page.contains("/@warpgate"), "{page}");
        assert_eq!(
            page.matches("src=").count(),
            page.matches(r#"src="data:image/svg+xml;base64,"#).count()
        );
        assert!(crate::WARPGATE_CSP.contains("img-src 'self' data:"));
    }

    #[test]
    fn refresh_and_detail_are_omitted_when_absent() {
        let Html(page) = internal_page("Heading", "Message", None, None);
        assert!(!page.contains("http-equiv"));
        assert!(!page.contains("<small>"));

        let Html(page) = internal_page("Heading", "Message", None, Some(3));
        assert!(page.contains(r#"<meta http-equiv="refresh" content="3">"#));
    }
}
