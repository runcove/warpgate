use openidconnect::url::Url;
use openidconnect::{CsrfToken, Nonce, PkceCodeVerifier, RedirectUrl};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{debug, error, warn};
use warpgate_tls::TlsCryptoLevel;

use crate::{
    GroupClaim, SsoClient, SsoError, SsoInternalProviderConfig, SsoLoginResponse, SsoResult,
    flatten_group_claim,
};

#[derive(Serialize, Deserialize, Debug)]
pub struct SsoLoginRequest {
    pub(crate) auth_url: Url,
    pub(crate) csrf_token: CsrfToken,
    pub(crate) nonce: Nonce,
    pub(crate) redirect_url: RedirectUrl,
    pub(crate) pkce_verifier: Option<PkceCodeVerifier>,
    pub(crate) config: SsoInternalProviderConfig,
    /// When the handshake began, in unix seconds. A handshake stored before
    /// this field existed reads as `0`.
    #[serde(default)]
    pub(crate) started_at: i64,
    /// Whether the handshake demanded a fresh login at the provider
    /// (`Reauth::Force`).
    #[serde(default)]
    pub(crate) forced: bool,
}

impl SsoLoginRequest {
    pub const fn auth_url(&self) -> &Url {
        &self.auth_url
    }

    pub const fn csrf_token(&self) -> &CsrfToken {
        &self.csrf_token
    }

    /// When the handshake began, in unix seconds.
    pub const fn started_at(&self) -> i64 {
        self.started_at
    }

    /// Whether the handshake demanded a fresh login at the provider.
    pub const fn forced(&self) -> bool {
        self.forced
    }

    pub fn verify_state(&self, state: &str) -> bool {
        self.csrf_token()
            .secret()
            .as_bytes()
            .ct_eq(state.as_bytes())
            .into()
    }

    pub const fn redirect_url(&self) -> &RedirectUrl {
        &self.redirect_url
    }

    pub async fn verify_code(
        self,
        code: String,
        crypto_level: TlsCryptoLevel,
    ) -> Result<SsoLoginResponse, SsoError> {
        let client = SsoClient::new(self.config, crypto_level)?;
        let result = client
            .finish_login(self.pkce_verifier, self.redirect_url, &self.nonce, code)
            .await?;
        // The one place `auth_time` is read: from the ID token `finish_login`
        // verified against this handshake's own nonce. Every other path that
        // maps claims (the bearer-token flow) leaves it `None`, because a token
        // not bound to a handshake of ours says nothing about when the user
        // last signed in here, and a replayed older token must never stamp.
        let auth_time = result
            .claims
            .auth_time()
            .map(|auth_time| auth_time.timestamp());
        let mut response = map_sso_result(&client, result).await?;
        response.auth_time = auth_time;
        Ok(response)
    }
}

/// Map verified OIDC claims (+ optional userinfo claims) into a SsoLoginResponse.
/// Shared by the interactive code flow and the bearer-token (kubectl) flow.
pub async fn map_sso_result(
    client: &SsoClient,
    result: SsoResult,
) -> Result<SsoLoginResponse, SsoError> {
    let config = client.config();
    debug!("OIDC claims: {:?}", result.claims);
    debug!("OIDC userinfo claims: {:?}", result.userinfo_claims);

    macro_rules! get_claim {
        ($method:ident) => {
            result
                .claims
                .$method()
                .or(result.userinfo_claims.as_ref().and_then(|x| x.$method()))
        };
    }

    // Username resolution order:
    // 1. the provider's `username_claim`, read from the raw ID token JSON (not
    //    via serde(flatten), which would let a malicious claim shadow a typed
    //    field such as warpgate_roles). When one is configured and the token
    //    lacks it, the sign-in is refused: no fallback;
    // 2. `preferred_username`, unless absent or empty;
    // 3. `email`.
    let custom_username =
        resolve_custom_username(config.username_claim(), result.raw_id_token_claims.as_ref())?;

    let preferred_username = custom_username
        .or_else(|| {
            [
                result.claims.preferred_username(),
                result
                    .userinfo_claims
                    .as_ref()
                    .and_then(|x| x.preferred_username()),
            ]
            .into_iter()
            .flatten()
            .map(|x| x.as_str())
            .find(|x| !x.is_empty())
            .map(ToString::to_string)
        })
        .or_else(|| {
            get_claim!(email)
                .map(|x| x.as_str())
                .map(ToString::to_string)
        });

    let name = get_claim!(name)
        .and_then(|x| x.get(None))
        .map(|x| x.as_str())
        .map(ToString::to_string);

    let email = get_claim!(email)
        .map(|x| x.as_str())
        .map(ToString::to_string);
    let email_verified = get_claim!(email_verified);

    let (access_groups, admin_groups) = match crate::google_groups::fetch_groups_if_configured(
        config,
        client.http_client(),
        email.as_deref(),
    )
    .await
    {
        Ok(Some(google_groups)) => (Some(google_groups.clone()), Some(google_groups)),
        Ok(None) if !config.supports_role_claims() => (None, None),
        Ok(None) => (
            extract_groups(
                &result,
                config.roles_claim(),
                config.role_mappings().is_some(),
            ),
            extract_groups(
                &result,
                config.admin_roles_claim(),
                config.admin_role_mappings().is_some(),
            ),
        ),
        Err(e) => {
            error!("Failed to fetch Google groups: {e}");
            (None, None)
        }
    };

    Ok(SsoLoginResponse {
        preferred_username,
        name,
        email,
        email_verified,
        access_roles: access_groups,
        admin_roles: admin_groups,
        id_token: result.token.clone(),
        // Never read from the claims here: see `SsoLoginRequest::verify_code`.
        auth_time: None,
        subject: result.claims.subject().to_string(),
        sid: result
            .claims
            .additional_claims()
            .0
            .get("sid")
            .and_then(|sid| sid.as_str())
            .map(ToString::to_string),
    })
}

/// Resolve the operator-configured custom username claim out of the raw ID
/// token JSON.
///
/// `Ok(None)` only when no claim is configured. A configured claim that is
/// missing, empty or not a string refuses the sign-in: falling through to
/// `preferred_username` or `email` would sign the user in under a name the IdP
/// user may be able to set. The claim value is a username and is never logged;
/// the claim name and the names actually present are.
fn resolve_custom_username(
    claim_name: Option<&str>,
    raw_id_token_claims: Option<&serde_json::Value>,
) -> Result<Option<String>, SsoError> {
    let Some(claim_name) = claim_name else {
        return Ok(None);
    };
    let refuse = || SsoError::UsernameClaimMissing {
        claim: claim_name.to_owned(),
    };

    let Some(claims) = raw_id_token_claims else {
        warn!(
            "`username_claim` is set to {claim_name:?} but no raw ID token claims are available; refusing the sign-in"
        );
        return Err(refuse());
    };

    let Some(value) = claims.get(claim_name) else {
        warn!(
            "`username_claim` {claim_name:?} is not present in the ID token claims; refusing the sign-in. Claims present: {:?}",
            claims
                .as_object()
                .map(|o| o.keys().collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        return Err(refuse());
    };

    let Some(username) = value.as_str().filter(|x| !x.is_empty()) else {
        warn!(
            "`username_claim` {claim_name:?} is present but is not a non-empty JSON string (it is a {}); refusing the sign-in",
            json_type_name(value),
        );
        return Err(refuse());
    };

    Ok(Some(username.to_owned()))
}

/// Name a JSON value's type for diagnostics, without revealing its contents.
const fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// `None` leaves the user's roles as they are.
///
/// `mapped`: the provider maps the claim's groups to roles. The claim is then
/// the whole list of the user's groups, and identity providers leave it out
/// for a user who has none, so a login without it has no groups. That only
/// holds once userinfo was read as well: a failed userinfo request must not
/// take roles away.
fn extract_groups(result: &SsoResult, claim: &str, mapped: bool) -> Option<Vec<String>> {
    let userinfo_claims = result
        .userinfo_claims
        .as_ref()
        .map(|u| &u.additional_claims().0);
    let Some(raw) = result
        .claims
        .additional_claims()
        .0
        .get(claim)
        .or_else(|| userinfo_claims.and_then(|c| c.get(claim)))
    else {
        if !mapped {
            return None;
        }
        let id_token_claims = result.claims.additional_claims().0.keys();
        let Some(userinfo_claims) = userinfo_claims else {
            warn!(
                "Claim {claim:?} not found and userinfo was not read - roles will not be synced. ID token claims: {:?}",
                id_token_claims.collect::<Vec<_>>(),
            );
            return None;
        };
        debug!(
            "Claim {claim:?} not found - the user has no groups. ID token claims: {:?}, userinfo claims: {:?}",
            id_token_claims.collect::<Vec<_>>(),
            userinfo_claims.keys().collect::<Vec<_>>(),
        );
        return Some(Vec::new());
    };
    match serde_json::from_value::<GroupClaim>(raw.clone()) {
        Ok(claim) => Some(flatten_group_claim(claim)),
        Err(e) => {
            warn!("Claim {claim:?} is not a list of role names, ignoring: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[tokio::test]
    async fn empty_preferred_username_falls_back_to_userinfo_email() {
        let claims = json!({
            "iss": "https://idp.example.com", "sub": "alice",
            "aud": "warpgate", "iat": 1, "exp": 2,
            "preferred_username": "",
        });
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key =
            jsonwebtoken::EncodingKey::from_ec_pem(key_pair.serialize_pem().as_bytes()).unwrap();
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256),
            &claims,
            &key,
        )
        .unwrap()
        .parse()
        .unwrap();
        let result = crate::SsoResult {
            token,
            claims: serde_json::from_value(claims).unwrap(),
            userinfo_claims: Some(
                openidconnect::UserInfoClaims::from_json::<std::io::Error>(
                    &serde_json::to_vec(&json!({
                        "sub": "alice", "email": "alice@example.com", "email_verified": true,
                    }))
                    .unwrap(),
                    None,
                )
                .unwrap(),
            ),
            raw_id_token_claims: None,
        };
        let config = serde_json::from_value(json!({
            "type": "custom", "client_id": "warpgate", "client_secret": "secret",
            "issuer_url": "https://idp.example.com", "scopes": [],
        }))
        .unwrap();
        let client = crate::SsoClient::new(config, warpgate_tls::TlsCryptoLevel::Normal).unwrap();
        let response = super::map_sso_result(&client, result).await.unwrap();
        assert_eq!(
            response.preferred_username.as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn a_configured_string_claim_resolves() {
        let claims = json!({"EXTRAUsername": "alice", "email": "alice@example.com"});
        assert_eq!(
            super::resolve_custom_username(Some("EXTRAUsername"), Some(&claims)).unwrap(),
            Some("alice".to_owned())
        );
    }

    #[test]
    fn an_unconfigured_claim_resolves_to_none_without_inspecting_claims() {
        let claims = json!({"EXTRAUsername": "alice"});
        assert_eq!(
            super::resolve_custom_username(None, Some(&claims)).unwrap(),
            None
        );
        assert_eq!(super::resolve_custom_username(None, None).unwrap(), None);
    }

    fn refused(result: Result<Option<String>, super::SsoError>) -> bool {
        matches!(
            result,
            Err(super::SsoError::UsernameClaimMissing { ref claim }) if claim == "EXTRAUsername"
        )
    }

    #[test]
    fn a_configured_claim_with_no_raw_claims_at_all_refuses() {
        assert!(refused(super::resolve_custom_username(
            Some("EXTRAUsername"),
            None
        )));
    }

    #[test]
    fn a_configured_claim_absent_from_the_token_refuses_rather_than_falling_back() {
        let claims =
            json!({"preferred_username": "alice@example.com", "email": "alice@example.com"});
        assert!(refused(super::resolve_custom_username(
            Some("EXTRAUsername"),
            Some(&claims)
        )));
    }

    #[test]
    fn a_configured_claim_that_is_not_a_non_empty_string_refuses() {
        for value in [
            json!(42),
            json!(null),
            json!(["alice"]),
            json!({"u": 1}),
            json!(""),
        ] {
            let claims = json!({"EXTRAUsername": value, "preferred_username": "alice"});
            assert!(
                refused(super::resolve_custom_username(
                    Some("EXTRAUsername"),
                    Some(&claims)
                )),
                "claim {value} must refuse the sign-in, not fall back"
            );
        }
    }
}
