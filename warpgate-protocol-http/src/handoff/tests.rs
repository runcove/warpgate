use uuid::Uuid;

use super::*;
use crate::test_db::memory_db;

const HOST: &str = "vm1.warp.example";

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_800_000_000 + seconds)
}

struct Flow {
    target: TargetId,
    user: UserId,
    session: UserSessionId,
    nonce: String,
    token: String,
}

async fn minted(db: &sea_orm::DatabaseConnection) -> Flow {
    let target = TargetId(Uuid::new_v4());
    let user = UserId(Uuid::new_v4());
    let session = UserSessionId(Uuid::new_v4());
    let opened = open(db, OpenedFor::Target(target), HOST, "/page?x=1", at(0))
        .await
        .unwrap()
        .unwrap();
    let row = super::opened(db, &opened.challenge, at(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.target_id, row.hostname.as_str()), (target, HOST));
    let token = mint(
        db,
        &opened.challenge,
        user,
        session,
        Some(at(-5)),
        Some(at(-7)),
        at(2),
    )
    .await
    .unwrap()
    .unwrap();
    Flow {
        target,
        user,
        session,
        nonce: opened.nonce,
        token,
    }
}

#[tokio::test]
async fn unit_handoff_flow_redeems_once() {
    let db = memory_db().await;
    let flow = minted(&db).await;
    let redeemed = redeem(
        &db,
        &flow.token,
        flow.target,
        HOST,
        Some(&flow.nonce),
        at(3),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        redeemed,
        Redeemed {
            user_id: flow.user,
            user_session_id: flow.session,
            last_sso_at: Some(at(-5)),
            signed_in_at: Some(at(-7)),
            target_id: flow.target,
            hostname: HOST.into(),
            next: "/page?x=1".into(),
        }
    );
    // Replay.
    assert_eq!(
        redeem(
            &db,
            &flow.token,
            flow.target,
            HOST,
            Some(&flow.nonce),
            at(4)
        )
        .await
        .unwrap(),
        Err(RedeemRefusal::UnknownToken)
    );
}

#[tokio::test]
async fn unit_handoff_host_compare_ignores_port_case_and_trailing_dot() {
    let db = memory_db().await;
    let flow = minted(&db).await;
    assert!(
        redeem(
            &db,
            &flow.token,
            flow.target,
            "VM1.warp.example.:443",
            Some(&flow.nonce),
            at(3)
        )
        .await
        .unwrap()
        .is_ok()
    );
}

/// Every refusal deletes the handoff, so the right browser cannot try again.
#[tokio::test]
async fn unit_handoff_refusals_delete_the_handoff() {
    let db = memory_db().await;
    type Case = fn(&Flow) -> (TargetId, &'static str, Option<String>, RedeemRefusal);
    let cases: [Case; 4] = [
        |f| {
            (
                f.target,
                "vm2.warp.example",
                Some(f.nonce.clone()),
                RedeemRefusal::WrongHost,
            )
        },
        |f| {
            (
                TargetId(Uuid::new_v4()),
                HOST,
                Some(f.nonce.clone()),
                RedeemRefusal::WrongHost,
            )
        },
        |f| {
            (
                f.target,
                HOST,
                None,
                RedeemRefusal::WrongNonce {
                    next: "/page?x=1".into(),
                },
            )
        },
        |f| {
            (
                f.target,
                HOST,
                Some(format!("{}x", f.nonce)),
                RedeemRefusal::WrongNonce {
                    next: "/page?x=1".into(),
                },
            )
        },
    ];
    for case in cases {
        let flow = minted(&db).await;
        let (target, host, nonce, refusal) = case(&flow);
        assert_eq!(
            redeem(&db, &flow.token, target, host, nonce.as_deref(), at(3))
                .await
                .unwrap(),
            Err(refusal)
        );
        assert_eq!(
            redeem(
                &db,
                &flow.token,
                flow.target,
                HOST,
                Some(&flow.nonce),
                at(3)
            )
            .await
            .unwrap(),
            Err(RedeemRefusal::UnknownToken)
        );
    }
}

#[tokio::test]
async fn unit_handoff_token_expires() {
    let db = memory_db().await;
    let flow = minted(&db).await;
    let late = at(2) + TOKEN_LIFETIME;
    assert_eq!(
        redeem(&db, &flow.token, flow.target, HOST, Some(&flow.nonce), late)
            .await
            .unwrap(),
        Err(RedeemRefusal::UnknownToken)
    );
}

#[tokio::test]
async fn unit_handoff_challenge_mints_once_and_only_if_issued() {
    let db = memory_db().await;
    let opened = open(
        &db,
        OpenedFor::Target(TargetId(Uuid::new_v4())),
        HOST,
        "/",
        at(0),
    )
    .await
    .unwrap()
    .unwrap();
    let (user, session) = (UserId(Uuid::new_v4()), UserSessionId(Uuid::new_v4()));
    assert!(
        mint(&db, "not-issued", user, session, None, None, at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        super::opened(&db, "not-issued", at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mint(&db, &opened.challenge, user, session, None, None, at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        super::opened(&db, &opened.challenge, at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mint(&db, &opened.challenge, user, session, None, None, at(1))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn unit_handoff_challenge_expires_and_is_purged() {
    let db = memory_db().await;
    let opened = open(
        &db,
        OpenedFor::Target(TargetId(Uuid::new_v4())),
        HOST,
        "/",
        at(0),
    )
    .await
    .unwrap()
    .unwrap();
    let late = at(0) + OPEN_LIFETIME;
    assert!(
        super::opened(&db, &opened.challenge, late)
            .await
            .unwrap()
            .is_none()
    );
    let (user, session) = (UserId(Uuid::new_v4()), UserSessionId(Uuid::new_v4()));
    assert!(
        mint(&db, &opened.challenge, user, session, None, None, late)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(purge_expired(&db, late).await.unwrap(), 1);
}

/// The database holds hashes only.
#[tokio::test]
async fn unit_handoff_stores_no_secret() {
    use sea_orm::EntityTrait;
    let db = memory_db().await;
    let opened = open(
        &db,
        OpenedFor::Target(TargetId(Uuid::new_v4())),
        HOST,
        "/",
        at(0),
    )
    .await
    .unwrap()
    .unwrap();
    let token = mint(
        &db,
        &opened.challenge,
        UserId(Uuid::new_v4()),
        UserSessionId(Uuid::new_v4()),
        None,
        None,
        at(1),
    )
    .await
    .unwrap()
    .unwrap();
    let row = HttpHandoff::Entity::find().one(&db).await.unwrap().unwrap();
    let stored = format!("{row:?}");
    for secret in [&opened.challenge, &opened.nonce, &token] {
        assert!(!stored.contains(secret.as_str()));
    }
}

/// A ceiling of `stored` handoffs in all, with no lower one per host.
fn total(stored: u64) -> Ceiling {
    Ceiling {
        stored,
        per_host: stored,
        unknown: stored,
    }
}

/// Unknown names have a store of their own: they take no room of a
/// target's, and when theirs is full the oldest goes and nobody is
/// refused. The full store of the targets refuses both alike, and so does
/// one host's share.
#[tokio::test]
async fn unit_handoff_unknown_names_have_a_store_of_their_own() {
    let db = memory_db().await;
    let ceiling = Ceiling {
        stored: 2,
        per_host: 2,
        unknown: 3,
    };
    let host = |n: i64| format!("unknown{n}.warp.example");
    let mut challenges = vec![];
    for n in 0..5 {
        let opened = open_below(
            &db,
            ceiling,
            OpenedFor::UnknownName,
            &host(n),
            "/page?token=secret",
            at(n),
        )
        .await
        .unwrap();
        challenges.push(opened.expect("an unknown name was refused").challenge);
    }
    let mut kept = vec![];
    for challenge in &challenges {
        kept.push(opened(&db, challenge, at(5)).await.unwrap());
    }
    assert_eq!(
        kept.iter().map(Option::is_some).collect::<Vec<_>>(),
        [false, false, true, true, true],
        "not the oldest were dropped"
    );
    for row in kept.into_iter().flatten() {
        assert_eq!(row.target_id, HttpHandoff::NO_TARGET);
        assert_eq!(row.next, "/", "the page was kept");
    }
    // It never gets a token.
    let token = mint(
        &db,
        &challenges[4],
        UserId(Uuid::new_v4()),
        UserSessionId(Uuid::new_v4()),
        None,
        None,
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(token, None);

    // One host's share counts for both kinds.
    for (opened_for, host) in [
        (OpenedFor::UnknownName, host(4)),
        (
            OpenedFor::Target(TargetId(Uuid::new_v4())),
            "vm.warp.example".into(),
        ),
    ] {
        let mut results = vec![];
        for _ in 0..3 {
            let opened = open_below(&db, ceiling, opened_for, &host, "/", at(6)).await;
            results.push(opened.unwrap().is_some());
        }
        assert!(!results[2], "{opened_for:?} went past its share");
    }
    // The targets' store is full now: 2 of 2.
    for opened_for in [
        OpenedFor::UnknownName,
        OpenedFor::Target(TargetId(Uuid::new_v4())),
    ] {
        let opened = open_below(&db, ceiling, opened_for, "new.warp.example", "/", at(7));
        assert!(opened.await.unwrap().is_none(), "{opened_for:?}");
    }
}

/// One target at its share of the store is refused a handoff and none is
/// recorded, while other targets still open theirs; once its expired
/// handoffs are purged it opens again.
#[tokio::test]
async fn unit_handoff_one_target_cannot_fill_the_store() {
    let db = memory_db().await;
    let ceiling = Ceiling {
        stored: 10,
        per_host: 2,
        unknown: 10,
    };
    let flooded = TargetId(Uuid::new_v4());
    let other = TargetId(Uuid::new_v4());
    for _ in 0..2 {
        assert!(
            open_below(&db, ceiling, OpenedFor::Target(flooded), HOST, "/", at(0))
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        open_below(&db, ceiling, OpenedFor::Target(flooded), HOST, "/", at(1))
            .await
            .unwrap()
            .is_none(),
        "a target past its share opened a handoff"
    );
    assert_eq!(HttpHandoff::count(&db).await.unwrap(), 2);
    assert!(
        open_below(
            &db,
            ceiling,
            OpenedFor::Target(other),
            "vm2.warp.example",
            "/",
            at(1)
        )
        .await
        .unwrap()
        .is_some(),
        "another target was refused"
    );

    let late = at(OPEN_LIFETIME.as_secs() as i64 + 2);
    purge_expired(&db, late).await.unwrap();
    assert!(
        open_below(&db, ceiling, OpenedFor::Target(flooded), HOST, "/", late)
            .await
            .unwrap()
            .is_some()
    );
}

/// At the ceiling a handoff is refused and none is recorded, and every
/// stored handoff stays usable: nothing is evicted to make room. Once
/// the expired ones are purged, handoffs open again.
#[tokio::test]
async fn unit_handoff_store_ceiling_refuses_and_evicts_nothing() {
    let db = memory_db().await;
    let target = TargetId(Uuid::new_v4());
    let mut kept = vec![];
    for _ in 0..3 {
        let opened = open_below(&db, total(3), OpenedFor::Target(target), HOST, "/", at(0))
            .await
            .unwrap();
        kept.push(opened.expect("below the ceiling").challenge);
    }
    assert!(
        open_below(&db, total(3), OpenedFor::Target(target), HOST, "/", at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(HttpHandoff::count(&db).await.unwrap(), 3);
    for challenge in &kept {
        assert!(
            opened(&db, challenge, at(1)).await.unwrap().is_some(),
            "a stored handoff was evicted"
        );
    }
    let token = mint(
        &db,
        &kept[0],
        UserId(Uuid::new_v4()),
        UserSessionId(Uuid::new_v4()),
        None,
        None,
        at(1),
    )
    .await
    .unwrap();
    assert!(token.is_some(), "a handoff at the ceiling no longer mints");

    let late = at(OPEN_LIFETIME.as_secs() as i64 + 1);
    purge_expired(&db, late).await.unwrap();
    assert!(
        open_below(&db, total(3), OpenedFor::Target(target), HOST, "/", late)
            .await
            .unwrap()
            .is_some()
    );
}

/// Each source address has its own limit for each step, and the
/// unknown address one shared limit.
#[test]
fn unit_handoff_rate_limit_is_per_address_and_step() {
    let limit = RateLimit::per_minute(NonZeroU32::new(2).unwrap());
    let a: Option<IpAddr> = Some("192.0.2.1".parse().unwrap());
    let b: Option<IpAddr> = Some("192.0.2.2".parse().unwrap());
    assert!(limit.allows(Step::Open, a));
    assert!(limit.allows(Step::Open, a));
    assert!(!limit.allows(Step::Open, a));
    assert!(limit.allows(Step::Redeem, a));
    assert!(limit.allows(Step::Start, a));
    assert!(limit.allows(Step::Open, b));
    assert!(limit.allows(Step::Open, None));
    assert!(limit.allows(Step::Open, None));
    assert!(!limit.allows(Step::Open, None));
    assert!(!limit.allows(Step::Open, a));
}

/// An IPv6 client counts by its /64: every address in one /64 shares a
/// limit, the next /64 has its own, and an IPv4-mapped address counts as
/// its IPv4 address.
#[test]
fn unit_handoff_rate_limit_counts_ipv6_by_its_64() {
    let limit = RateLimit::per_minute(NonZeroU32::new(2).unwrap());
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    assert!(limit.allows(Step::Open, ip("2001:db8:1:2::1")));
    assert!(limit.allows(Step::Open, ip("2001:db8:1:2:ffff:ffff:ffff:ffff")));
    assert!(!limit.allows(Step::Open, ip("2001:db8:1:2:abcd::9")));
    assert!(limit.allows(Step::Open, ip("2001:db8:1:3::1")));

    assert!(limit.allows(Step::Open, ip("192.0.2.7")));
    assert!(limit.allows(Step::Open, ip("::ffff:192.0.2.7")));
    assert!(!limit.allows(Step::Open, ip("192.0.2.7")));
    assert!(limit.allows(Step::Open, ip("192.0.2.8")));
}

/// The domain both hosts are in, the narrowest one; none for an address, a
/// single label or names under different domains.
#[test]
fn the_shared_domain_is_the_narrowest_both_hosts_are_in() {
    for (control_plane, bound, shared) in [
        ("warp.example", "vm1.warp.example", Some("warp.example")),
        ("admin.warp.example", "warp.example", Some("warp.example")),
        (
            "Gate.Corp.example",
            "a.apps.corp.example:8443",
            Some("corp.example"),
        ),
        ("warp.example", "notwarp.example", None),
        ("gate.test", "app.example", None),
        ("localhost", "app.localhost", None),
        ("10.0.1.1", "10.0.2.1", None),
        ("127.0.0.1", "app.example.com", None),
        ("[::1]", "[::1]:8443", None),
    ] {
        assert_eq!(
            shared_domain(control_plane, bound).as_deref(),
            shared,
            "{control_plane} and {bound}"
        );
    }
}

mod endpoint {
    //! The redeem route behind the session middleware production uses.
    use poem::session::ServerSession;
    use poem::test::{TestClient, TestResponse};
    use poem::{EndpointExt, Route, get, handler};
    use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::{HttpSession, Target};

    use super::*;
    use crate::common::{SESSION_COOKIE_NAME, session_cookie_config};
    use crate::session_storage::SharedSessionStorage;
    use crate::test_db::services;

    /// Gives the browser a session holding something.
    #[handler]
    fn seed(session: &Session) {
        session.set("seeded", true);
    }

    /// Gives the browser a target-host session for the target in the
    /// query, on [`HOST`], under an open user session.
    #[handler]
    async fn seed_bound(req: &Request, session: &Session) {
        let ctx = req.data::<UnauthenticatedRequestContext>().unwrap();
        let target_id = TargetId(query_value(req, "target").unwrap().parse().unwrap());
        let user_id = UserId(Uuid::new_v4());
        let user_session_id = UserSessionId(Uuid::new_v4());
        warpgate_db_entities::UserSession::ActiveModel {
            id: Set(user_session_id),
            username: Set(Some("user".into())),
            user_id: Set(Some(user_id)),
            remote_address: Set("127.0.0.1:443".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        }
        .insert(&ctx.services().db)
        .await
        .unwrap();
        session.set(SESSION_ID_SESSION_KEY, user_session_id);
        session.set_bound_auth(BoundSessionAuthorization {
            user_id,
            username: "user".into(),
            target_id,
            hostname: HOST.into(),
        });
    }

    async fn bound_target(db: &DatabaseConnection) -> TargetId {
        insert_bound_target(db, false).await
    }

    /// A public target on [`HOST`]: served there without a sign-in.
    async fn public_bound_target(db: &DatabaseConnection) -> TargetId {
        insert_bound_target(db, true).await
    }

    async fn insert_bound_target(db: &DatabaseConnection, public: bool) -> TargetId {
        let id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(id),
            name: Set(format!("target-{id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {"url": "http://h", "external_host": HOST, "public": public}
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            provider: Set(None),
            creator_user_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn app(db: DatabaseConnection) -> impl poem::Endpoint {
        let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await).await;
        Route::new()
            .at("/seed", get(seed))
            .at("/seed-bound", get(seed_bound))
            .at(format!("/@warpgate{REDEEM_PATH}"), get(redeem_endpoint))
            .data(SessionStore::new())
            .data(ctx)
            .with(ServerSession::new(
                session_cookie_config(),
                SharedSessionStorage::new(db),
            ))
    }

    fn session_cookie(resp: &TestResponse) -> String {
        resp.0
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .find(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
            .expect("a session cookie")
            .to_owned()
    }

    fn clears_the_nonce(resp: &TestResponse) -> bool {
        resp.0
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.starts_with(&format!("{HANDOFF_COOKIE_NAME}=;")))
    }

    async fn stored(db: &DatabaseConnection, cookie: &str) -> bool {
        let (_, id) = cookie.split_once('=').unwrap();
        HttpSession::Entity::find_by_id(id.to_owned())
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    /// Any site can send a browser to the redeem route with a token that
    /// was never issued: that changes nothing in the browser, and sends
    /// it to open a handoff of its own.
    #[tokio::test]
    async fn an_unknown_token_leaves_the_browser_session_alone() {
        let db = memory_db().await;
        bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);
        let cookie = session_cookie(&cli.get("/seed").header("host", HOST).send().await);

        for path in [
            format!("/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}=junk"),
            format!("/@warpgate{REDEEM_PATH}"),
        ] {
            let resp = cli
                .get(&path)
                .header("host", HOST)
                .header("cookie", &cookie)
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header(
                "location",
                format!("https://{HOST}/?{HANDOFF_RETRY_PARAM}=1"),
            );
            assert!(!clears_the_nonce(&resp), "{path}");
            assert!(stored(&db, &cookie).await, "{path} dropped the session");
        }
    }

    /// Past its rate limit a source address gets a plain 429 from the
    /// redeem route for a token that counts for nothing, and nothing changes.
    /// A token that counts is spent all the same: refused with a 429 it would
    /// stay good, in an address the app's own page can read.
    #[tokio::test]
    async fn redeem_past_the_rate_limit_still_spends_a_token() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let limit = Arc::new(RateLimit::per_minute(NonZeroU32::new(1).unwrap()));
        let cli = TestClient::new(app(db.clone()).await.data(limit));
        let path = format!("/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}=junk");
        let resp = cli.get(&path).header("host", HOST).send().await;
        resp.assert_status(StatusCode::SEE_OTHER);

        let resp = cli.get(&path).header("host", HOST).send().await;
        resp.assert_status(StatusCode::TOO_MANY_REQUESTS);
        resp.assert_header("cache-control", "no-store");
        assert!(!clears_the_nonce(&resp));

        let token = token_for(&db, target, "/page").await;
        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header(
            "location",
            format!("https://{HOST}/page?{HANDOFF_RETRY_PARAM}=1"),
        );
        assert_eq!(
            HttpHandoff::count(&db).await.unwrap(),
            0,
            "the token is still good"
        );
    }

    /// A redeem that fails is answered at an address without the token, which
    /// may not have been spent.
    #[tokio::test]
    async fn a_failed_redeem_leaves_no_token_in_the_address() {
        use sea_orm::ConnectionTrait;

        let db = memory_db().await;
        let target = bound_target(&db).await;
        let token = token_for(&db, target, "/page").await;
        let cli = TestClient::new(app(db.clone()).await);
        db.execute_unprepared(
            "CREATE TRIGGER fail_redeem BEFORE DELETE ON cove_http_handoffs \
             BEGIN SELECT RAISE(ABORT, 'redeem failed'); END",
        )
        .await
        .unwrap();
        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header("location", format!("/@warpgate{REDEEM_PATH}"));
        assert_eq!(HttpHandoff::count(&db).await.unwrap(), 1);
    }

    /// A junk token in a browser already signed in on this host for its
    /// target sends it back to the page with no retry marker: there is
    /// nothing to retry, and the marker would reach the target and the
    /// browser's history.
    #[tokio::test]
    async fn an_unknown_token_with_a_session_here_goes_back_unmarked() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);
        let cookie = session_cookie(
            &cli.get(format!("/seed-bound?target={target}"))
                .header("host", HOST)
                .send()
                .await,
        );

        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}=junk"
            ))
            .header("host", HOST)
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header("location", format!("https://{HOST}/"));
        assert!(stored(&db, &cookie).await, "the session was dropped");

        // A session for another target counts for nothing here.
        let other = TargetId(Uuid::new_v4());
        let cookie = session_cookie(
            &cli.get(format!("/seed-bound?target={other}"))
                .header("host", HOST)
                .send()
                .await,
        );
        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}=junk"
            ))
            .header("host", HOST)
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_header(
            "location",
            format!("https://{HOST}/?{HANDOFF_RETRY_PARAM}=1"),
        );
    }

    /// A real token redeemed without its nonce (another tab's handoff
    /// replaced the cookie, or another site sent the browser here with a
    /// token of its own) is spent: it is never accepted again, not even
    /// with its nonce. The browser session here is kept, and the browser
    /// is sent back to the page to open a new handoff.
    #[tokio::test]
    async fn a_token_without_its_nonce_is_spent_and_keeps_the_browser_session() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);
        let cookie = session_cookie(&cli.get("/seed").header("host", HOST).send().await);
        assert!(stored(&db, &cookie).await);
        let now = OffsetDateTime::now_utc();
        let opened = open(&db, OpenedFor::Target(target), HOST, "/page?x=1", now)
            .await
            .unwrap()
            .unwrap();
        let token = mint(
            &db,
            &opened.challenge,
            UserId(Uuid::new_v4()),
            UserSessionId(Uuid::new_v4()),
            None,
            None,
            now,
        )
        .await
        .unwrap()
        .unwrap();
        let redeem = format!("/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}");

        let resp = cli
            .get(&redeem)
            .header("host", HOST)
            .header("cookie", format!("{cookie}; {HANDOFF_COOKIE_NAME}=other"))
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header(
            "location",
            format!("https://{HOST}/page?x=1&{HANDOFF_RETRY_PARAM}=1"),
        );
        assert!(clears_the_nonce(&resp));
        assert!(
            stored(&db, &cookie).await,
            "the browser session was dropped"
        );

        // Spent: with its own nonce it is now an unknown token.
        let resp = cli
            .get(&redeem)
            .header("host", HOST)
            .header(
                "cookie",
                format!("{cookie}; {HANDOFF_COOKIE_NAME}={}", opened.nonce),
            )
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header(
            "location",
            format!("https://{HOST}/?{HANDOFF_RETRY_PARAM}=1"),
        );
        assert!(!clears_the_nonce(&resp));
        assert!(
            stored(&db, &cookie).await,
            "the browser session was dropped"
        );
    }

    /// A browser already signed in here for this target, sent here with
    /// someone else's token, keeps its session and goes back to the page
    /// unmarked.
    #[tokio::test]
    async fn a_signed_in_browser_given_a_foreign_token_stays_signed_in() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);
        let cookie = session_cookie(
            &cli.get(format!("/seed-bound?target={target}"))
                .header("host", HOST)
                .send()
                .await,
        );
        let token = token_for(&db, target, "/page?x=1").await;

        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        resp.assert_header("location", format!("https://{HOST}/page?x=1"));
        assert!(
            stored(&db, &cookie).await,
            "the browser session was dropped"
        );
    }

    /// A token minted for another host is refused and spent, and the
    /// browser session here stays: any site can mint one for its own
    /// target and send a browser here with it.
    #[tokio::test]
    async fn a_token_for_another_host_is_spent_and_keeps_the_browser_session() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);
        let cookie = session_cookie(
            &cli.get(format!("/seed-bound?target={target}"))
                .header("host", HOST)
                .send()
                .await,
        );
        let now = OffsetDateTime::now_utc();
        let opened = open(
            &db,
            OpenedFor::Target(TargetId(Uuid::new_v4())),
            "other.example.com",
            "/",
            now,
        )
        .await
        .unwrap()
        .unwrap();
        let token = mint(
            &db,
            &opened.challenge,
            UserId(Uuid::new_v4()),
            UserSessionId(Uuid::new_v4()),
            None,
            None,
            now,
        )
        .await
        .unwrap()
        .unwrap();
        let redeem = format!("/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}");

        let resp = cli
            .get(&redeem)
            .header("host", HOST)
            .header(
                "cookie",
                format!("{cookie}; {HANDOFF_COOKIE_NAME}={}", opened.nonce),
            )
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        assert!(clears_the_nonce(&resp), "the token was not spent");
        assert!(
            stored(&db, &cookie).await,
            "the browser session was dropped"
        );
        assert_eq!(
            HttpHandoff::take(&db, &hash_secret(&token), now)
                .await
                .unwrap(),
            None,
            "the token is still there"
        );
    }

    /// Mints a token for a handoff opened for `next`.
    async fn token_for(db: &DatabaseConnection, target: TargetId, next: &str) -> String {
        let now = OffsetDateTime::now_utc();
        let opened = open(db, OpenedFor::Target(target), HOST, next, now)
            .await
            .unwrap()
            .unwrap();
        mint(
            db,
            &opened.challenge,
            UserId(Uuid::new_v4()),
            UserSessionId(Uuid::new_v4()),
            None,
            None,
            now,
        )
        .await
        .unwrap()
        .unwrap()
    }

    /// A browser that keeps no cookie for this host never holds the
    /// nonce: its first refusal retries once, marked, and the refusal of
    /// that retry is a 403 saying sign-in needs cookies, not another
    /// round.
    #[tokio::test]
    async fn a_browser_without_cookies_retries_once_then_is_told_why() {
        let db = memory_db().await;
        let target = bound_target(&db).await;
        let cli = TestClient::new(app(db.clone()).await);

        let token = token_for(&db, target, "/page").await;
        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .send()
            .await;
        resp.assert_status(StatusCode::SEE_OTHER);
        let retried = format!("/page?{HANDOFF_RETRY_PARAM}=1");
        resp.assert_header("location", format!("https://{HOST}{retried}"));

        // The retried page opens a handoff for itself, marker included.
        let token = token_for(&db, target, &retried).await;
        let resp = cli
            .get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .send()
            .await;
        resp.assert_status(StatusCode::FORBIDDEN);
        assert!(resp.0.headers().get("location").is_none());
        resp.assert_text(COOKIES_NEEDED).await;
    }

    mod step_up {
        //! The start route on the control-plane host with step-up on, and
        //! the stamp the redeemed session carries.
        use std::time::Duration;

        use poem::{Endpoint, IntoResponse};
        use warpgate_common::{RoleId, StepUpIntervalConfig};
        use warpgate_common_http::{PlainHttpListener, SessionAuthorization};
        use warpgate_db_entities::{Role, TargetRoleAssignment, UserRoleAssignment};

        use super::*;
        use crate::common::{SessionExt, session_id_for_login};
        use crate::test_db::insert_user;

        const CONTROL_PLANE: &str = "warp.example";
        /// The user a ticket in these tests was issued to.
        const TICKET_USER: UserId = UserId(Uuid::from_u128(7));

        /// An unsigned ID token: nothing here verifies it.
        fn id_token() -> String {
            let segment = |json: &str| data_encoding::BASE64URL_NOPAD.encode(json.as_bytes());
            format!(
                "{}.{}.{}",
                segment(r#"{"alg":"RS256"}"#),
                segment(
                    r#"{"iss":"https://idp.invalid","aud":["warpgate"],"exp":4102444800,"iat":1700000000,"sub":"alice"}"#
                ),
                segment("signature"),
            )
        }

        /// Signs the browser in on the control plane as `user`, with its
        /// last sign-in at the unix time `stamp`. With `provider`, the
        /// sign-in came through that SSO provider, which named a sign-out
        /// address if `single_logout` is there.
        #[handler]
        async fn sign_in(req: &Request, session: &Session) -> poem::Result<()> {
            let ctx =
                Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
            session_id_for_login(req, &ctx)
                .await
                .map_err(poem::error::InternalServerError)?;
            let user_id = UserId(query_value(req, "user").unwrap().parse().unwrap());
            // As a completed sign-in does, the user session is the user's
            // in the store too, so another node can take it up.
            let store = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req).await?;
            let handle = store.lock().await.handle_for_login(req, &ctx).await?;
            handle
                .lock()
                .await
                .set_user_info(warpgate_common::auth::AuthStateUserInfo {
                    id: user_id,
                    username: format!("user-{user_id}"),
                })
                .await
                .map_err(poem::error::InternalServerError)?;
            let stamp: i64 = query_value(req, "stamp").unwrap().parse().unwrap();
            session.set_auth(SessionAuthorization::User {
                user_id,
                username: format!("user-{user_id}"),
            });
            if let Some(provider) = query_value(req, "provider") {
                session.set_sso_login_state(crate::common::SsoLoginState {
                    token: id_token().parse().unwrap(),
                    provider,
                    supports_single_logout: query_value(req, "single_logout").is_some(),
                    subject: None,
                    sid: None,
                });
            }
            // As the SSO return stamps a completed sign-in.
            crate::step_up::stamp_sso(
                session,
                &ctx.services().db,
                OffsetDateTime::from_unix_timestamp(stamp).unwrap(),
            )
            .await
            .map_err(poem::error::InternalServerError)?;
            Ok(())
        }

        /// A page proxied on a bound host: whether the browser session
        /// counts there.
        #[handler]
        fn page(req: &Request) -> &'static str {
            if req
                .data::<warpgate_common_http::auth::AuthenticatedRequestContext>()
                .is_some()
            {
                "auth"
            } else {
                "anon"
            }
        }

        /// A page proxied on a bound host: the identity headers the proxy
        /// sends its target, as `username/type` (`-` for one not sent).
        #[handler]
        async fn upstream(req: &Request) -> String {
            let headers = crate::proxy::upstream_headers_for_test(req).await;
            let header = |name: &str| {
                headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("-")
                    .to_owned()
            };
            format!(
                "{}/{}",
                header("x-warpgate-username"),
                header("x-warpgate-authentication-type")
            )
        }

        /// Signs the browser out, as the control plane's sign-out does.
        #[handler]
        async fn sign_out(req: &Request, session: &Session) -> poem::Result<()> {
            let ctx =
                Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
            let store = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req).await?;
            crate::api::common::logout(session, store.0, ctx.services()).await;
            Ok(())
        }

        /// The browser session's last sign-in, as a unix time.
        #[handler]
        fn stamp_page(session: &Session) -> String {
            session
                .get_last_sso_at()
                .map(|at| at.unix_timestamp().to_string())
                .unwrap_or_default()
        }

        /// What `inject_request_authorization` accepted for the request:
        /// `anon`, `ticket`, `user` (a full user: what the user and admin
        /// API need) or `other`.
        #[handler]
        fn probe(req: &Request) -> &'static str {
            match req
                .data::<warpgate_common_http::auth::AuthenticatedRequestContext>()
                .map(|actx| &actx.auth)
            {
                None => "anon",
                Some(auth) if auth.as_full_user().is_some() => "user",
                Some(RequestAuthorization::Session(SessionAuthorization::Ticket { .. })) => {
                    "ticket"
                }
                Some(_) => "other",
            }
        }

        /// Gives the request a temporary session of its own, as the ticket
        /// middleware does for a ticket (the target id in `x-test-ticket`),
        /// or holding a user sign-in (the user in `x-test-held-user`).
        async fn hold_session<E: poem::Endpoint>(
            ep: Arc<E>,
            mut req: Request,
        ) -> poem::Result<Response> {
            let session = Session::default();
            if let Some(target) = req.header("x-test-ticket").map(str::to_owned) {
                session.set_auth(SessionAuthorization::Ticket {
                    user_id: TICKET_USER,
                    username: "ticket-user".into(),
                    target_id: TargetId(target.parse().unwrap()),
                    ticket_id: Some(Uuid::new_v4()),
                });
                req.set_data(crate::middleware::ticket::TemporaryTicketSession);
            } else if let Some(user) = req.header("x-test-held-user").map(str::to_owned) {
                session.set_auth(SessionAuthorization::User {
                    user_id: UserId(user.parse().unwrap()),
                    username: "held-user".into(),
                });
            }
            req.extensions_mut().insert(session);
            ep.call(req).await.map(IntoResponse::into_response)
        }

        async fn app(db: DatabaseConnection) -> impl poem::Endpoint {
            app_with(db, |_| {}).await
        }

        /// [`app`] with the control plane at [`CONTROL_PLANE`]
        /// (`external_host`), as the begin route needs, trusting
        /// `X-Forwarded-*` headers if `trust_forwarded`.
        async fn begin_app(db: DatabaseConnection, trust_forwarded: bool) -> impl poem::Endpoint {
            app_with(db, move |store| {
                store.external_host = Some(CONTROL_PLANE.into());
                store.http.trust_x_forwarded_headers = trust_forwarded;
            })
            .await
        }

        async fn app_with(
            db: DatabaseConnection,
            configure: impl FnOnce(&mut warpgate_common::WarpgateConfigStore),
        ) -> impl poem::Endpoint {
            let services = services(db.clone()).await;
            {
                let mut config = services.config.lock().await;
                config.store.step_up_interval = Some(StepUpIntervalConfig {
                    http: Some(Duration::from_secs(60)),
                    ..Default::default()
                });
                configure(&mut config.store);
            }
            let ctx = UnauthenticatedRequestContext::new(services).await;
            // The start route behind what the auth middleware gives a
            // signed-in browser: the user in `x-test-user`, and none
            // without it.
            let start = get(start_endpoint).around(|ep, mut req| async move {
                if let Some(user_id) = req.header("x-test-user") {
                    let user_id = UserId(user_id.parse().unwrap());
                    let actx = req
                        .data::<UnauthenticatedRequestContext>()
                        .unwrap()
                        .to_authenticated(RequestAuthorization::Session(
                            SessionAuthorization::User {
                                user_id,
                                username: format!("user-{user_id}"),
                            },
                        ));
                    req.extensions_mut().insert(actx);
                }
                ep.call(req).await.map(IntoResponse::into_response)
            });
            Route::new()
                .at("/sign-in", get(sign_in))
                .at("/stamp", get(stamp_page))
                .at("/sign-out", poem::post(sign_out))
                .at(
                    "/page",
                    get(page).around(crate::common::inject_request_authorization),
                )
                .at(
                    "/upstream",
                    get(upstream).around(crate::common::inject_request_authorization),
                )
                // A proxied page wrapped as the catchall is in production
                // (`lib.rs`), behind the auth gate.
                .at(
                    "/gated-upstream",
                    crate::common::page_auth(upstream)
                        .around(crate::common::inject_request_authorization),
                )
                // The same with a ticket (`x-test-ticket`), as the ticket
                // middleware hands it on.
                .at(
                    "/ticket-gated-upstream",
                    crate::common::page_auth(upstream)
                        .around(crate::common::inject_request_authorization)
                        .around(hold_session),
                )
                // What a held session is accepted as, on a route outside
                // Warpgate's own and on the user and admin API.
                .at(
                    "/held/probe",
                    get(probe)
                        .around(crate::common::inject_request_authorization)
                        .around(hold_session),
                )
                .at(
                    "/@warpgate/api/targets",
                    get(probe)
                        .around(crate::common::inject_request_authorization)
                        .around(hold_session),
                )
                .at(
                    "/@warpgate/api/info",
                    get(probe)
                        .around(crate::common::inject_request_authorization)
                        .around(hold_session),
                )
                .at(
                    "/@warpgate/admin/api/users",
                    get(probe)
                        .around(crate::common::inject_request_authorization)
                        .around(hold_session),
                )
                .at(format!("/@warpgate{BEGIN_PATH}"), get(begin_endpoint))
                .at(format!("/@warpgate{START_PATH}"), start)
                .at(format!("/@warpgate{REDEEM_PATH}"), get(redeem_endpoint))
                .data(SessionStore::new())
                .data(SharedSessionStorage::new(db.clone()))
                .data(ctx)
                .with(ServerSession::new(
                    session_cookie_config(),
                    SharedSessionStorage::new(db),
                ))
                // `TestClient` leaves `original_uri` at `/`; a served
                // request carries its own, which the login redirect's
                // `next` is built from. Scheme and addresses stay the
                // `TestClient` defaults.
                .around(|ep, req| async move {
                    let (parts, body) = req.into_parts();
                    let mut served = poem::http::Request::builder()
                        .method(parts.method)
                        .uri(parts.uri)
                        .version(parts.version)
                        .body(())
                        .unwrap();
                    *served.headers_mut() = parts.headers;
                    *served.extensions_mut() = parts.extensions;
                    let (served, ()) = served.into_parts();
                    let req = Request::from_parts(
                        poem::RequestParts::from((
                            served,
                            poem::web::LocalAddr::default(),
                            poem::web::RemoteAddr::default(),
                            poem::http::uri::Scheme::HTTP,
                        )),
                        body,
                    );
                    ep.call(req).await.map(IntoResponse::into_response)
                })
        }

        /// A user with a role granting `target`.
        async fn user_for(db: &DatabaseConnection, target: TargetId) -> UserId {
            user_for_targets(db, &[target]).await
        }

        /// A user with a role granting each of `targets`.
        async fn user_for_targets(db: &DatabaseConnection, targets: &[TargetId]) -> UserId {
            let user_id = UserId(Uuid::new_v4());
            insert_user(db, user_id, &format!("user-{user_id}")).await;
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set(format!("role-{role_id}")),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            UserRoleAssignment::ActiveModel {
                user_id: Set(user_id),
                role_id: Set(role_id),
                granted_at: Set(Some(OffsetDateTime::now_utc())),
                expires_at: Set(None),
                revoked_at: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            for target in targets {
                TargetRoleAssignment::ActiveModel {
                    target_id: Set(*target),
                    role_id: Set(role_id),
                }
                .insert(db)
                .await
                .unwrap();
            }
            user_id
        }

        /// Signs in on the control plane `ago` seconds back and opens a
        /// handoff for `/page`: the control-plane cookie, the handoff and
        /// the stamp.
        async fn signed_in(
            cli: &TestClient<impl poem::Endpoint>,
            db: &DatabaseConnection,
            target: TargetId,
            user: UserId,
            ago: i64,
        ) -> (String, Opened, i64) {
            let stamp = OffsetDateTime::now_utc().unix_timestamp() - ago;
            let resp = cli
                .get(format!("/sign-in?user={user}&stamp={stamp}"))
                .header("host", CONTROL_PLANE)
                .send()
                .await;
            resp.assert_status_is_ok();
            let cookie = session_cookie(&resp);
            let opened = open(
                db,
                OpenedFor::Target(target),
                HOST,
                "/page",
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap()
            .unwrap();
            (cookie, opened, stamp)
        }

        async fn start(
            cli: &TestClient<impl poem::Endpoint>,
            cookie: &str,
            user: UserId,
            challenge: &str,
        ) -> TestResponse {
            cli.get(format!(
                "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}"
            ))
            .header("host", CONTROL_PLANE)
            .header("accept", "text/html")
            .header("cookie", cookie)
            .header("x-test-user", user.to_string())
            .send()
            .await
        }

        /// A control-plane sign-in older than the step-up interval mints
        /// nothing: the browser is sent to sign in again, and the handoff
        /// can still be minted once.
        #[tokio::test]
        async fn a_stale_sign_in_is_sent_to_sign_in_and_mints_nothing() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (cookie, opened, _) = signed_in(&cli, &db, target, user, 3600).await;

            let resp = start(&cli, &cookie, user, &opened.challenge).await;
            let location = resp
                .0
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            assert!(location.starts_with("/@warpgate#/login"), "{location}");
            assert!(!location.contains(HANDOFF_TOKEN_PARAM), "{location}");
            let now = OffsetDateTime::now_utc();
            let minted = mint(
                &db,
                &opened.challenge,
                user,
                UserSessionId(Uuid::new_v4()),
                None,
                None,
                now,
            )
            .await
            .unwrap();
            assert!(minted.is_some(), "the stale start minted a token");
        }

        /// A fresh control-plane sign-in mints a token, and the session
        /// the bound host redeems it into carries that sign-in's stamp.
        #[tokio::test]
        async fn a_fresh_sign_in_is_redeemed_with_its_stamp() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (cookie, opened, stamp) = signed_in(&cli, &db, target, user, 10).await;

            let resp = start(&cli, &cookie, user, &opened.challenge).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let redeem = location
                .strip_prefix(&format!("https://{HOST}"))
                .expect("sent to the bound host")
                .to_owned();
            let key = key_set_by(&resp);
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header(
                    "cookie",
                    format!("{HANDOFF_COOKIE_NAME}={}; {key}", opened.nonce),
                )
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/page"));
            let bound = session_cookie(&resp);

            let resp = cli
                .get("/stamp")
                .header("host", HOST)
                .header("cookie", &bound)
                .send()
                .await;
            resp.assert_text(stamp.to_string()).await;
        }

        /// The session a handoff gives on a target's own host records which
        /// SSO provider the sign-in came through and whether it named a
        /// sign-out address, and holds no part of the ID token, which stays
        /// in the control plane's.
        #[tokio::test]
        async fn a_handed_off_session_records_the_provider_without_the_id_token() {
            async fn data(db: &DatabaseConnection, cookie: &str) -> String {
                let (_, id) = cookie.split_once('=').unwrap();
                HttpSession::Entity::find_by_id(id.to_owned())
                    .one(db)
                    .await
                    .unwrap()
                    .expect("a stored session")
                    .data
            }

            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let stamp = OffsetDateTime::now_utc().unix_timestamp() - 10;
            for (sso, recorded) in [
                ("", None),
                (
                    "&provider=idp",
                    Some(serde_json::json!({"name": "idp", "supports_single_logout": false})),
                ),
                (
                    "&provider=idp&single_logout=1",
                    Some(serde_json::json!({"name": "idp", "supports_single_logout": true})),
                ),
            ] {
                let resp = cli
                    .get(format!("/sign-in?user={user}&stamp={stamp}{sso}"))
                    .header("host", CONTROL_PLANE)
                    .send()
                    .await;
                resp.assert_status_is_ok();
                let control = session_cookie(&resp);
                let bound = hand_off(&cli, &db, &control, user, target, HOST).await;

                let on_control_plane = data(&db, &control).await;
                assert_eq!(
                    on_control_plane.contains(&id_token()),
                    recorded.is_some(),
                    "{sso}"
                );
                let on_target = data(&db, &bound).await;
                let entries: serde_json::Value = serde_json::from_str(&on_target).unwrap();
                assert_eq!(
                    entries.get("cove_bound_login_provider"),
                    recorded.as_ref(),
                    "{sso}"
                );
                for part in id_token().split('.') {
                    assert!(!on_target.contains(part), "{sso}: {on_target}");
                }
            }
        }

        /// The same through the cookie gate, mounted outside the session
        /// middleware as `lib.rs` mounts it: the redeem response gives
        /// the browser the bound host's session cookie beside the
        /// removal of the nonce cookie, and that cookie is served there.
        #[tokio::test]
        async fn a_redeem_through_the_cookie_gate_sets_the_session_cookie() {
            use crate::common::HOST_SESSION_COOKIE_NAME;
            use crate::middleware::CookieGateMiddleware;

            /// The `name=value` pair of the `name` cookie `resp` sets.
            fn pair_set(resp: &TestResponse, name: &str) -> Option<String> {
                set_cookies(resp)
                    .into_iter()
                    .find(|pair| pair.starts_with(&format!("{name}=")))
            }

            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await).await;
            let cli = TestClient::new(
                app(db.clone())
                    .await
                    .with(CookieGateMiddleware::new(false, None))
                    .data(ctx),
            );

            let stamp = OffsetDateTime::now_utc().unix_timestamp() - 10;
            let resp = cli
                .get(format!("/sign-in?user={user}&stamp={stamp}"))
                .header("host", CONTROL_PLANE)
                .send()
                .await;
            resp.assert_status_is_ok();
            let control = pair_set(&resp, HOST_SESSION_COOKIE_NAME)
                .expect("a session cookie on the control plane");
            let opened = open(
                &db,
                OpenedFor::Target(target),
                HOST,
                "/page",
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap()
            .unwrap();

            let resp = start(&cli, &control, user, &opened.challenge).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let redeem = location
                .strip_prefix(&format!("https://{HOST}"))
                .expect("sent to the bound host")
                .to_owned();
            let key = key_set_by(&resp);
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header(
                    "cookie",
                    format!("{HANDOFF_COOKIE_NAME}={}; {key}", opened.nonce),
                )
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/page"));
            assert!(clears_the_nonce(&resp), "{:?}", set_cookies(&resp));
            let bound = pair_set(&resp, HOST_SESSION_COOKIE_NAME)
                .unwrap_or_else(|| panic!("no session cookie in {:?}", set_cookies(&resp)));
            assert_ne!(bound, control);

            let resp = cli
                .get("/stamp")
                .header("host", HOST)
                .header("cookie", &bound)
                .send()
                .await;
            resp.assert_text(stamp.to_string()).await;
        }

        /// A handoff that expired while the browser signed in is refused
        /// with a body telling the user to open the page again, and
        /// nothing is minted.
        #[tokio::test]
        async fn a_sign_in_slower_than_the_handoff_is_told_to_reopen_the_page() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (cookie, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let long_ago = OffsetDateTime::now_utc() - OPEN_LIFETIME - time::Duration::seconds(1);
            let opened = open(&db, OpenedFor::Target(target), HOST, "/page", long_ago)
                .await
                .unwrap()
                .unwrap();

            let resp = start(&cli, &cookie, user, &opened.challenge).await;
            resp.assert_status(StatusCode::FORBIDDEN);
            resp.assert_header("cache-control", "no-store");
            resp.assert_content_type("text/plain; charset=utf-8");
            resp.assert_text(SIGN_IN_TOO_SLOW).await;
        }

        /// Signs in, opens a handoff and mints its token: the path of the
        /// redeem the browser is sent to, and what the browser holds for it,
        /// the handoff's nonce followed by the key's cookie.
        async fn minted_redeem(
            cli: &TestClient<impl poem::Endpoint>,
            db: &DatabaseConnection,
            target: TargetId,
            user: UserId,
        ) -> (String, String, String) {
            let (cookie, opened, _) = signed_in(cli, db, target, user, 10).await;
            let resp = start(cli, &cookie, user, &opened.challenge).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let redeem = location
                .strip_prefix(&format!("https://{HOST}"))
                .expect("sent to the bound host")
                .to_owned();
            let nonce = format!("{}; {}", opened.nonce, key_set_by(&resp));
            (cookie, redeem, nonce)
        }

        /// Redeems `redeem` on [`HOST`] with its nonce and asserts the
        /// refusal stored no target-host session: no stored browser
        /// session holds a bound authorization, and the response gives
        /// the browser no session cookie.
        async fn assert_refused_and_nothing_stored(
            cli: &TestClient<impl poem::Endpoint>,
            db: &DatabaseConnection,
            redeem: &str,
            nonce: &str,
        ) {
            let resp = cli
                .get(redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}"))
                .send()
                .await;
            let session_value = resp
                .0
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .filter_map(|value| value.split(';').next())
                .find_map(|pair| pair.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")))
                .map(ToOwned::to_owned);
            assert!(
                session_value.as_deref().is_none_or(str::is_empty),
                "the refusal gave the browser a session: {session_value:?}"
            );
            let rows = HttpSession::Entity::find().all(db).await.unwrap();
            assert!(
                rows.iter()
                    .all(|row| !row.data.contains(crate::common::BOUND_AUTH_SESSION_KEY)),
                "a bound authorization is stored after the refusal"
            );
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header(
                "location",
                format!("https://{HOST}/page?{HANDOFF_RETRY_PARAM}=1"),
            );
        }

        /// A user who loses the target between mint and redeem gets no
        /// session on its host: the refusal stores nothing.
        #[tokio::test]
        async fn a_redeem_refused_for_target_access_stores_no_session() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (_, redeem, nonce) = minted_redeem(&cli, &db, target, user).await;

            TargetRoleAssignment::Entity::delete_many()
                .exec(&db)
                .await
                .unwrap();

            assert_refused_and_nothing_stored(&cli, &db, &redeem, &nonce).await;
        }

        /// A user who signs out on the control plane between mint and
        /// redeem gets no session on the target's host: the refusal
        /// stores nothing. (The session store's own purge of a cookie
        /// naming an ended session covers this case too.)
        #[tokio::test]
        async fn a_redeem_refused_for_an_ended_user_session_stores_no_session() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, redeem, nonce) = minted_redeem(&cli, &db, target, user).await;

            cli.post("/sign-out")
                .header("host", CONTROL_PLANE)
                .header("cookie", &control)
                .send()
                .await
                .assert_status_is_ok();

            assert_refused_and_nothing_stored(&cli, &db, &redeem, &nonce).await;
        }

        /// A user session that is now another user's, checked on a node
        /// that has not seen it, is refused without the purge the session
        /// store does for an ended one: the redeem's own purge is what
        /// leaves nothing stored.
        #[tokio::test]
        async fn a_redeem_refused_for_another_user_s_session_stores_no_session() {
            use sea_orm::IntoActiveModel;

            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let node_a = TestClient::new(app(db.clone()).await);
            let node_b = TestClient::new(app(db.clone()).await);
            let (control, redeem, nonce) = minted_redeem(&node_a, &db, target, user).await;

            let (_, storage_id) = control.split_once('=').unwrap();
            let user_session_id = HttpSession::Entity::find_by_id(storage_id.to_owned())
                .one(&db)
                .await
                .unwrap()
                .and_then(|row| row.user_session_id)
                .expect("the control-plane session names its user session");
            let mut row = warpgate_db_entities::UserSession::Entity::find_by_id(user_session_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .into_active_model();
            row.user_id = Set(Some(UserId(Uuid::new_v4())));
            row.update(&db).await.unwrap();

            assert_refused_and_nothing_stored(&node_b, &db, &redeem, &nonce).await;
        }

        const OTHER_HOST: &str = "vm2.warp.example";

        /// A second HTTP target, bound to [`OTHER_HOST`].
        async fn other_bound_target(db: &DatabaseConnection) -> TargetId {
            let id = TargetId(Uuid::new_v4());
            Target::ActiveModel {
                id: Set(id),
                name: Set(format!("target-{id}")),
                description: Set(String::new()),
                kind: Set(TargetKind::Http),
                options: Set(serde_json::json!({
                    "http": {"url": "http://h2", "external_host": OTHER_HOST}
                })),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                provider: Set(None),
                creator_user_id: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            id
        }

        /// Hands the control-plane sign-in in `cookie` off to `host`,
        /// bound to `target`: the session cookie it gets there.
        async fn hand_off(
            cli: &TestClient<impl poem::Endpoint>,
            db: &DatabaseConnection,
            cookie: &str,
            user: UserId,
            target: TargetId,
            host: &str,
        ) -> String {
            let opened = open(
                db,
                OpenedFor::Target(target),
                host,
                "/page",
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap()
            .unwrap();
            let resp = start(cli, cookie, user, &opened.challenge).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let redeem = location
                .strip_prefix(&format!("https://{host}"))
                .expect("sent to the bound host")
                .to_owned();
            let key = key_set_by(&resp);
            let resp = cli
                .get(&redeem)
                .header("host", host)
                .header(
                    "cookie",
                    format!("{HANDOFF_COOKIE_NAME}={}; {key}", opened.nonce),
                )
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{host}/page"));
            session_cookie(&resp)
        }

        async fn page_on(
            cli: &TestClient<impl poem::Endpoint>,
            host: &str,
            cookie: &str,
        ) -> String {
            let resp = cli
                .get("/page")
                .header("host", host)
                .header("cookie", cookie)
                .send()
                .await;
            resp.assert_status_is_ok();
            resp.0.into_body().into_string().await.unwrap()
        }

        /// A request proxied on a bound host names the handed-off user to
        /// the target, as a user sign-in, exactly as on the control plane.
        #[tokio::test]
        async fn a_bound_host_request_names_its_user_upstream() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let bound = hand_off(&cli, &db, &control, user, target, HOST).await;

            let resp = cli
                .get("/upstream")
                .header("host", HOST)
                .header("cookie", &bound)
                .send()
                .await;
            resp.assert_status_is_ok();
            resp.assert_text(format!("user-{user}/user")).await;
        }

        /// `/gated-upstream` on `host`: the status and the identity the
        /// target was sent, `username/type`.
        async fn gated_on(
            cli: &TestClient<impl poem::Endpoint>,
            host: &str,
            cookie: Option<&str>,
        ) -> (StatusCode, String) {
            let mut req = cli
                .get("/gated-upstream")
                .header("host", host)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate");
            if let Some(cookie) = cookie {
                req = req.header("cookie", cookie);
            }
            let resp = req.send().await;
            let status = resp.0.status();
            (status, resp.0.into_body().into_string().await.unwrap())
        }

        /// The control for the public case below: through the production
        /// wrapping, a handed-off browser on a non-public bound host is
        /// served as its user.
        #[tokio::test]
        async fn a_gated_bound_host_request_names_its_handed_off_user() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let bound = hand_off(&cli, &db, &control, user, target, HOST).await;

            let (status, seen) = gated_on(&cli, HOST, Some(&bound)).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, format!("user-{user}/user"));
        }

        /// An anonymous navigation on a public target's own host is served as
        /// `<public>` (no identity sent), not sent through a handoff: a
        /// sign-in there starts only at the begin route.
        #[tokio::test]
        async fn an_anonymous_public_bound_host_navigation_is_served_as_public() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(app(db.clone()).await);

            let (status, seen) = gated_on(&cli, HOST, None).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, "-/-");
        }

        /// A browser handed off to a public target's own host is served there
        /// as its user: the bypass names the identity
        /// `inject_request_authorization` accepted from the target-host
        /// session.
        #[tokio::test]
        async fn a_public_bound_host_request_names_its_handed_off_user() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let bound = hand_off(&cli, &db, &control, user, target, HOST).await;

            let (status, seen) = gated_on(&cli, HOST, Some(&bound)).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, format!("user-{user}/user"));
        }

        /// The control-plane session, presented on a public target's own host
        /// (this app has no cookie gate), names no one there.
        #[tokio::test]
        async fn a_control_plane_session_names_no_one_on_a_public_bound_host() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;

            let (status, seen) = gated_on(&cli, HOST, Some(&control)).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, "-/-", "the control-plane session named its user");
        }

        /// A ticket for a public target, on its own host, names its user there
        /// (`ticket`); a ticket for another target names no one.
        #[tokio::test]
        async fn a_ticket_names_its_user_on_its_own_public_bound_host_only() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let cli = TestClient::new(app(db.clone()).await);
            for (ticket_target, expected) in [
                (target, "ticket-user/ticket"),
                (TargetId(Uuid::new_v4()), "-/-"),
            ] {
                let resp = cli
                    .get("/ticket-gated-upstream")
                    .header("host", HOST)
                    .header("accept", "text/html")
                    .header("sec-fetch-mode", "navigate")
                    .header("x-test-ticket", ticket_target.to_string())
                    .send()
                    .await;
                resp.assert_status_is_ok();
                resp.assert_text(expected).await;
            }
        }

        /// An HTTP target bound to `host` (as `external_host`).
        async fn target_bound_on(db: &DatabaseConnection, host: &str) -> TargetId {
            let id = TargetId(Uuid::new_v4());
            Target::ActiveModel {
                id: Set(id),
                name: Set(format!("target-{id}")),
                description: Set(String::new()),
                kind: Set(TargetKind::Http),
                options: Set(serde_json::json!({
                    "http": {"url": "http://h", "external_host": host}
                })),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                provider: Set(None),
                creator_user_id: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            id
        }

        /// Warpgate on the loopback address, as on a Mac: base host
        /// `127.0.0.1`, web targets on `localhost:<port>`.
        async fn loopback_app(db: DatabaseConnection, base: &'static str) -> impl poem::Endpoint {
            app_with(db, move |store| store.external_host = Some(base.into())).await
        }

        /// What `path` on `host` is accepted as for a browser holding
        /// the header `held` (`x-test-ticket` or `x-test-held-user`).
        async fn accepted_as(
            cli: &TestClient<impl poem::Endpoint>,
            host: &str,
            path: &str,
            held: (&str, Uuid),
        ) -> String {
            let resp = cli
                .get(path)
                .header("host", host)
                .header(held.0, held.1.to_string())
                .send()
                .await;
            resp.assert_status_is_ok();
            resp.0.into_body().into_string().await.unwrap()
        }

        const LOOPBACK_BOUND: &str = "localhost:3000";
        const ADMIN_AND_USER_API: [&str; 3] = [
            "/@warpgate/admin/api/users",
            "/@warpgate/api/targets",
            "/@warpgate/api/info",
        ];

        /// Rows 1 and 2: a ticket is held on the host bound to its own
        /// target, as the catchall resolves it (the port counts), and on
        /// no other host the base-host rules do not admit.
        #[tokio::test]
        async fn a_ticket_is_held_on_its_own_targets_bound_host_only() {
            let db = memory_db().await;
            let a = target_bound_on(&db, LOOPBACK_BOUND).await;
            let b = target_bound_on(&db, "vm.example.com:3000").await;
            let cli = TestClient::new(loopback_app(db, "127.0.0.1").await);
            let on = async |host: &str, target: TargetId| {
                accepted_as(&cli, host, "/held/probe", ("x-test-ticket", target.0)).await
            };

            assert_eq!(on(LOOPBACK_BOUND, a).await, "ticket");
            assert_eq!(on("vm.example.com:3000", b).await, "ticket");
            // Row 2: a ticket for A on B's host, and for B on A's.
            assert_eq!(on("vm.example.com:3000", a).await, "anon");
            assert_eq!(on(LOOPBACK_BOUND, b).await, "anon");
            // A's hostname at another port is not A's host.
            assert_eq!(on("localhost:3001", a).await, "anon");
            // The base host is admitted as before.
            assert_eq!(on("127.0.0.1:8888", a).await, "ticket");
        }

        /// Row 3: a ticket for A presented on the base host `127.0.0.1`
        /// is accepted as a ticket and as nothing a user or admin API
        /// route needs, on every such route.
        #[tokio::test]
        async fn a_ticket_on_the_base_host_reaches_no_admin_or_user_route() {
            let db = memory_db().await;
            let a = target_bound_on(&db, LOOPBACK_BOUND).await;
            let cli = TestClient::new(loopback_app(db, "127.0.0.1").await);
            for path in ADMIN_AND_USER_API {
                let accepted =
                    accepted_as(&cli, "127.0.0.1:8888", path, ("x-test-ticket", a.0)).await;
                assert_eq!(accepted, "ticket", "{path}");
            }
        }

        /// Row 4: a user's sign-in is still ignored on a bound host, where
        /// the base-host rules would otherwise admit it (`localhost`).
        #[tokio::test]
        async fn a_user_session_on_a_bound_host_is_still_ignored() {
            let db = memory_db().await;
            target_bound_on(&db, LOOPBACK_BOUND).await;
            let cli = TestClient::new(loopback_app(db, "localhost").await);
            let user = Uuid::new_v4();
            for path in ["/held/probe", "/@warpgate/api/targets"] {
                let accepted =
                    accepted_as(&cli, LOOPBACK_BOUND, path, ("x-test-held-user", user)).await;
                assert_eq!(accepted, "anon", "{path}");
            }
        }

        /// Row 5: a ticket whose target cannot be loaded, or whose host is
        /// bound by two targets (one hostname, two ports), is cleared.
        #[tokio::test]
        async fn a_failed_lookup_or_a_shared_binding_clears_the_ticket() {
            let db = memory_db().await;
            let a = target_bound_on(&db, LOOPBACK_BOUND).await;
            let cli = TestClient::new(loopback_app(db.clone(), "127.0.0.1").await);
            let on = async |host: &str, target: TargetId| {
                accepted_as(&cli, host, "/held/probe", ("x-test-ticket", target.0)).await
            };
            assert_eq!(on(LOOPBACK_BOUND, a).await, "ticket");
            // The ticket's target is gone.
            assert_eq!(on(LOOPBACK_BOUND, TargetId(Uuid::new_v4())).await, "anon");
            // A second target on the same hostname at another port.
            let b = target_bound_on(&db, "localhost:3001").await;
            assert_eq!(on(LOOPBACK_BOUND, a).await, "anon");
            assert_eq!(on("localhost:3001", b).await, "anon");
        }

        /// Row 6: a ticket admitted on its bound host is still ignored on
        /// every route the management scope does not serve there.
        #[tokio::test]
        async fn an_admitted_ticket_is_ignored_on_routes_a_bound_host_does_not_serve() {
            let db = memory_db().await;
            let a = target_bound_on(&db, LOOPBACK_BOUND).await;
            let cli = TestClient::new(loopback_app(db, "127.0.0.1").await);
            let held = ("x-test-ticket", a.0);
            assert_eq!(
                accepted_as(&cli, LOOPBACK_BOUND, "/held/probe", held).await,
                "ticket"
            );
            for path in ADMIN_AND_USER_API {
                assert_eq!(
                    accepted_as(&cli, LOOPBACK_BOUND, path, held).await,
                    "anon",
                    "{path}"
                );
            }
        }

        /// Every `Set-Cookie` of `resp`, as `name=value` pairs.
        fn set_cookies(resp: &TestResponse) -> Vec<String> {
            resp.0
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .filter_map(|value| value.split(';').next())
                .map(ToOwned::to_owned)
                .collect()
        }

        /// The value of the nonce cookie `resp` sets.
        fn nonce_set_by(resp: &TestResponse) -> String {
            set_cookies(resp)
                .iter()
                .find_map(|pair| pair.strip_prefix(&format!("{HANDOFF_COOKIE_NAME}=")))
                .unwrap()
                .to_owned()
        }

        /// The cookie `resp` sets that holds the token's key, as a
        /// `name=value` pair.
        fn key_set_by(resp: &TestResponse) -> String {
            set_cookies(resp)
                .into_iter()
                .find(|pair| pair.starts_with(KEY_COOKIE_PREFIX))
                .expect("a key cookie")
        }

        /// `GET` the begin route on `host` for `next` (sent encoded as
        /// given), as a top-level navigation, with `headers`.
        async fn begin(
            cli: &TestClient<impl poem::Endpoint>,
            host: &str,
            next: Option<&str>,
            headers: &[(&str, &str)],
        ) -> TestResponse {
            let mut path = format!("/@warpgate{BEGIN_PATH}");
            if let Some(next) = next {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair(BEGIN_NEXT_PARAM, next)
                    .finish();
                path = format!("{path}?{query}");
            }
            let mut req = cli
                .get(path)
                .header("host", host)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.send().await
        }

        /// The challenge in the control-plane start address `location`,
        /// which must be on the control-plane host.
        fn challenge_in(location: &str) -> String {
            let url = url::Url::parse(location).unwrap();
            assert_eq!(url.scheme(), "https", "{location}");
            assert_eq!(url.host_str(), Some(CONTROL_PLANE), "{location}");
            assert_eq!(url.path(), format!("/@warpgate{START_PATH}"), "{location}");
            url.query_pairs()
                .find(|(key, _)| key == HANDOFF_CHALLENGE_PARAM)
                .map(|(_, value)| value.into_owned())
                .unwrap()
        }

        /// Begins on [`HOST`] for `next`: the challenge and the nonce.
        async fn begun(cli: &TestClient<impl poem::Endpoint>, next: &str) -> (String, String) {
            let resp = begin(cli, HOST, Some(next), &[]).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            (challenge_in(&location), nonce_set_by(&resp))
        }

        /// Mints the token for `challenge` signed in as `user`: the path
        /// of the redeem on [`HOST`], and the cookie with the token's key.
        async fn redeem_for(
            cli: &TestClient<impl poem::Endpoint>,
            control: &str,
            user: UserId,
            challenge: &str,
        ) -> (String, String) {
            let resp = start(cli, control, user, challenge).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let path = location
                .strip_prefix(&format!("https://{HOST}"))
                .unwrap()
                .to_owned();
            (path, key_set_by(&resp))
        }

        /// The begin route opens a handoff back to the target's configured
        /// host, whatever `Host` or `X-Forwarded-Host` the request
        /// carries: a forged header either still names the bound host,
        /// and the handoff returns to the configured one, or names
        /// another host, and nothing is begun.
        #[tokio::test]
        async fn begin_returns_to_the_configured_host_whatever_the_headers() {
            for trust_forwarded in [false, true] {
                let db = memory_db().await;
                let target = public_bound_target(&db).await;
                let cli = TestClient::new(begin_app(db.clone(), trust_forwarded).await);

                let cases: Vec<(&str, Vec<(&str, &str)>)> = if trust_forwarded {
                    // A trusted X-Forwarded-Host picks the bound host; the
                    // request's Host never reaches the handoff.
                    vec![("evil.example", vec![("x-forwarded-host", HOST)])]
                } else {
                    vec![
                        (HOST, vec![("x-forwarded-host", "evil.example")]),
                        (
                            HOST,
                            vec![("x-forwarded-host", "vm1.warp.example.evil.example")],
                        ),
                    ]
                };
                for (host, headers) in cases {
                    let resp = begin(&cli, host, Some("/page?x=1"), &headers).await;
                    resp.assert_status(StatusCode::SEE_OTHER);
                    let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
                    assert!(!location.contains("evil"), "{location}");
                    let challenge = challenge_in(&location);
                    let row = opened(&db, &challenge, OffsetDateTime::now_utc())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(row.hostname, HOST);
                    assert_eq!(row.target_id, target);
                    assert_eq!(row.next, "/page?x=1");
                }

                // A Host (or trusted X-Forwarded-Host) naming no bound
                // host begins nothing.
                let forged: &[(&str, &[(&str, &str)])] = if trust_forwarded {
                    &[(HOST, &[("x-forwarded-host", "evil.example")])]
                } else {
                    &[
                        ("evil.example", &[("x-forwarded-host", HOST)]),
                        (CONTROL_PLANE, &[]),
                    ]
                };
                for (host, headers) in forged {
                    let resp = begin(&cli, host, Some("/page"), headers).await;
                    resp.assert_status(StatusCode::NOT_FOUND);
                    assert!(set_cookies(&resp).is_empty(), "{host} {headers:?}");
                }
                assert_eq!(
                    HttpHandoff::Entity::find().all(&db).await.unwrap().len(),
                    if trust_forwarded { 1 } else { 2 },
                    "trust_forwarded: {trust_forwarded}"
                );
            }
        }

        /// The begin route takes only a `next` that is site-relative once
        /// decoded ([`is_safe_redirect_target`]): any other, or none, is
        /// refused and opens nothing. Not a navigation, it is refused too.
        #[tokio::test]
        async fn begin_refuses_a_next_that_is_not_site_relative() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            for next in [
                None,
                Some(""),
                Some("page"),
                Some("//evil.example/"),
                Some("/\\evil.example/"),
                Some("/a\\b"),
                Some("/%2f/evil.example/"),
                Some("/%2F/evil.example/"),
                Some("%2F%2Fevil.example/"),
                Some("/%5cevil.example/"),
                Some("/%5C/evil.example/"),
                Some("/%252f/evil.example/"),
                Some("/%255c/evil.example/"),
                Some("/@evil.example/"),
                Some("/x@evil.example/"),
                Some("/%40evil.example/"),
                Some("https://evil.example/"),
                Some("javascript:alert(1)"),
                Some("/a\nb"),
                Some("/a\tb"),
                Some("/%0a"),
                Some("/%250a"),
            ] {
                let resp = begin(&cli, HOST, next, &[]).await;
                resp.assert_status(StatusCode::BAD_REQUEST);
                assert!(set_cookies(&resp).is_empty(), "{next:?}");
            }

            // A fetch, not a navigation.
            let resp = cli
                .get(format!("/@warpgate{BEGIN_PATH}?{BEGIN_NEXT_PARAM}=%2Fpage"))
                .header("host", HOST)
                .send()
                .await;
            resp.assert_status(StatusCode::FORBIDDEN);
            assert_eq!(set_cookies(&resp), Vec::<String>::new());

            assert_eq!(HttpHandoff::Entity::find().all(&db).await.unwrap(), vec![]);
        }

        /// A `next` whose query carries an encoded URL (the authorize link
        /// of cove's CLI sign-in, with its loopback `redirect_uri`) is
        /// accepted by the begin route, and the handoff returns the
        /// browser to it byte for byte (no decode, no re-serialising). The
        /// encoded `/` in a path or fragment is still refused.
        #[tokio::test]
        async fn begin_accepts_a_next_whose_query_carries_an_encoded_url() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            let next = "/oauth/authorize?response_type=code&client_id=cove-cli\
                &redirect_uri=http%3A%2F%2F127.0.0.1%3A59716%2Fcallback\
                &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
                &code_challenge_method=S256&state=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

            let (challenge, nonce) = begun(&cli, next).await;
            let row = opened(&db, &challenge, OffsetDateTime::now_utc())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.next, next);

            let stamp = OffsetDateTime::now_utc().unix_timestamp();
            let resp = cli
                .get(format!("/sign-in?user={user}&stamp={stamp}"))
                .header("host", CONTROL_PLANE)
                .send()
                .await;
            resp.assert_status_is_ok();
            let control = session_cookie(&resp);
            let (redeem, key) = redeem_for(&cli, &control, user, &challenge).await;
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}; {key}"))
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}{next}"));

            for refused in [
                "/x%3F%2F%2Fevil",
                "/x%253F%25252F",
                "/x%23%2F",
                "/@warpgate#/a%2Fb",
                "/a?b=@c",
            ] {
                let resp = begin(&cli, HOST, Some(refused), &[]).await;
                resp.assert_status(StatusCode::BAD_REQUEST);
            }
        }

        /// A framed begin is refused: `Sec-Fetch-Dest` other than
        /// `document` (`iframe`, `frame`, `empty`...) opens nothing, and
        /// sets no cookie; `document`, or no such header (an older
        /// browser), begins as usual.
        #[tokio::test]
        async fn begin_refuses_a_framed_navigation() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            for dest in ["iframe", "frame", "embed", "object", "empty", ""] {
                let resp = begin(&cli, HOST, Some("/page"), &[("sec-fetch-dest", dest)]).await;
                resp.assert_status(StatusCode::FORBIDDEN);
                assert!(set_cookies(&resp).is_empty(), "{dest}");
            }
            assert_eq!(HttpHandoff::Entity::find().all(&db).await.unwrap(), vec![]);
            for headers in [&[("sec-fetch-dest", "document")][..], &[]] {
                let resp = begin(&cli, HOST, Some("/page"), headers).await;
                resp.assert_status(StatusCode::SEE_OTHER);
            }
        }

        /// `GET` the begin route on [`HOST`] for `next` with `extra` as
        /// the rest of the query, as a top-level navigation.
        async fn begin_with_query(
            cli: &TestClient<impl poem::Endpoint>,
            next: Option<&str>,
            extra: &str,
        ) -> TestResponse {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            if let Some(next) = next {
                query.append_pair(BEGIN_NEXT_PARAM, next);
            }
            let query = query.finish();
            let query = [query.as_str(), extra]
                .iter()
                .filter(|part| !part.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join("&");
            cli.get(format!("/@warpgate{BEGIN_PATH}?{query}"))
                .header("host", HOST)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .send()
                .await
        }

        /// The `login` values in the query of `location`.
        fn login_values(location: &str) -> Vec<String> {
            url::Url::parse(location)
                .unwrap()
                .query_pairs()
                .filter(|(key, _)| key == LOGIN_PARAM)
                .map(|(_, value)| value.into_owned())
                .collect()
        }

        /// Where a browser not signed in on the control plane is sent
        /// from `start` (the path and query of the start address).
        async fn anonymous_start_location(
            cli: &TestClient<impl poem::Endpoint>,
            start: &str,
        ) -> String {
            let resp = cli
                .get(start)
                .header("host", CONTROL_PLANE)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .send()
                .await;
            resp.assert_status(StatusCode::TEMPORARY_REDIRECT);
            resp.0.headers()["location"].to_str().unwrap().to_owned()
        }

        /// The path and query of the control-plane start address in the
        /// begin response's `location`.
        fn start_path_and_query(location: &str) -> String {
            let url = url::Url::parse(location).unwrap();
            format!("{}?{}", url.path(), url.query().unwrap())
        }

        /// `login=password` on the begin route is carried to the start
        /// and on to the gateway login page, as its password form flag,
        /// whether the browser is not signed in or its sign-in is stale;
        /// the login page is reached, not an identity provider, and the
        /// handoff and its `next` are as without it.
        #[tokio::test]
        async fn begin_carries_login_password_to_the_gateway_login_page() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);

            let resp = begin_with_query(&cli, Some("/page?x=1"), "login=password").await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let challenge = challenge_in(&location);
            assert_eq!(login_values(&location), vec!["password".to_owned()]);
            let row = opened(&db, &challenge, OffsetDateTime::now_utc())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.next, "/page?x=1");
            assert_eq!(row.hostname, HOST);
            assert_eq!(set_cookies(&resp).len(), 1);

            // Not signed in: the login page, with the flag after `next`.
            let start = start_path_and_query(&location);
            let login = anonymous_start_location(&cli, &start).await;
            let next =
                percent_encoding::utf8_percent_encode(&start, percent_encoding::NON_ALPHANUMERIC);
            assert_eq!(
                login,
                format!("/@warpgate#/login?next={next}&login=password")
            );

            // Signed in too long ago: sent to sign in again, to the same page.
            let (cookie, handoff, _) = signed_in(&cli, &db, target, user, 3600).await;
            let resp = cli
                .get(format!(
                    "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={}&login=password",
                    handoff.challenge
                ))
                .header("host", CONTROL_PLANE)
                .header("accept", "text/html")
                .header("cookie", &cookie)
                .header("x-test-user", user.to_string())
                .send()
                .await;
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            assert!(
                location.starts_with("/@warpgate#/login?next="),
                "{location}"
            );
            assert!(location.ends_with("&login=password"), "{location}");
        }

        /// Without `login=password` nothing is added: begin's start
        /// address and the login page's address are what they were.
        #[tokio::test]
        async fn begin_without_login_password_changes_nothing() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);

            let resp = begin_with_query(&cli, Some("/page"), "").await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let challenge = challenge_in(&location);
            assert_eq!(login_values(&location), Vec::<String>::new());
            assert_eq!(
                start_path_and_query(&location),
                format!("/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}")
            );

            let login = anonymous_start_location(&cli, &start_path_and_query(&location)).await;
            assert!(login.starts_with("/@warpgate#/login?next="), "{login}");
            assert!(!login.contains("login=password"), "{login}");
            assert!(!login.contains("&"), "{login}");
        }

        /// Only a single `login` of exactly `password` counts: any other
        /// value, a case variant, a repeat or an empty value is ignored
        /// (begin still begins, and nothing is carried), at begin and at
        /// start alike.
        #[tokio::test]
        async fn only_a_single_exact_login_password_is_carried() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);

            for extra in [
                "login=sso",
                "login=PASSWORD",
                "login=Password",
                "login=password%20",
                "login=password&login=x",
                "login=x&login=password",
                "login=password&login=password",
                "login=",
                "login",
                "Login=password",
                "xlogin=password",
            ] {
                let resp = begin_with_query(&cli, Some("/page"), extra).await;
                resp.assert_status(StatusCode::SEE_OTHER);
                let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
                let challenge = challenge_in(&location);
                assert_eq!(login_values(&location), Vec::<String>::new(), "{extra}");

                let start =
                    format!("/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}&{extra}");
                let login = anonymous_start_location(&cli, &start).await;
                assert!(
                    login.starts_with("/@warpgate#/login?next="),
                    "{extra}: {login}"
                );
                assert!(!login.contains("&login=password"), "{extra}: {login}");
            }

            // A `login=password` inside `next` is part of the page, not
            // the flag.
            let resp = begin_with_query(&cli, Some("/page?login=password"), "").await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            assert_eq!(login_values(&location), Vec::<String>::new());
        }

        /// `next` is checked as ever with `login=password`: an unsafe or
        /// missing one is refused and opens nothing, and a framed or
        /// non-navigation begin is refused as well.
        #[tokio::test]
        async fn begin_refuses_a_bad_next_with_login_password_too() {
            let db = memory_db().await;
            public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            for extra in ["", "login=password", "login=sso"] {
                for next in [
                    None,
                    Some(""),
                    Some("page"),
                    Some("//evil.example/"),
                    Some("/\\evil.example/"),
                    Some("/%2f/evil.example/"),
                    Some("https://evil.example/"),
                    Some("javascript:alert(1)"),
                ] {
                    let resp = begin_with_query(&cli, next, extra).await;
                    resp.assert_status(StatusCode::BAD_REQUEST);
                    assert!(set_cookies(&resp).is_empty(), "{extra} {next:?}");
                }
            }
            let resp = cli
                .get(format!(
                    "/@warpgate{BEGIN_PATH}?{BEGIN_NEXT_PARAM}=%2Fpage&login=password"
                ))
                .header("host", HOST)
                .send()
                .await;
            resp.assert_status(StatusCode::FORBIDDEN);
            let resp = cli
                .get(format!(
                    "/@warpgate{BEGIN_PATH}?{BEGIN_NEXT_PARAM}=%2Fpage&login=password"
                ))
                .header("host", HOST)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "iframe")
                .send()
                .await;
            resp.assert_status(StatusCode::FORBIDDEN);
            assert_eq!(HttpHandoff::Entity::find().all(&db).await.unwrap(), vec![]);
        }

        /// An anonymous visitor on a target's own host begins a
        /// sign-in, is sent to sign in on the control plane, comes back
        /// through the same handoff, and is then served as its user. The
        /// begin sets the nonce cookie and nothing else.
        #[tokio::test]
        async fn an_anonymous_visitor_begins_signs_in_and_comes_back_named() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);

            let resp = begin(&cli, HOST, Some("/gated-upstream?x=1"), &[]).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let cookies = set_cookies(&resp);
            assert_eq!(cookies.len(), 1, "{cookies:?}");
            let nonce = nonce_set_by(&resp);
            let set_cookie = resp.0.headers()["set-cookie"].to_str().unwrap().to_owned();
            for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
                assert!(set_cookie.contains(attribute), "{set_cookie}");
            }
            assert!(!set_cookie.contains("Domain"), "{set_cookie}");
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let challenge = challenge_in(&location);

            // Not signed in on the control plane: sent to sign in, to
            // come back to this same start.
            let resp = cli
                .get(format!(
                    "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}"
                ))
                .header("host", CONTROL_PLANE)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .send()
                .await;
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let next = location.strip_prefix("/@warpgate#/login?next=").unwrap();
            let next = percent_encoding::percent_decode_str(next)
                .decode_utf8()
                .unwrap()
                .into_owned();
            assert_eq!(
                next,
                format!("/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}")
            );
            assert!(
                crate::api::sso_provider_list::is_safe_redirect_target(&next),
                "the sign-in's next is refused: {next}"
            );

            // Signed in, back at the same start: handed off.
            let stamp = OffsetDateTime::now_utc().unix_timestamp();
            let resp = cli
                .get(format!("/sign-in?user={user}&stamp={stamp}"))
                .header("host", CONTROL_PLANE)
                .send()
                .await;
            resp.assert_status_is_ok();
            let control = session_cookie(&resp);
            let (redeem, key) = redeem_for(&cli, &control, user, &challenge).await;
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}; {key}"))
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/gated-upstream?x=1"));
            let bound = session_cookie(&resp);

            let (status, seen) = gated_on(&cli, HOST, Some(&bound)).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, format!("user-{user}/user"));
        }

        /// Begin changes no session: a browser already handed off keeps
        /// its target-host session and is given only the nonce cookie,
        /// and the control-plane sign-in is untouched.
        #[tokio::test]
        async fn begin_changes_no_session() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            let (control, _, stamp) = signed_in(&cli, &db, target, user, 10).await;
            let bound = hand_off(&cli, &db, &control, user, target, HOST).await;
            let sessions_before = HttpSession::Entity::find().all(&db).await.unwrap();

            let resp = begin(&cli, HOST, Some("/page"), &[("cookie", bound.as_str())]).await;
            resp.assert_status(StatusCode::SEE_OTHER);
            let cookies = set_cookies(&resp);
            assert_eq!(cookies.len(), 1, "{cookies:?}");
            assert!(
                cookies
                    .first()
                    .unwrap()
                    .starts_with(&format!("{HANDOFF_COOKIE_NAME}="))
            );

            let sessions_after = HttpSession::Entity::find().all(&db).await.unwrap();
            assert_eq!(sessions_before.len(), sessions_after.len());
            for (before, after) in sessions_before.iter().zip(&sessions_after) {
                assert_eq!(before.id, after.id);
                assert_eq!(before.data, after.data);
            }
            let (status, seen) = gated_on(&cli, HOST, Some(&bound)).await;
            assert_eq!(status, StatusCode::OK, "{seen}");
            assert_eq!(seen, format!("user-{user}/user"));
            let resp = cli
                .get("/stamp")
                .header("host", CONTROL_PLANE)
                .header("cookie", &control)
                .send()
                .await;
            resp.assert_text(stamp.to_string()).await;
        }

        /// A begun handoff completes only in the browser that began it,
        /// and once: a token redeemed with another browser's nonce, or
        /// with none, is refused and spent, and a redeemed token
        /// replayed with the right nonce is refused.
        #[tokio::test]
        async fn a_begun_handoff_redeems_only_with_its_nonce_and_once() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let refused_to = format!("https://{HOST}/page?{HANDOFF_RETRY_PARAM}=1");

            // Another browser's nonce, then none at all.
            let (other_challenge, other_nonce) = begun(&cli, "/elsewhere").await;
            for nonce in [Some(other_nonce.as_str()), None] {
                let (challenge, own_nonce) = begun(&cli, "/page").await;
                assert_ne!(challenge, other_challenge);
                let (redeem, key) = redeem_for(&cli, &control, user, &challenge).await;
                let cookie = nonce.map_or_else(
                    || key.clone(),
                    |nonce| format!("{HANDOFF_COOKIE_NAME}={nonce}; {key}"),
                );
                let resp = cli
                    .get(&redeem)
                    .header("host", HOST)
                    .header("cookie", cookie)
                    .send()
                    .await;
                resp.assert_status(StatusCode::SEE_OTHER);
                resp.assert_header("location", &refused_to);
                assert!(
                    !set_cookies(&resp)
                        .iter()
                        .any(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}="))
                            && pair.len() > SESSION_COOKIE_NAME.len() + 1),
                    "nonce {nonce:?}: a session was given"
                );
                // Spent: its own nonce no longer completes it.
                let resp = cli
                    .get(&redeem)
                    .header("host", HOST)
                    .header(
                        "cookie",
                        format!("{HANDOFF_COOKIE_NAME}={own_nonce}; {key}"),
                    )
                    .send()
                    .await;
                resp.assert_status(StatusCode::SEE_OTHER);
                resp.assert_header(
                    "location",
                    format!("https://{HOST}/?{HANDOFF_RETRY_PARAM}=1"),
                );
            }

            // Its own nonce completes it, once.
            let (challenge, nonce) = begun(&cli, "/page").await;
            let (redeem, key) = redeem_for(&cli, &control, user, &challenge).await;
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}; {key}"))
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/page"));
            session_cookie(&resp);
            let resp = cli
                .get(&redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}; {key}"))
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header(
                "location",
                format!("https://{HOST}/?{HANDOFF_RETRY_PARAM}=1"),
            );
            assert!(
                !set_cookies(&resp)
                    .iter()
                    .any(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}="))),
                "the replay was given a session"
            );
        }

        /// A user without access to the target is refused when its
        /// begun handoff reaches the control plane's start (404, no
        /// token), and a user who loses access between start and redeem
        /// is refused at the redeem with no session stored.
        #[tokio::test]
        async fn a_begun_handoff_without_target_access_is_refused_at_start_and_redeem() {
            let db = memory_db().await;
            let target = public_bound_target(&db).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);

            let outsider = user_for_targets(&db, &[]).await;
            let (control, _, _) = signed_in(&cli, &db, target, outsider, 10).await;
            let (challenge, _) = begun(&cli, "/page").await;
            let resp = start(&cli, &control, outsider, &challenge).await;
            resp.assert_status(StatusCode::NOT_FOUND);
            assert!(resp.0.headers().get("location").is_none());

            let user = user_for(&db, target).await;
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let (challenge, nonce) = begun(&cli, "/page").await;
            let (redeem, key) = redeem_for(&cli, &control, user, &challenge).await;
            TargetRoleAssignment::Entity::delete_many()
                .exec(&db)
                .await
                .unwrap();
            let nonce = format!("{nonce}; {key}");
            assert_refused_and_nothing_stored(&cli, &db, &redeem, &nonce).await;

            // Both refusals, at start and at redeem, are in the audit log.
            let refused = crate::test_db::target_refusals(target);
            let users: Vec<_> = refused
                .iter()
                .map(|entry| entry["user_id"].clone())
                .collect();
            assert_eq!(users, [outsider.to_string(), user.to_string()]);
            assert!(refused.iter().all(|entry| entry.contains_key("session_id")));
        }

        /// The address of a redeem is not enough for whoever reads it, a page
        /// of the app that opened the handoff itself and so knows its nonce
        /// included: without the browser's key it gives no session, and says
        /// so at an address without it. The browser it was minted for still
        /// completes it.
        #[tokio::test]
        async fn a_redeem_address_gives_nothing_without_its_key() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(begin_app(db.clone(), false).await);
            let (control, _, _) = signed_in(&cli, &db, target, user, 10).await;
            let (challenge, nonce) = begun(&cli, "/page").await;
            let resp = start(&cli, &control, user, &challenge).await;
            let cookie = resp
                .0
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .find(|value| value.starts_with(KEY_COOKIE_PREFIX))
                .expect("a key cookie")
                .to_owned();
            for attribute in [
                "Domain=warp.example",
                "Path=/@warpgate/handoff",
                "Secure",
                "HttpOnly",
                "SameSite=Lax",
                "Max-Age=60",
            ] {
                assert!(
                    cookie.split("; ").any(|part| part == attribute),
                    "{attribute}: {cookie}"
                );
            }
            let key = key_set_by(&resp);
            let (name, value) = key.split_once('=').unwrap();
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            assert!(!location.contains(value), "{location}");
            let redeem = location.strip_prefix(&format!("https://{HOST}")).unwrap();

            for cookies in [
                format!("{HANDOFF_COOKIE_NAME}={nonce}"),
                format!("{HANDOFF_COOKIE_NAME}={nonce}; {name}={}", "0".repeat(32)),
            ] {
                let resp = cli
                    .get(redeem)
                    .header("host", HOST)
                    .header("cookie", &cookies)
                    .send()
                    .await;
                resp.assert_status(StatusCode::SEE_OTHER);
                let next = resp.0.headers()["location"].to_str().unwrap();
                assert!(!next.contains(&format!("{HANDOFF_TOKEN_PARAM}=")), "{next}");
                assert!(set_cookies(&resp).is_empty(), "{:?}", set_cookies(&resp));
            }
            let missing = format!("/@warpgate{REDEEM_PATH}?{HANDOFF_RETRY_PARAM}=1");
            let resp = cli
                .get(redeem)
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={nonce}"))
                .send()
                .await;
            resp.assert_header("location", format!("https://{HOST}{missing}"));
            let resp = cli.get(&missing).header("host", HOST).send().await;
            resp.assert_status(StatusCode::FORBIDDEN);
            resp.assert_text(KEY_MISSING).await;

            // Another host of the domain planted a cookie of the same name:
            // the browser's own key still counts.
            let resp = cli
                .get(redeem)
                .header("host", HOST)
                .header(
                    "cookie",
                    format!("{name}=planted; {HANDOFF_COOKIE_NAME}={nonce}; {key}"),
                )
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/page"));
            session_cookie(&resp);
        }

        /// Whether `resp` completed a handoff: it gives a session and leads to
        /// the page.
        fn completed(resp: &TestResponse) -> bool {
            let given = set_cookies(resp).iter().any(|pair| {
                pair.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
                    .is_some_and(|value| !value.is_empty())
            });
            let to_the_page = resp.0.headers()["location"].as_bytes()
                == format!("https://{HOST}/page").as_bytes();
            assert_eq!(given, to_the_page, "{:?}", resp.0.headers());
            given
        }

        async fn redeem_with(
            cli: &TestClient<impl poem::Endpoint>,
            token: &str,
            cookies: &str,
        ) -> TestResponse {
            cli.get(format!(
                "/@warpgate{REDEEM_PATH}?{HANDOFF_TOKEN_PARAM}={token}"
            ))
            .header("host", HOST)
            .header("cookie", cookies)
            .send()
            .await
        }

        /// The halves of two handoffs of one user and target complete nothing
        /// when mixed, and each pair completes its own handoff once: after
        /// that neither half does anything, alone, together or with the other
        /// handoff's.
        #[tokio::test]
        async fn the_halves_of_a_token_count_once_and_only_together() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let limit = Arc::new(RateLimit::per_minute(NonZeroU32::new(1000).unwrap()));
            let cli = TestClient::new(app(db.clone()).await.data(limit));

            let mut handoffs = vec![];
            for _ in 0..2 {
                let (_, redeem, held) = minted_redeem(&cli, &db, target, user).await;
                let (_, half) = redeem.split_once('=').unwrap();
                let (nonce, key) = held.split_once("; ").unwrap();
                let (_, key) = key.split_once('=').unwrap();
                handoffs.push((half.to_owned(), key.to_owned(), nonce.to_owned()));
            }
            // Every half and key as the address and as the key, or joined in the
            // address, with every nonce. A half with its own key is left out
            // unless its handoff is `used`: that would complete or spend it.
            let attempts = |used: Option<usize>| {
                let mut attempts = vec![];
                for (_, _, nonce) in &handoffs {
                    let nonce = format!("{HANDOFF_COOKIE_NAME}={nonce}");
                    for (a, (half, own_key, _)) in handoffs.iter().enumerate() {
                        for first in [half, own_key] {
                            let name = key_cookie_name(first);
                            attempts.push((first.clone(), nonce.clone()));
                            for (b, (other_half, key, _)) in handoffs.iter().enumerate() {
                                for second in [other_half, key] {
                                    let pairs = first == half && second == key && a == b;
                                    if pairs && used != Some(a) {
                                        continue;
                                    }
                                    attempts
                                        .push((first.clone(), format!("{nonce}; {name}={second}")));
                                    attempts.push((format!("{first}{second}"), nonce.clone()));
                                }
                            }
                        }
                    }
                }
                attempts
            };

            for (token, cookies) in attempts(None) {
                let resp = redeem_with(&cli, &token, &cookies).await;
                assert!(!completed(&resp), "{token} with {cookies}");
            }
            assert_eq!(
                HttpHandoff::count(&db).await.unwrap(),
                2,
                "a mixed attempt spent a handoff"
            );
            for (index, (half, key, nonce)) in handoffs.iter().enumerate() {
                let cookies = format!(
                    "{HANDOFF_COOKIE_NAME}={nonce}; {}={key}",
                    key_cookie_name(half)
                );
                assert!(completed(&redeem_with(&cli, half, &cookies).await));
                for (token, cookies) in attempts(Some(index)) {
                    let resp = redeem_with(&cli, &token, &cookies).await;
                    assert!(!completed(&resp), "{token} with {cookies}, once used");
                }
            }
        }

        /// Two redeems of one handoff at once, on two nodes with one
        /// database, give one session.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_redeems_at_once_give_one_session() {
            let (db, _file) = crate::test_db::file_db(Duration::from_secs(30)).await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let node_a = TestClient::new(app(db.clone()).await);
            let node_b = TestClient::new(app(db.clone()).await);

            for round in 1..=5 {
                let (_, redeem, held) = minted_redeem(&node_a, &db, target, user).await;
                let (_, half) = redeem.split_once('=').unwrap();
                let cookies = format!("{HANDOFF_COOKIE_NAME}={held}");
                let (first, second) = tokio::join!(
                    redeem_with(&node_a, half, &cookies),
                    redeem_with(&node_b, half, &cookies)
                );
                assert!(
                    completed(&first) != completed(&second),
                    "round {round}: {} and {}",
                    completed(&first),
                    completed(&second)
                );
                let bound = HttpSession::Entity::find()
                    .all(&db)
                    .await
                    .unwrap()
                    .iter()
                    .filter(|row| row.data.contains(crate::common::BOUND_AUTH_SESSION_KEY))
                    .count();
                assert_eq!(bound, round, "sessions stored after round {round}");
            }
        }

        /// On a control plane that shares no domain with the bound host no
        /// cookie reaches both: the address holds the whole token, which
        /// completes with the nonce alone.
        #[tokio::test]
        async fn a_handoff_between_unrelated_hosts_needs_no_key() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, opened, _) = signed_in(&cli, &db, target, user, 10).await;
            let resp = cli
                .get(format!(
                    "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={}",
                    opened.challenge
                ))
                .header("host", "gateway.test")
                .header("accept", "text/html")
                .header("cookie", &control)
                .header("x-test-user", user.to_string())
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            assert!(
                !set_cookies(&resp)
                    .iter()
                    .any(|pair| pair.starts_with(KEY_COOKIE_PREFIX))
            );
            let location = resp.0.headers()["location"].to_str().unwrap().to_owned();
            let resp = cli
                .get(location.strip_prefix(&format!("https://{HOST}")).unwrap())
                .header("host", HOST)
                .header("cookie", format!("{HANDOFF_COOKIE_NAME}={}", opened.nonce))
                .send()
                .await;
            resp.assert_status(StatusCode::SEE_OTHER);
            resp.assert_header("location", format!("https://{HOST}/page"));
        }

        /// The start mints for a top-level page only, or for a browser that
        /// does not say what it loads for, and every answer of the start and
        /// the redeem cuts off the page that opened the window.
        #[tokio::test]
        async fn a_framed_start_mints_nothing_and_answers_drop_the_opener() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let cli = TestClient::new(app(db.clone()).await);
            let (control, opened, _) = signed_in(&cli, &db, target, user, 10).await;
            let start_as = |challenge: String, dest: Option<&'static str>| {
                let mut req = cli
                    .get(format!(
                        "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={challenge}"
                    ))
                    .header("host", CONTROL_PLANE)
                    .header("accept", "text/html")
                    .header("sec-fetch-mode", "navigate")
                    .header("cookie", &control)
                    .header("x-test-user", user.to_string());
                if let Some(dest) = dest {
                    req = req.header("sec-fetch-dest", dest);
                }
                req.send()
            };
            for dest in ["iframe", "frame", "embed", "object", "empty", ""] {
                let resp = start_as(opened.challenge.clone(), Some(dest)).await;
                resp.assert_status(StatusCode::FORBIDDEN);
                resp.assert_header("cross-origin-opener-policy", "same-origin");
                assert!(resp.0.headers().get("location").is_none(), "{dest}");
            }
            for dest in [Some("document"), None] {
                let (_, opened, _) = signed_in(&cli, &db, target, user, 10).await;
                let resp = start_as(opened.challenge, dest).await;
                resp.assert_status(StatusCode::SEE_OTHER);
                resp.assert_header("cross-origin-opener-policy", "same-origin");
            }
            let resp = cli
                .get(format!("/@warpgate{REDEEM_PATH}"))
                .header("host", HOST)
                .send()
                .await;
            resp.assert_header("cross-origin-opener-policy", "same-origin");
        }

        /// Handed off to two hosts, each served by a node of its own, a
        /// sign-out on the control plane ends both target-host sessions
        /// and deletes them from the store.
        #[tokio::test]
        async fn a_sign_out_ends_the_target_host_sessions_on_every_node() {
            let db = memory_db().await;
            let first = bound_target(&db).await;
            let second = other_bound_target(&db).await;
            let user = user_for_targets(&db, &[first, second]).await;
            let node_a = TestClient::new(app(db.clone()).await);
            let node_b = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&node_a, &db, first, user, 10).await;
            let on_first = hand_off(&node_a, &db, &control, user, first, HOST).await;
            let on_second = hand_off(&node_b, &db, &control, user, second, OTHER_HOST).await;
            assert_eq!(page_on(&node_a, HOST, &on_first).await, "auth");
            assert_eq!(page_on(&node_b, OTHER_HOST, &on_second).await, "auth");

            node_a
                .post("/sign-out")
                .header("host", CONTROL_PLANE)
                .header("cookie", &control)
                .send()
                .await
                .assert_status_is_ok();

            assert_eq!(page_on(&node_a, HOST, &on_first).await, "anon");
            assert_eq!(page_on(&node_b, OTHER_HOST, &on_second).await, "anon");
            assert!(
                !stored(&db, &on_first).await,
                "the first host's session is stored"
            );
            assert!(
                !stored(&db, &on_second).await,
                "the second host's session is stored"
            );
        }

        /// A target-host session whose sign-in has ended counts on no
        /// node, even while its stored row is still there.
        #[tokio::test]
        async fn an_ended_sign_in_ends_its_target_host_session_while_still_stored() {
            let db = memory_db().await;
            let target = bound_target(&db).await;
            let user = user_for(&db, target).await;
            let node_a = TestClient::new(app(db.clone()).await);
            let node_b = TestClient::new(app(db.clone()).await);
            let (control, _, _) = signed_in(&node_a, &db, target, user, 10).await;
            let bound = hand_off(&node_b, &db, &control, user, target, HOST).await;
            assert_eq!(page_on(&node_b, HOST, &bound).await, "auth");

            let (_, storage_id) = control.split_once('=').unwrap();
            let user_session_id = HttpSession::Entity::find_by_id(storage_id.to_owned())
                .one(&db)
                .await
                .unwrap()
                .and_then(|row| row.user_session_id)
                .expect("the control-plane session names its user session");
            warpgate_core::user_sessions::mark_ended_including_target_sessions(
                &db,
                user_session_id,
            )
            .await
            .unwrap();
            assert!(stored(&db, &bound).await);

            for node in [&node_a, &node_b] {
                assert_eq!(page_on(node, HOST, &bound).await, "anon");
            }
        }

        /// On a plain-HTTP loopback listener none of the handoff's routes is
        /// found, whatever `X-Forwarded-Proto` says and whether or not it is
        /// trusted: nothing is opened, minted or spent. The same requests on
        /// a TLS listener open, mint and redeem.
        #[tokio::test]
        async fn no_handoff_route_is_found_on_a_plain_http_listener() {
            for trust_forwarded in [false, true] {
                let db = memory_db().await;
                let target = bound_target(&db).await;
                let user = user_for(&db, target).await;
                let limit = || Arc::new(RateLimit::per_minute(PER_ADDRESS_PER_MINUTE));
                let tls = TestClient::new(
                    begin_app(db.clone(), trust_forwarded)
                        .await
                        .data(limit())
                        .data(PlainHttpListener(false)),
                );
                let plain = TestClient::new(
                    begin_app(db.clone(), trust_forwarded)
                        .await
                        .data(limit())
                        .data(PlainHttpListener(true)),
                );

                let (_, redeem, nonce) = minted_redeem(&tls, &db, target, user).await;
                let (control, handoff, _) = signed_in(&tls, &db, target, user, 10).await;
                let requests = [
                    (
                        HOST,
                        format!("/@warpgate{BEGIN_PATH}?{BEGIN_NEXT_PARAM}=%2Fpage"),
                        None,
                    ),
                    (
                        CONTROL_PLANE,
                        format!(
                            "/@warpgate{START_PATH}?{HANDOFF_CHALLENGE_PARAM}={}",
                            handoff.challenge
                        ),
                        Some(control),
                    ),
                    (HOST, redeem, Some(format!("{HANDOFF_COOKIE_NAME}={nonce}"))),
                ];
                let handoffs = HttpHandoff::Entity::find().all(&db).await.unwrap();
                assert_eq!(handoffs.len(), 2);

                for proto in [None, Some("http"), Some("https")] {
                    for (host, path, cookie) in &requests {
                        let mut req = plain
                            .get(path)
                            .header("host", *host)
                            .header("accept", "text/html")
                            .header("sec-fetch-mode", "navigate")
                            .header("x-test-user", user.to_string());
                        if let Some(cookie) = cookie {
                            req = req.header("cookie", cookie);
                        }
                        if let Some(proto) = proto {
                            req = req.header("x-forwarded-proto", proto);
                        }
                        let resp = req.send().await;
                        let case = format!("{path}, {proto:?}, trusted: {trust_forwarded}");
                        assert_eq!(resp.0.status(), StatusCode::NOT_FOUND, "{case}");
                        assert!(resp.0.headers().get("location").is_none(), "{case}");
                        assert!(set_cookies(&resp).is_empty(), "{case}");
                    }
                }
                assert_eq!(
                    HttpHandoff::Entity::find().all(&db).await.unwrap(),
                    handoffs,
                    "a handoff was opened, minted or spent"
                );

                for (host, path, cookie) in &requests {
                    let mut req = tls
                        .get(path)
                        .header("host", *host)
                        .header("accept", "text/html")
                        .header("sec-fetch-mode", "navigate")
                        .header("x-forwarded-proto", "https")
                        .header("x-test-user", user.to_string());
                    if let Some(cookie) = cookie {
                        req = req.header("cookie", cookie);
                    }
                    let resp = req.send().await;
                    assert_eq!(resp.0.status(), StatusCode::SEE_OTHER, "{path}");
                }
            }
        }

        mod step_up_ending {
            //! A step-up on one bound host ends every other bound host's
            //! session of the same sign-in on its next request.
            use super::*;

            /// Signs the control-plane browser in (again, with `cookie`) as
            /// `user`, its SSO sign-in `ago` seconds back.
            async fn sign_in_at(
                cli: &TestClient<impl poem::Endpoint>,
                cookie: Option<&str>,
                user: UserId,
                ago: i64,
            ) -> String {
                let stamp = OffsetDateTime::now_utc().unix_timestamp() - ago;
                let mut req = cli
                    .get(format!("/sign-in?user={user}&stamp={stamp}"))
                    .header("host", CONTROL_PLANE);
                if let Some(cookie) = cookie {
                    req = req.header("cookie", cookie);
                }
                let resp = req.send().await;
                resp.assert_status_is_ok();
                cookie.map_or_else(|| session_cookie(&resp), ToOwned::to_owned)
            }

            /// Signed in on two bound hosts, the user steps up on the first;
            /// the second host's session, used only after that, is refused on
            /// its first request and on every later one, and is gone from
            /// the store. The first host's new session, the control-plane
            /// sign-in and its user session go on.
            #[tokio::test]
            async fn a_step_up_on_one_host_ends_the_other_hosts_older_session() {
                let db = memory_db().await;
                let first = bound_target(&db).await;
                let second = other_bound_target(&db).await;
                let user = user_for_targets(&db, &[first, second]).await;
                let cli = TestClient::new(app(db.clone()).await);

                let control = sign_in_at(&cli, None, user, 30).await;
                let on_first = hand_off(&cli, &db, &control, user, first, HOST).await;
                let on_second = hand_off(&cli, &db, &control, user, second, OTHER_HOST).await;
                assert_eq!(page_on(&cli, HOST, &on_first).await, "auth");
                assert_eq!(page_on(&cli, OTHER_HOST, &on_second).await, "auth");

                // The step-up on the first host: a fresh SSO sign-in on the
                // control plane, handed off to the first host again.
                sign_in_at(&cli, Some(&control), user, 5).await;
                let on_first = hand_off(&cli, &db, &control, user, first, HOST).await;
                assert_eq!(page_on(&cli, HOST, &on_first).await, "auth");

                for attempt in 0..3 {
                    assert_eq!(
                        page_on(&cli, OTHER_HOST, &on_second).await,
                        "anon",
                        "request {attempt} on the second host"
                    );
                }
                assert!(
                    !stored(&db, &on_second).await,
                    "the second host's older session is still stored"
                );

                assert_eq!(page_on(&cli, HOST, &on_first).await, "auth");
                let on_second = hand_off(&cli, &db, &control, user, second, OTHER_HOST).await;
                assert_eq!(page_on(&cli, OTHER_HOST, &on_second).await, "auth");
            }
        }
    }

    #[test]
    fn the_retry_marker_is_added_found_and_removed_exactly() {
        assert_eq!(with_retry_marker("/"), format!("/?{HANDOFF_RETRY_PARAM}=1"));
        assert_eq!(
            with_retry_marker("/p?a=1"),
            format!("/p?a=1&{HANDOFF_RETRY_PARAM}=1")
        );
        assert!(!has_retry_marker("/p?a=1"));
        assert!(!has_retry_marker(&format!("/{HANDOFF_RETRY_PARAM}")));
        assert!(has_retry_marker(&with_retry_marker("/p?a=1")));
        assert_eq!(without_retry_marker(&with_retry_marker("/")), "/");
        assert_eq!(
            without_retry_marker(&format!("/p?a=1&{HANDOFF_RETRY_PARAM}=1&b=two%20words")),
            "/p?a=1&b=two%20words"
        );
        assert_eq!(without_retry_marker("/p?a=1"), "/p?a=1");
    }
}
