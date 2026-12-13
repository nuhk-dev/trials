//! End-to-end tests against the real service with a mock JWKS server.

mod support;

use serde_json::json;
use std::time::Instant;
use support::*;

fn ctx_es(kid: &str) -> Ctx {
    let cx = Ctx::start("iss", "aud");
    cx.publish_es(kid);
    cx.await_kid(kid);
    cx
}

fn valid_token(cx: &Ctx, kid: &str) -> String {
    cx.token_es(&cx.payload(&[]), kid)
}

// ---------- API shape ----------

#[test]
fn es256_happy_path() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    let (s, body) = cx.check(&tok, "view", "cam1");
    assert_eq!(s, 200);
    assert_eq!(body, json!({"sub": "alice"}).to_string());
}

#[test]
fn rs256_and_eddsa_happy() {
    let cx = Ctx::start("iss", "aud");
    cx.mock.set_jwks(jwks_body(&[
        jwk_rsa(&keys().rsa_n, &keys().rsa_e, "r1"),
        jwk_ed(&keys().ed, "e1"),
    ]));
    cx.await_kid("r1");
    let p = cx.payload(&[]);
    let h = cx.header("RS256", "at+jwt", "r1");
    let (s, _) = cx.check(&cx.token_with(&h, &p), "view", "cam1");
    assert_eq!(s, 200);
    let h = cx.header("EdDSA", "at+jwt", "e1");
    let (s, _) = cx.check(&cx.token_with(&h, &p), "view", "cam1");
    assert_eq!(s, 200);
}

#[test]
fn routing() {
    let cx = ctx_es("k1");
    assert_eq!(get(cx.port, "/check"), 405);
    assert_eq!(get(cx.port, "/other"), 404);
    assert_eq!(post_path(cx.port, "/other", "{}"), 404);
    assert_eq!(post_path(cx.port, "/check/", "{}"), 404);
}

#[test]
fn bad_bodies_are_400() {
    let cx = ctx_es("k1");
    assert_eq!(cx.post("not json").0, 400);
    assert_eq!(cx.post("{}").0, 400);
    assert_eq!(cx.post("[]").0, 400);
    assert_eq!(cx.post(&json!({"action":"view","camera":"cam1"}).to_string()).0, 400);
    assert_eq!(
        cx.post(&json!({"token":123,"action":"view","camera":"cam1"}).to_string()).0,
        400
    );
    // extra fields do not break a good body
    let tok = valid_token(&cx, "k1");
    let b = json!({"token": tok, "action": "view", "camera": "cam1", "extra": 1}).to_string();
    assert_eq!(cx.post(&b).0, 200);
}

// ---------- token format ----------

#[test]
fn bad_token_shapes() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check("a.b.c.d", "view", "cam1").0, 401);
    assert_eq!(cx.check("a.b", "view", "cam1").0, 401);
    assert_eq!(cx.check("", "view", "cam1").0, 401);
    // non-canonical base64url payload (unused bits set)
    let parts: Vec<&str> = tok.split('.').collect();
    assert_eq!(
        cx.check(&format!("{}.YR.{}", parts[0], parts[2]), "view", "cam1").0,
        401
    );
    // padded header is not canonical
    assert_eq!(
        cx.check(&format!("{}={}.{}", parts[0], parts[1], parts[2]), "view", "cam1").0,
        401
    );
    // garbage signature part
    assert_eq!(
        cx.check(&format!("{}.{}.!!!", parts[0], parts[1]), "view", "cam1").0,
        401
    );
    // too long
    let big = cx.header("ES256", "at+jwt", "k1");
    let padded = format!(
        "{{\"alg\":\"ES256\",\"typ\":\"at+jwt\",\"kid\":\"k1\",\"pad\":\"{}\"}}",
        "A".repeat(9000)
    );
    assert!(!big.is_empty());
    let t = cx.token_with(&padded, &cx.payload(&[]));
    assert!(t.len() > 8192);
    assert_eq!(cx.check(&t, "view", "cam1").0, 401);
}

#[test]
fn duplicate_names_refused() {
    let cx = ctx_es("k1");
    let dup_payload = r#"{"iss":"iss","iss":"iss","aud":"aud","sub":"alice","iat":1000,"exp":2000,"grants":[]}"#;
    let h = cx.header("ES256", "at+jwt", "k1");
    assert_eq!(cx.check(&cx.token_with(&h, dup_payload), "view", "cam1").0, 401);
    let dup_header = r#"{"alg":"ES256","alg":"ES256","typ":"at+jwt","kid":"k1"}"#;
    assert_eq!(
        cx.check(&cx.token_with(dup_header, &cx.payload(&[])), "view", "cam1").0,
        401
    );
    // duplicate at depth (inside a grant)
    let deep = r#"{"iss":"iss","aud":"aud","sub":"alice","iat":1000,"exp":2000,"grants":[{"action":"view","camera":"cam1","action":"x"}]}"#;
    assert_eq!(cx.check(&cx.token_with(&h, deep), "view", "cam1").0, 401);
}

// ---------- header policy ----------

#[test]
fn header_policy_cases() {
    let cx = ctx_es("k1");
    let p = cx.payload(&[]);
    let t = |alg: &str, typ: &str, kid: &str| cx.token_with(&cx.header(alg, typ, kid), &p);
    assert_eq!(cx.check(&t("ES256", "AT+JWT", "k1"), "view", "cam1").0, 200);
    assert_eq!(cx.check(&t("ES256", "JWT", "k1"), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t("ES256", "at+json", "k1"), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t("HS256", "at+jwt", "k1"), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t("none", "at+jwt", "k1"), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t("ES256", "at+jwt", ""), "view", "cam1").0, 401);
    // missing typ / kid
    assert_eq!(
        cx.check(
            &cx.token_with(r#"{"alg":"ES256","kid":"k1"}"#, &p),
            "view",
            "cam1"
        )
        .0,
        401
    );
    // crit refused
    assert_eq!(
        cx.check(
            &cx.token_with(r#"{"alg":"ES256","typ":"at+jwt","kid":"k1","crit":["b64"]}"#, &p),
            "view",
            "cam1"
        )
        .0,
        401
    );
    // jku is present but never used (key comes from the set; still valid)
    assert_eq!(
        cx.check(
            &cx.token_with(
                r#"{"alg":"ES256","typ":"at+jwt","kid":"k1","jku":"http://127.0.0.1:1/j"}"#,
                &p
            ),
            "view",
            "cam1"
        )
        .0,
        200
    );
}

// ---------- claims ----------

#[test]
fn claims_iss_aud_sub() {
    let cx = ctx_es("k1");
    let t = |over: &[(&str, serde_json::Value)]| cx.token_es(&cx.payload(over), "k1");
    assert_eq!(cx.check(&t(&[("iss", json!("nope"))]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("iss", serde_json::Value::Null)]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("aud", json!("aud2"))]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("aud", json!(["aud2"]))]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("aud", json!(["x", "aud"]))]), "view", "cam1").0, 200);
    assert_eq!(cx.check(&t(&[("sub", json!(""))]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("sub", json!(5))]), "view", "cam1").0, 401);
}

#[test]
fn time_boundaries() {
    let cx = ctx_es("k1");
    cx.set_clock(1000);
    let t = |over: &[(&str, serde_json::Value)]| cx.token_es(&cx.payload(over), "k1");
    // refused from exp+30 on
    assert_eq!(cx.check(&t(&[("exp", json!(971))]), "view", "cam1").0, 200);
    assert_eq!(cx.check(&t(&[("exp", json!(970))]), "view", "cam1").0, 401);
    // refused if iat more than 30 in the future
    assert_eq!(cx.check(&t(&[("iat", json!(1030))]), "view", "cam1").0, 200);
    assert_eq!(cx.check(&t(&[("iat", json!(1031))]), "view", "cam1").0, 401);
    // refused before nbf-30
    assert_eq!(cx.check(&t(&[("nbf", json!(1030))]), "view", "cam1").0, 200);
    assert_eq!(cx.check(&t(&[("nbf", json!(1031))]), "view", "cam1").0, 401);
    // refused if exp more than 3600 after iat
    assert_eq!(
        cx.check(&t(&[("iat", json!(1)), ("exp", json!(3601))]), "view", "cam1").0,
        200
    );
    assert_eq!(
        cx.check(&t(&[("iat", json!(1)), ("exp", json!(3602))]), "view", "cam1").0,
        401
    );
    // missing exp / iat
    assert_eq!(cx.check(&t(&[("exp", serde_json::Value::Null)]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("iat", serde_json::Value::Null)]), "view", "cam1").0, 401);
    // not a number, negative, non-finite
    assert_eq!(cx.check(&t(&[("exp", json!("2000"))]), "view", "cam1").0, 401);
    assert_eq!(cx.check(&t(&[("nbf", json!(-5))]), "view", "cam1").0, 401);
    // a huge number parses to a non-finite f64
    let huge = r#"{"iss":"iss","aud":"aud","sub":"alice","iat":1000,"exp":1e999,"grants":[]}"#;
    let h = cx.header("ES256", "at+jwt", "k1");
    assert_eq!(cx.check(&cx.token_with(&h, huge), "view", "cam1").0, 401);
}

#[test]
fn grants_shape_and_403() {
    let cx = ctx_es("k1");
    let t = |over: &[(&str, serde_json::Value)]| cx.token_es(&cx.payload(over), "k1");
    assert_eq!(cx.check(&t(&[("grants", json!([]))]), "view", "cam1").0, 403);
    assert_eq!(cx.check(&valid_token(&cx, "k1"), "view", "cam2").0, 403);
    assert_eq!(cx.check(&valid_token(&cx, "k1"), "fly", "cam1").0, 403);
    assert_eq!(
        cx.check(
            &t(&[("grants", json!([{"action":"view","camera":"*"}]))]),
            "view",
            "anywhere"
        )
        .0,
        200
    );
    assert_eq!(
        cx.check(
            &t(&[("grants", json!([
                {"action":"fly","camera":"cam0"},
                {"action":"view","camera":"cam1"}
            ]))]),
            "view",
            "cam1"
        )
        .0,
        200
    );
    // each grant must have exactly action and camera, both strings
    assert_eq!(
        cx.check(&t(&[("grants", json!([{"action":"view","camera":"cam1","x":1}]))]), "view", "cam1").0,
        401
    );
    assert_eq!(
        cx.check(&t(&[("grants", json!([{"action":"view"}]))]), "view", "cam1").0,
        401
    );
    assert_eq!(
        cx.check(&t(&[("grants", json!([{"action":1,"camera":"cam1"}]))]), "view", "cam1").0,
        401
    );
    assert_eq!(
        cx.check(&t(&[("grants", json!({"action":"view","camera":"cam1"}))]), "view", "cam1").0,
        401
    );
    assert_eq!(cx.check(&t(&[("grants", serde_json::Value::Null)]), "view", "cam1").0, 401);
}

#[test]
fn bad_signature() {
    let cx = ctx_es("k1");
    // signed with a different key
    let h = cx.header("ES256", "at+jwt", "k1");
    let p = cx.payload(&[]);
    let hb = b64(h.as_bytes());
    let pb = b64(p.as_bytes());
    let sig = sign_ec(&keys().ec2, format!("{hb}.{pb}").as_bytes());
    let tok = format!("{hb}.{pb}.{}", b64(&sig));
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
}

// ---------- clock ----------

#[test]
fn clock_rules() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    // junk in the clock file
    std::fs::write(&cx.clock, "not-a-number\n").unwrap();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 503);
    // missing file
    std::fs::remove_file(&cx.clock).unwrap();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 503);
    // read for every check: time passes -> expired
    cx.set_clock(3000);
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    cx.set_clock(1000);
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
}

// ---------- key set behaviour ----------

#[test]
fn no_key_server_is_503() {
    let mock = MockKeys::start(); // start then use a closed port
    let clock = {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("/tmp/token-rust-clock-closed-{}", n)
    };
    std::fs::write(&clock, "1000\n").unwrap();
    drop(mock);
    let port = app::spawn_app(app::Config {
        port: 0,
        issuer: "iss".into(),
        audience: "aud".into(),
        jwks_url: format!("http://127.0.0.1:{}/jwks", closed_port()),
        clock_file: clock.clone(),
    });
    let cx = Ctx {
        port,
        mock: MockKeys::start(), // unused; keeps struct shape simple
        clock,
        issuer: "iss".into(),
        audience: "aud".into(),
    };
    let tok = cx.token_es(&cx.payload(&[]), "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 503);
}

#[test]
fn keep_last_good_on_failure() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    cx.mock.set(500, "{}");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
}

#[test]
fn key_removal_refused_within_6s() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    cx.mock.set_jwks(jwks_body(&[]));
    let start = Instant::now();
    loop {
        let (s, _) = cx.check(&tok, "view", "cam1");
        if s == 401 {
            break;
        }
        assert!(start.elapsed().as_secs() < 6, "not refused within 6s");
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn unknown_kid_triggers_fetch() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k2"); // k2 not in the set
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    cx.publish_es("k2"); // app now serves k1 only in its set
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let h0 = cx.mock.hits();
    let (s, _) = cx.check(&tok, "view", "cam1"); // check waits for the fetch
    assert_eq!(s, 200);
    assert!(cx.mock.hits() > h0, "unknown kid must fetch");
}

#[test]
fn kid_fetch_rate_limit() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "zzz");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let h0 = cx.mock.hits();
    for _ in 0..8 {
        assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    }
    // burst fits in one second: at most one kid fetch, plus the 5s loop
    assert!(
        cx.mock.hits() - h0 <= 3,
        "hits grew by {}",
        cx.mock.hits() - h0
    );
}

#[test]
fn redirect_not_followed() {
    // the key server always answers 302: never a good set -> 503
    let cx = Ctx::start_pre("iss", "aud", |m| m.set(302, "{}"));
    let tok = cx.token_es(&cx.payload(&[]), "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 503);
}

#[test]
fn jwks_too_large_or_invalid() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    // a failed fetch keeps the last good set: checks keep answering
    let big = json!({"keys": [], "pad": "x".repeat(300_000)}).to_string();
    cx.mock.set_jwks(big);
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    cx.mock.set_jwks("this is not json");
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
}

#[test]
fn unusable_keys_are_401() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    // key states a different alg
    let mut k = jwk_ec(&keys().ec, "k1");
    k["alg"] = json!("RS256");
    cx.mock.set_jwks(jwks_body(&[k]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    // use is enc
    let mut k = jwk_ec(&keys().ec, "k1");
    k["use"] = json!("enc");
    cx.mock.set_jwks(jwks_body(&[k]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    // EC on the wrong curve
    let mut k = jwk_ec(&keys().ec, "k1");
    k["crv"] = json!("P-384");
    cx.mock.set_jwks(jwks_body(&[k]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    // RSA below 2048 bits
    cx.mock
        .set_jwks(jwks_body(&[jwk_rsa(&keys().rsa1024_n, &keys().rsa1024_e, "k1")]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    // two keys, one kid: unusable
    cx.mock.set_jwks(jwks_body(&[
        jwk_ec(&keys().ec, "k1"),
        jwk_ec(&keys().ec2, "k1"),
    ]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 401);
    // a broken key does not stop the others
    cx.mock.set_jwks(jwks_body(&[
        json!({"kty": "RSA"}),
        json!({"kty": "EC", "crv": "P-999", "x": "AA", "y": "AA"}),
        jwk_ec(&keys().ec, "k1"),
    ]));
    cx.refresh();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
}

#[test]
fn slow_key_server_does_not_hold_up_known_kid() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    cx.mock.set_delay(4000);
    let start = Instant::now();
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    assert!(start.elapsed().as_millis() < 1500);
}

#[test]
fn no_good_fetch_for_20s_is_503() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    cx.mock.set(500, "{}");
    let start = Instant::now();
    // last good is fresh: keeps answering 200
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
    // then goes 503 once 20 seconds without a good fetch have passed
    loop {
        let (s, _) = cx.check(&tok, "view", "cam1");
        if s == 503 {
            break;
        }
        assert!(start.elapsed().as_secs() < 21, "took too long to go 503");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // a good fetch brings it back
    cx.mock.set_jwks(jwks_body(&[jwk_ec(&keys().ec, "k1")]));
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert_eq!(cx.check(&tok, "view", "cam1").0, 200);
}

// ---------- throughput ----------

#[test]
fn es256_throughput_300_rps() {
    let cx = ctx_es("k1");
    let tok = valid_token(&cx, "k1");
    let url = format!("http://127.0.0.1:{}/check", cx.port);
    let body = json!({"token": tok, "action": "view", "camera": "cam1"}).to_string();
    let ok = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut threads = Vec::new();
    for _ in 0..16 {
        let url = url.clone();
        let body = body.clone();
        let ok = ok.clone();
        threads.push(std::thread::spawn(move || {
            let agent = ureq::Agent::new();
            let stop = Instant::now() + std::time::Duration::from_secs(3);
            while Instant::now() < stop {
                if let Ok(r) = agent.post(&url).send_string(&body) {
                    if r.status() == 200 {
                        ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    let rate = ok.load(std::sync::atomic::Ordering::Relaxed) / 3;
    assert!(rate >= 300, "only {} checks per second", rate);
}
