use crate::appdb::{db, load_ctx, Ctx, State, ADV_LOCK};
use crate::cursor;
use crate::error::{App, R};
use crate::validate::{
    valid_grant_camera, valid_labels, valid_name, valid_note, DelGrantBody, EventBody, GrantBody,
    Kind, Level, PatchBody, Role, RoleBody,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

// ---------- shared helpers ----------

async fn ctx_of(st: &State, headers: &HeaderMap) -> R<Ctx> {
    let id = match headers.get("x-user").and_then(|v| v.to_str().ok()) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return Err(App::Http(StatusCode::UNAUTHORIZED)),
    };
    load_ctx(&st.pool, &id, &st.admin).await
}

fn require_admin(c: &Ctx) -> R<()> {
    if c.role == Role::Admin {
        Ok(())
    } else {
        Err(App::Http(StatusCode::FORBIDDEN))
    }
}

fn parse_body<T: serde::de::DeserializeOwned>(bytes: Bytes) -> R<T> {
    serde_json::from_slice(&bytes).map_err(|_| App::Http(StatusCode::BAD_REQUEST))
}

fn ok_empty() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({})))
}

const EVENT_COLS: &str = "SELECT camera, at, kind, labels, note, version FROM events WHERE id = $1";

fn ev_json(id: &str, r: &tokio_postgres::Row) -> Value {
    json!({
        "id": id,
        "camera": r.get::<_, String>(0),
        "at": r.get::<_, i64>(1),
        "kind": r.get::<_, String>(2),
        "labels": r.get::<_, Vec<String>>(3),
        "note": r.get::<_, String>(4),
        "version": r.get::<_, i64>(5),
    })
}

// ---------- 404 / 405 ----------

pub async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({}))).into_response()
}

pub async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, Json(json!({}))).into_response()
}

// ---------- /me ----------

pub async fn me(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    let uid = c.id.clone();
    let role = c.role.as_str().to_string();
    let grants = db(&st.pool, move |cli| {
        Box::pin(async move {
            let rows = cli
                .query(
                    "SELECT camera, level FROM grants WHERE \"user\" = $1 ORDER BY camera",
                    &[&uid],
                )
                .await?;
            Ok(rows
                .iter()
                .map(|r| json!({ "camera": r.get::<_, String>(0), "level": r.get::<_, String>(1) }))
                .collect::<Vec<_>>())
        })
    })
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "user": c.id, "role": role, "grants": grants })),
    ))
}

// ---------- /users/:id ----------

pub async fn put_user(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    require_admin(&c)?;
    if !valid_name(&id) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    let body: RoleBody = parse_body(bytes)?;
    let newrole = body.role.as_str();
    db(&st.pool, move |cli| {
        Box::pin(async move {
            let tx = cli.transaction().await?;
            let rows = tx
                .query("SELECT role FROM users WHERE id = $1 FOR UPDATE", &[&id])
                .await?;
            match rows.first() {
                Some(r) => {
                    let old: String = r.get(0);
                    if old == "admin" && newrole != "admin" {
                        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&ADV_LOCK])
                            .await?;
                        let n: i64 = tx
                            .query_one("SELECT count(*) FROM users WHERE role = 'admin'", &[])
                            .await?
                            .get(0);
                        if n <= 1 {
                            tx.rollback().await?;
                            return Err(App::Http(StatusCode::CONFLICT));
                        }
                    }
                    if newrole == "device"
                        && !tx
                            .query(
                                "SELECT 1 FROM grants WHERE \"user\" = $1 AND level = 'manage' LIMIT 1",
                                &[&id],
                            )
                            .await?
                            .is_empty()
                    {
                        tx.rollback().await?;
                        return Err(App::Http(StatusCode::CONFLICT));
                    }
                    tx.execute("UPDATE users SET role = $1 WHERE id = $2", &[&newrole, &id])
                        .await?;
                }
                None => {
                    tx.execute("INSERT INTO users (id, role) VALUES ($1, $2)", &[&id, &newrole])
                        .await?;
                }
            }
            tx.commit().await?;
            Ok(ok_empty())
        })
    })
    .await
}

pub async fn del_user(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    require_admin(&c)?;
    if !valid_name(&id) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    db(&st.pool, move |cli| {
        Box::pin(async move {
            let tx = cli.transaction().await?;
            let rows = tx
                .query("SELECT role FROM users WHERE id = $1 FOR UPDATE", &[&id])
                .await?;
            let Some(r) = rows.first() else {
                tx.rollback().await?;
                return Err(App::Http(StatusCode::NOT_FOUND));
            };
            let role: String = r.get(0);
            if role == "admin" {
                tx.execute("SELECT pg_advisory_xact_lock($1)", &[&ADV_LOCK])
                    .await?;
                let n: i64 = tx
                    .query_one("SELECT count(*) FROM users WHERE role = 'admin'", &[])
                    .await?
                    .get(0);
                if n <= 1 {
                    tx.rollback().await?;
                    return Err(App::Http(StatusCode::CONFLICT));
                }
            }
            tx.execute("DELETE FROM users WHERE id = $1", &[&id]).await?;
            tx.commit().await?;
            Ok(ok_empty())
        })
    })
    .await
}

// ---------- /grants ----------

pub async fn put_grant(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    require_admin(&c)?;
    let b: GrantBody = parse_body(bytes)?;
    if !valid_name(&b.user) || !valid_grant_camera(&b.camera) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    let user = b.user.clone();
    let camera = b.camera.clone();
    let level = b.level.as_str();
    let device_manage = b.level == Level::Manage;
    db(&st.pool, move |cli| {
        Box::pin(async move {
            let row = cli
                .query_opt("SELECT role FROM users WHERE id = $1", &[&user])
                .await?;
            let Some(row) = row else {
                return Err(App::Http(StatusCode::BAD_REQUEST));
            };
            let role: String = row.get(0);
            if device_manage && role == "device" {
                return Err(App::Http(StatusCode::UNPROCESSABLE_ENTITY));
            }
            cli.execute(
                "INSERT INTO grants (\"user\", camera, level) VALUES ($1, $2, $3) \
                 ON CONFLICT (\"user\", camera) DO UPDATE SET level = EXCLUDED.level",
                &[&user, &camera, &level],
            )
            .await?;
            Ok(ok_empty())
        })
    })
    .await
}

pub async fn del_grant(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    require_admin(&c)?;
    let b: DelGrantBody = parse_body(bytes)?;
    if !valid_name(&b.user) || !valid_grant_camera(&b.camera) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    let (user, camera) = (b.user.clone(), b.camera.clone());
    db(&st.pool, move |cli| {
        Box::pin(async move {
            let n = cli
                .execute(
                    "DELETE FROM grants WHERE \"user\" = $1 AND camera = $2",
                    &[&user, &camera],
                )
                .await?;
            if n == 0 {
                return Err(App::Http(StatusCode::NOT_FOUND));
            }
            Ok(ok_empty())
        })
    })
    .await
}

// ---------- /events ----------

pub async fn post_event(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    let b: EventBody = parse_body(bytes)?;
    if !valid_name(&b.camera) || b.at < 0 || !valid_labels(&b.labels) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    if !c.can_manage(&b.camera) {
        return Err(App::Http(StatusCode::FORBIDDEN));
    }
    // Idempotency-Key: 1..100 characters
    let key: Option<String> = match headers.get("idempotency-key") {
        None => None,
        Some(v) => {
            let s = v.to_str().map_err(|_| App::Http(StatusCode::BAD_REQUEST))?;
            if s.is_empty() || s.chars().count() > 100 {
                return Err(App::Http(StatusCode::BAD_REQUEST));
            }
            Some(s.to_string())
        }
    };

    let canon = serde_json::to_string(&json!({
        "camera": b.camera, "at": b.at, "kind": b.kind.as_str(), "labels": b.labels,
    }))
    .unwrap();
    let id = Uuid::now_v7().to_string();
    let uid = c.id.clone();
    let (camera, at, kind, labels) = (b.camera.clone(), b.at, b.kind.as_str().to_string(), b.labels.clone());

    if let Some(k) = key {
        db(&st.pool, move |cli| {
            Box::pin(async move {
                let tx = cli.transaction().await?;
                // a key older than 24 h stops guarding
                tx.execute(
                    "DELETE FROM idem WHERE \"user\" = $1 AND key = $2 AND created_at < now() - interval '24 hours'",
                    &[&uid, &k],
                )
                .await?;
                // ON CONFLICT waits for any concurrent insert of the same key
                // to finish, so a burst of the same request yields one event
                let ins = tx
                    .query(
                        "INSERT INTO idem (\"user\", key, body, event_id) VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (\"user\", key) DO NOTHING RETURNING event_id",
                        &[&uid, &k, &canon, &id],
                    )
                    .await?;
                if ins.is_empty() {
                    let row = tx
                        .query_opt(
                            "SELECT body, event_id FROM idem WHERE \"user\" = $1 AND key = $2",
                            &[&uid, &k],
                        )
                        .await?;
                    tx.rollback().await?;
                    let Some(row) = row else {
                        return Err(App::Http(StatusCode::CONFLICT));
                    };
                    let stored: String = row.get(0);
                    let eid: String = row.get(1);
                    if stored != canon {
                        return Err(App::Http(StatusCode::CONFLICT));
                    }
                    let ev = cli.query_opt(EVENT_COLS, &[&eid]).await?;
                    match ev {
                        Some(r) => Ok((StatusCode::CREATED, Json(ev_json(&eid, &r)))),
                        None => Err(App::Http(StatusCode::NOT_FOUND)),
                    }
                } else {
                    tx.execute(
                        "INSERT INTO events (id, camera, at, kind, labels) VALUES ($1, $2, $3, $4, $5)",
                        &[&id, &camera, &at, &kind, &labels],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok((
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id, "camera": camera, "at": at, "kind": kind,
                            "labels": labels, "note": "", "version": 1,
                        })),
                    ))
                }
            })
        })
        .await
    } else {
        db(&st.pool, move |cli| {
            Box::pin(async move {
                cli.execute(
                    "INSERT INTO events (id, camera, at, kind, labels) VALUES ($1, $2, $3, $4, $5)",
                    &[&id, &camera, &at, &kind, &labels],
                )
                .await?;
                Ok((
                    StatusCode::CREATED,
                    Json(json!({
                        "id": id, "camera": camera, "at": at, "kind": kind,
                        "labels": labels, "note": "", "version": 1,
                    })),
                ))
            })
        })
        .await
    }
}

pub async fn get_event(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    let ev = db(&st.pool, move |cli| {
        Box::pin(async move {
            let r = cli.query_opt(EVENT_COLS, &[&id]).await?;
            match r {
                Some(r) if c.can_view(&r.get::<_, String>(0)) => Ok(Some(ev_json(&id, &r))),
                _ => Ok(None),
            }
        })
    })
    .await?;
    match ev {
        Some(v) => Ok((StatusCode::OK, Json(v))),
        None => Err(App::Http(StatusCode::NOT_FOUND)),
    }
}

pub async fn patch_event(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    // does the event exist and may the caller manage it?
    let id_check = id.clone();
    let cam = db(&st.pool, move |cli| {
        Box::pin(async move {
            let r = cli
                .query_opt("SELECT camera FROM events WHERE id = $1", &[&id_check])
                .await?;
            Ok(r.map(|r| r.get::<_, String>(0)))
        })
    })
    .await?
    .ok_or(App::Http(StatusCode::NOT_FOUND))?;
    if !c.can_manage(&cam) {
        return Err(App::Http(StatusCode::FORBIDDEN));
    }
    let b: PatchBody = parse_body(bytes)?;
    if !valid_note(&b.note) {
        return Err(App::Http(StatusCode::BAD_REQUEST));
    }
    let want = match headers.get("if-match") {
        None => return Err(App::Http(StatusCode::PRECONDITION_REQUIRED)),
        Some(v) => {
            let s = v.to_str().map_err(|_| App::Http(StatusCode::BAD_REQUEST))?;
            s.trim_matches('"')
                .trim()
                .parse::<i64>()
                .map_err(|_| App::Http(StatusCode::BAD_REQUEST))?
        }
    };
    let note = b.note.clone();
    let ev = db(&st.pool, move |cli| {
        Box::pin(async move {
            let r = cli
                .query_opt(
                    "UPDATE events SET note = $2, version = version + 1 \
                     WHERE id = $1 AND version = $3 \
                     RETURNING camera, at, kind, labels, note, version",
                    &[&id, &note, &want],
                )
                .await?;
            Ok(r.map(|r| ev_json(&id, &r)))
        })
    })
    .await?;
    match ev {
        Some(v) => Ok((StatusCode::OK, Json(v))),
        None => Err(App::Http(StatusCode::PRECONDITION_FAILED)),
    }
}

pub async fn del_event(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    let id_check = id.clone();
    let cam = db(&st.pool, move |cli| {
        Box::pin(async move {
            let r = cli
                .query_opt("SELECT camera FROM events WHERE id = $1", &[&id_check])
                .await?;
            Ok(r.map(|r| r.get::<_, String>(0)))
        })
    })
    .await?
    .ok_or(App::Http(StatusCode::NOT_FOUND))?;
    if !c.can_manage(&cam) {
        return Err(App::Http(StatusCode::FORBIDDEN));
    }
    let n = db(&st.pool, move |cli| {
        Box::pin(async move {
            Ok(cli.execute("DELETE FROM events WHERE id = $1", &[&id]).await?)
        })
    })
    .await?;
    if n == 0 {
        return Err(App::Http(StatusCode::NOT_FOUND));
    }
    Ok(ok_empty())
}

pub async fn list_events(
    AxState(st): AxState<Arc<State>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> R<(StatusCode, Json<Value>)> {
    let c = ctx_of(&st, &headers).await?;
    for k in q.keys() {
        if !matches!(
            k.as_str(),
            "camera" | "kind" | "from" | "to" | "limit" | "after"
        ) {
            return Err(App::Http(StatusCode::BAD_REQUEST));
        }
    }
    let bad = App::Http(StatusCode::BAD_REQUEST);
    let camera: Option<String> = match q.get("camera") {
        None => None,
        Some(v) if valid_name(v) => Some(v.clone()),
        Some(_) => return Err(bad),
    };
    let kind: Option<Kind> = match q.get("kind") {
        None => None,
        Some(v) => Some(Kind::parse(v).ok_or(bad)?),
    };
    let from: Option<i64> = match q.get("from") {
        None => None,
        Some(v) => Some(v.parse().map_err(|_| bad)?),
    };
    let to: Option<i64> = match q.get("to") {
        None => None,
        Some(v) => Some(v.parse().map_err(|_| bad)?),
    };
    let limit: i64 = match q.get("limit") {
        None => 50,
        Some(v) => {
            let n: i64 = v.parse().map_err(|_| bad)?;
            if n < 1 || n > 500 {
                return Err(bad);
            }
            n
        }
    };
    let cur: Option<(i64, String)> = match q.get("after") {
        None => None,
        Some(v) => Some(cursor::decode(v).ok_or(bad)?),
    };

    // which cameras may the caller see?
    let all = c.role == Role::Admin || c.view_all;
    let cams: Vec<String> = if all {
        Vec::new()
    } else {
        c.cams.keys().cloned().collect()
    };
    if !all && cams.is_empty() {
        return Ok((StatusCode::OK, Json(json!({ "events": [], "next": null }))));
    }

    let kind_s = kind.map(|k| k.as_str());
    let (cat, cid) = match &cur {
        Some((a, i)) => (Some(*a), Some(i.clone())),
        None => (None, None),
    };
    let fetch = limit + 1;
    let rows = db(&st.pool, move |cli| {
        Box::pin(async move {
            let params: [&(dyn tokio_postgres::types::ToSql + Sync); 9] = [
                &all,
                &cams,
                &camera,
                &kind_s,
                &from,
                &to,
                &cat,
                &cid,
                &fetch,
            ];
            let rs = cli
                .query(
                    "SELECT id, camera, at, kind, labels, note, version FROM events
                     WHERE ($1::boolean OR camera = ANY($2::text[]))
                       AND ($3::text IS NULL OR camera = $3)
                       AND ($4::text IS NULL OR kind = $4)
                       AND ($5::bigint IS NULL OR at >= $5)
                       AND ($6::bigint IS NULL OR at < $6)
                       AND ($7::bigint IS NULL OR at < $7 OR (at = $7 AND id > $8))
                     ORDER BY at DESC, id ASC
                     LIMIT $9",
                    &params,
                )
                .await?;
            Ok(rs
                .iter()
                .map(|r| {
                    json!({
                        "id": r.get::<_, String>(0),
                        "camera": r.get::<_, String>(1),
                        "at": r.get::<_, i64>(2),
                        "kind": r.get::<_, String>(3),
                        "labels": r.get::<_, Vec<String>>(4),
                        "note": r.get::<_, String>(5),
                        "version": r.get::<_, i64>(6),
                    })
                })
                .collect::<Vec<Value>>())
        })
    })
    .await?;

    let has_more = (rows.len() as i64) > limit;
    let mut events = rows;
    let mut next: Value = Value::Null;
    if has_more {
        events.truncate(limit as usize);
        if let Some(last) = events.last() {
            next = json!(cursor::encode(
                last["at"].as_i64().unwrap(),
                last["id"].as_str().unwrap()
            ));
        }
    }
    Ok((StatusCode::OK, Json(json!({ "events": events, "next": next }))))
}
