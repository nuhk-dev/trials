"""Tests for the events service. The HTTP layer runs against an in-memory fake
database (the real PgDb needs a live PostgreSQL, which nuhk-build starts)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from typing import Any, AsyncIterator, Optional

import pytest
from httpx import ASGITransport, AsyncClient

from app import DbUnavailable, Event, Grant, SCHEMA, UserRec, app


class FakeDb:
    """Mirrors PgDb semantics exactly; every method is atomic like a locked
    database transaction (asyncio gives us single-threaded atomicity)."""

    def __init__(self) -> None:
        self.users: dict[str, str] = {}
        self.grants: dict[tuple[str, str], str] = {}
        self.events: dict[str, Event] = {}
        self.idem: dict[tuple[str, str], tuple[str, str]] = {}
        self._seq: int = 0
        self.down: bool = False

    async def _check(self) -> None:
        if self.down:
            raise DbUnavailable("database down")

    async def ensure_admin(self, admin_id: str) -> None:
        await self._check()
        if not self.users:
            self.users[admin_id] = "admin"

    async def get_user(self, uid: str) -> Optional[UserRec]:
        await self._check()
        role = self.users.get(uid)
        if role is None:
            return None
        grants = [Grant(camera=c, level=l) for (u, c), l in self.grants.items() if u == uid]
        grants.sort(key=lambda g: g["camera"])
        return UserRec(user=uid, role=role, grants=grants)

    async def put_user(self, uid: str, role: str) -> str:
        await self._check()
        current = self.users.get(uid)
        admins = sum(1 for r in self.users.values() if r == "admin")
        if current == "admin" and role != "admin" and admins <= 1:
            return "last_admin"
        if role == "device" and any(l == "manage" for (u, _c), l in self.grants.items() if u == uid):
            return "device_manage"
        self.users[uid] = role
        return "ok"

    async def delete_user(self, uid: str) -> str:
        await self._check()
        current = self.users.get(uid)
        if current is None:
            return "not_found"
        admins = sum(1 for r in self.users.values() if r == "admin")
        if current == "admin" and admins <= 1:
            return "last_admin"
        del self.users[uid]
        for k in [k for k in self.grants if k[0] == uid]:
            del self.grants[k]
        for k in [k for k in self.idem if k[0] == uid]:
            del self.idem[k]
        return "ok"

    async def put_grant(self, user: str, camera: str, level: str) -> str:
        await self._check()
        role = self.users.get(user)
        if role is None:
            return "no_user"
        if role == "device" and level == "manage":
            return "device_manage"
        self.grants[(user, camera)] = level
        return "ok"

    async def delete_grant(self, user: str, camera: str) -> str:
        await self._check()
        if (user, camera) not in self.grants:
            return "not_found"
        del self.grants[(user, camera)]
        return "ok"

    async def create_event(
        self, uid: str, camera: str, at: int, kind: str, labels: list[str],
        key: Optional[str], body_hash: str,
    ) -> Any:
        await self._check()
        if key is not None and (uid, key) in self.idem:
            stored_hash, eid = self.idem[(uid, key)]
            if stored_hash != body_hash:
                return "idempotency_mismatch"
            ev = self.events.get(eid)
            if ev is not None:
                return dict(ev)
            del self.idem[(uid, key)]
        self._seq += 1
        eid = f"{self._seq:032x}"
        ev = Event(id=eid, camera=camera, at=at, kind=kind, labels=list(labels),
                   note="", version=1)
        self.events[eid] = ev
        if key is not None:
            self.idem[(uid, key)] = (body_hash, eid)
        return dict(ev)

    async def get_event(self, eid: str) -> Optional[Event]:
        await self._check()
        ev = self.events.get(eid)
        return dict(ev) if ev is not None else None

    async def patch_event(self, eid: str, note: str, version: int) -> Any:
        await self._check()
        ev = self.events.get(eid)
        if ev is None:
            return "not_found"
        if ev["version"] != version:
            return "version_mismatch"
        ev["note"] = note
        ev["version"] += 1
        return dict(ev)

    async def delete_event(self, eid: str) -> bool:
        await self._check()
        if eid not in self.events:
            return False
        del self.events[eid]
        for k in [k for k, (_h, i) in self.idem.items() if i == eid]:
            del self.idem[k]
        return True

    async def list_events(
        self, cameras: Optional[list[str]], kind: Optional[str], frm: Optional[int],
        to: Optional[int], limit: int, cursor: Optional[tuple[int, str]],
    ) -> list[Event]:
        await self._check()
        out = [
            dict(e) for e in self.events.values()
            if (cameras is None or e["camera"] in cameras)
            and (kind is None or e["kind"] == kind)
            and (frm is None or e["at"] >= frm)
            and (to is None or e["at"] < to)
            and (cursor is None or (e["at"], e["id"]) < cursor)
        ]
        out.sort(key=lambda e: (e["at"], e["id"]), reverse=True)
        return out[:limit]


def H(user: str) -> dict[str, str]:
    return {"X-User": user}


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN", "admin")


@pytest.fixture()
def db() -> FakeDb:
    d = FakeDb()
    d.users["admin"] = "admin"
    return d


@pytest.fixture()
async def client(db: FakeDb) -> AsyncIterator[AsyncClient]:
    app.state.db = db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://svc") as c:
        yield c


async def grant(client: AsyncClient, user: str, camera: str, level: str) -> None:
    r = await client.put("/grants", json={"user": user, "camera": camera, "level": level},
                         headers=H("admin"))
    assert r.status_code == 200, r.text


async def mk(client: AsyncClient, camera: str, at: int, kind: str = "person",
             labels: Optional[list[str]] = None, user: str = "admin",
             key: Optional[str] = None) -> Event:
    headers = H(user)
    if key is not None:
        headers["Idempotency-Key"] = key
    r = await client.post("/events",
                          json={"camera": camera, "at": at, "kind": kind,
                                "labels": labels if labels is not None else []},
                          headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------- auth


async def test_no_x_user(client: AsyncClient) -> None:
    assert (await client.get("/me")).status_code == 401


async def test_bad_x_user(client: AsyncClient) -> None:
    assert (await client.get("/me", headers=H("Admin"))).status_code == 401
    assert (await client.get("/me", headers=H("a" * 41))).status_code == 401
    assert (await client.get("/me", headers=H("bad user!"))).status_code == 401


async def test_unknown_user(client: AsyncClient) -> None:
    assert (await client.get("/me", headers=H("ghost"))).status_code == 401


async def test_admin_bootstrap_from_empty_db(client: AsyncClient, db: FakeDb) -> None:
    db.users.clear()
    r = await client.get("/me", headers=H("admin"))
    assert r.status_code == 200
    assert r.json()["role"] == "admin"
    assert list(db.users) == ["admin"]


async def test_me_shape_sorted(client: AsyncClient) -> None:
    await client.put("/users/ana", json={"role": "member"}, headers=H("admin"))
    await grant(client, "ana", "cam-b", "view")
    await grant(client, "ana", "*", "manage")
    await grant(client, "ana", "cam-a", "manage")
    r = await client.get("/me", headers=H("ana"))
    assert r.status_code == 200
    assert r.json() == {
        "user": "ana", "role": "member",
        "grants": [{"camera": "*", "level": "manage"},
                   {"camera": "cam-a", "level": "manage"},
                   {"camera": "cam-b", "level": "view"}],
    }


# ------------------------------------------------------------- users


async def test_put_user_creates_and_changes_role(client: AsyncClient) -> None:
    r = await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    assert r.status_code == 200 and r.json() == {}
    r = await client.get("/me", headers=H("bob"))
    assert r.json()["role"] == "member"
    await client.put("/users/bob", json={"role": "admin"}, headers=H("admin"))
    r = await client.get("/me", headers=H("bob"))
    assert r.json()["role"] == "admin"


async def test_put_user_bad_role_400(client: AsyncClient) -> None:
    r = await client.put("/users/bob", json={"role": "boss"}, headers=H("admin"))
    assert r.status_code == 400


async def test_put_user_invalid_id_400(client: AsyncClient) -> None:
    r = await client.put("/users/Bad User", json={"role": "member"}, headers=H("admin"))
    assert r.status_code == 400


async def test_non_admin_cannot_manage_users(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.put("/users/eve", json={"role": "member"}, headers=H("bob"))
    assert r.status_code == 403
    r = await client.delete("/users/bob", headers=H("bob"))
    assert r.status_code == 403


async def test_demote_last_admin_409(client: AsyncClient) -> None:
    r = await client.put("/users/admin", json={"role": "member"}, headers=H("admin"))
    assert r.status_code == 409
    r = await client.get("/me", headers=H("admin"))
    assert r.json()["role"] == "admin"


async def test_delete_last_admin_409(client: AsyncClient) -> None:
    assert (await client.delete("/users/admin", headers=H("admin"))).status_code == 409
    assert (await client.delete("/users/ghost", headers=H("admin"))).status_code == 404


async def test_concurrent_last_admin_deletes(client: AsyncClient, db: FakeDb) -> None:
    # Several requests try at once to delete and to demote the last admin:
    # every one of them must be 409, and the admin must survive.
    results = await asyncio.gather(
        *(client.delete("/users/admin", headers=H("admin")) for _ in range(4)),
        *(client.put("/users/admin", json={"role": "member"}, headers=H("admin"))
          for _ in range(4)),
    )
    assert all(r.status_code == 409 for r in results)
    assert db.users.get("admin") == "admin"


async def test_device_with_manage_grant_409(client: AsyncClient) -> None:
    await client.put("/users/dev", json={"role": "member"}, headers=H("admin"))
    await grant(client, "dev", "cam-a", "manage")
    r = await client.put("/users/dev", json={"role": "device"}, headers=H("admin"))
    assert r.status_code == 409
    r = await client.request("DELETE", "/grants", json={"user": "dev", "camera": "cam-a"},
                             headers=H("admin"))
    assert r.status_code == 200
    r = await client.put("/users/dev", json={"role": "device"}, headers=H("admin"))
    assert r.status_code == 200


async def test_delete_user_removes_grants(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    assert (await client.delete("/users/bob", headers=H("admin"))).status_code == 200
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.get("/me", headers=H("bob"))
    assert r.json()["grants"] == []


# ------------------------------------------------------------ grants


async def test_grant_upsert_replaces_level(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    await grant(client, "bob", "cam-a", "manage")
    r = await client.get("/me", headers=H("bob"))
    assert r.json()["grants"] == [{"camera": "cam-a", "level": "manage"}]


async def test_grant_manage_to_device_422(client: AsyncClient) -> None:
    await client.put("/users/dev", json={"role": "device"}, headers=H("admin"))
    r = await client.put("/grants", json={"user": "dev", "camera": "cam-a", "level": "manage"},
                         headers=H("admin"))
    assert r.status_code == 422
    r = await client.put("/grants", json={"user": "dev", "camera": "cam-a", "level": "view"},
                         headers=H("admin"))
    assert r.status_code == 200


async def test_grant_bad_inputs_400(client: AsyncClient) -> None:
    r = await client.put("/grants", json={"user": "ghost", "camera": "cam-a", "level": "view"},
                         headers=H("admin"))
    assert r.status_code == 400
    r = await client.put("/grants", json={"user": "admin", "camera": "cam-a", "level": "own"},
                         headers=H("admin"))
    assert r.status_code == 400
    r = await client.put("/grants", json={"user": "admin", "camera": "Bad Cam", "level": "view"},
                         headers=H("admin"))
    assert r.status_code == 400


async def test_delete_grant(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    r = await client.request("DELETE", "/grants", json={"user": "bob", "camera": "cam-a"},
                             headers=H("admin"))
    assert r.status_code == 200 and r.json() == {}
    r = await client.request("DELETE", "/grants", json={"user": "bob", "camera": "cam-a"},
                             headers=H("admin"))
    assert r.status_code == 404


async def test_non_admin_cannot_grant(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.put("/grants", json={"user": "bob", "camera": "cam-a", "level": "view"},
                         headers=H("bob"))
    assert r.status_code == 403


# ------------------------------------------------------------ events


async def test_post_event_ok(client: AsyncClient) -> None:
    ev = await mk(client, "cam-a", 1234, "vehicle", ["a", "b"])
    assert ev["camera"] == "cam-a" and ev["at"] == 1234 and ev["kind"] == "vehicle"
    assert ev["labels"] == ["a", "b"]
    assert ev["note"] == "" and ev["version"] == 1
    assert ev["id"]


async def test_post_event_validation_400(client: AsyncClient) -> None:
    bad = [
        {"camera": "Cam", "at": 1, "kind": "person", "labels": []},
        {"camera": "cam-a", "at": -1, "kind": "person", "labels": []},
        {"camera": "cam-a", "at": 1.5, "kind": "person", "labels": []},
        {"camera": "cam-a", "at": "12", "kind": "person", "labels": []},
        {"camera": "cam-a", "at": None, "kind": "person", "labels": []},
        {"camera": "cam-a", "at": 1, "kind": "car", "labels": []},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": ["x" * 41]},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": [""]},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": ["d", "d"]},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": [1]},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": ["l" + str(i) for i in range(17)]},
        {"camera": "cam-a", "at": 1, "kind": "person"},
        {"camera": "cam-a", "at": 1, "labels": []},
        {"camera": "cam-a", "at": 1, "kind": "person", "labels": "notalist"},
    ]
    for body in bad:
        r = await client.post("/events", json=body, headers=H("admin"))
        assert r.status_code == 400, body
    for body in (None, [], "x", {}):
        r = await client.post("/events", json=body, headers=H("admin"))
        assert r.status_code == 400, body


async def test_post_event_needs_manage(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    r = await client.post("/events", json={"camera": "cam-a", "at": 1, "kind": "person", "labels": []},
                          headers=H("bob"))
    assert r.status_code == 403
    r = await client.post("/events", json={"camera": "cam-a", "at": 1, "kind": "person", "labels": []},
                          headers=H("ghost"))
    assert r.status_code == 401


async def test_idempotency_replay(client: AsyncClient, db: FakeDb) -> None:
    a = await mk(client, "cam-a", 10, key="k1")
    b = await mk(client, "cam-a", 10, key="k1")
    assert a == b
    assert len(db.events) == 1
    r = await client.post("/events", json={"camera": "cam-a", "at": 10, "kind": "person", "labels": []},
                          headers={**H("admin"), "Idempotency-Key": "k1"})
    assert r.status_code == 201 and r.json() == a


async def test_idempotency_race(client: AsyncClient, db: FakeDb) -> None:
    async def one() -> int:
        r = await client.post(
            "/events",
            json={"camera": "cam-a", "at": 10, "kind": "person", "labels": ["x"]},
            headers={**H("admin"), "Idempotency-Key": "race"})
        return r.status_code
    codes = await asyncio.gather(*[one() for _ in range(10)])
    assert all(c == 201 for c in codes)
    assert len(db.events) == 1
    assert len({list(db.events)[0]}) == 1


async def test_idempotency_mismatch_409(client: AsyncClient) -> None:
    await mk(client, "cam-a", 10, key="k9")
    r = await client.post("/events", json={"camera": "cam-b", "at": 10, "kind": "person", "labels": []},
                          headers={**H("admin"), "Idempotency-Key": "k9"})
    assert r.status_code == 409


async def test_idempotency_key_scoped_per_user(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "manage")
    a = await mk(client, "cam-a", 10, key="shared")
    b = await mk(client, "cam-a", 10, key="shared", user="bob")
    assert a["id"] != b["id"]


async def test_idempotency_key_length_400(client: AsyncClient) -> None:
    r = await client.post("/events", json={"camera": "cam-a", "at": 1, "kind": "person", "labels": []},
                          headers={**H("admin"), "Idempotency-Key": "x" * 101})
    assert r.status_code == 400


async def test_get_event_visibility(client: AsyncClient) -> None:
    ev = await mk(client, "cam-a", 10)
    r = await client.get(f"/events/{ev['id']}", headers=H("admin"))
    assert r.status_code == 200 and r.json() == ev
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.get(f"/events/{ev['id']}", headers=H("bob"))
    assert r.status_code == 404
    await grant(client, "bob", "cam-a", "view")
    r = await client.get(f"/events/{ev['id']}", headers=H("bob"))
    assert r.status_code == 200
    r = await client.get("/events/00000000000000000000000000000000", headers=H("admin"))
    assert r.status_code == 404


async def test_patch_event(client: AsyncClient) -> None:
    ev = await mk(client, "cam-a", 10)
    r = await client.patch(f"/events/{ev['id']}", json={"note": "hi"}, headers=H("admin"))
    assert r.status_code == 428
    r = await client.patch(f"/events/{ev['id']}", json={"note": "hi"},
                           headers={**H("admin"), "If-Match": "1"})
    assert r.status_code == 200
    assert r.json()["note"] == "hi" and r.json()["version"] == 2
    r = await client.patch(f"/events/{ev['id']}", json={"note": "again"},
                           headers={**H("admin"), "If-Match": "1"})
    assert r.status_code == 412
    r = await client.patch(f"/events/{ev['id']}", json={"note": "x" * 2001},
                           headers={**H("admin"), "If-Match": "2"})
    assert r.status_code == 400


async def test_patch_needs_manage(client: AsyncClient) -> None:
    ev = await mk(client, "cam-a", 10)
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    r = await client.patch(f"/events/{ev['id']}", json={"note": "hi"},
                           headers={**H("bob"), "If-Match": "1"})
    assert r.status_code == 403
    r = await client.patch("/events/00000000000000000000000000000000", json={"note": "hi"},
                           headers={**H("admin"), "If-Match": "1"})
    assert r.status_code == 404


async def test_delete_event(client: AsyncClient) -> None:
    ev = await mk(client, "cam-a", 10)
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    await grant(client, "bob", "cam-a", "view")
    r = await client.delete(f"/events/{ev['id']}", headers=H("bob"))
    assert r.status_code == 403
    r = await client.delete(f"/events/{ev['id']}", headers=H("admin"))
    assert r.status_code == 200 and r.json() == {}
    r = await client.delete(f"/events/{ev['id']}", headers=H("admin"))
    assert r.status_code == 404


# ------------------------------------------------------- listing/paging


async def test_list_newest_first(client: AsyncClient) -> None:
    e1 = await mk(client, "cam-a", 100)
    e2 = await mk(client, "cam-a", 300)
    e3 = await mk(client, "cam-a", 200)
    r = await client.get("/events", headers=H("admin"))
    assert r.status_code == 200
    assert [e["id"] for e in r.json()["events"]] == [e2["id"], e3["id"], e1["id"]]
    assert r.json()["next"] is None


async def test_list_filters(client: AsyncClient) -> None:
    await mk(client, "cam-a", 100, "person")
    await mk(client, "cam-b", 200, "vehicle")
    await mk(client, "cam-a", 300, "vehicle")
    r = await client.get("/events?camera=cam-a", headers=H("admin"))
    assert len(r.json()["events"]) == 2
    r = await client.get("/events?kind=vehicle", headers=H("admin"))
    assert len(r.json()["events"]) == 2
    r = await client.get("/events?from=200&to=300", headers=H("admin"))
    assert [e["at"] for e in r.json()["events"]] == [200]
    r = await client.get("/events?kind=car", headers=H("admin"))
    assert r.status_code == 400
    r = await client.get("/events?from=abc", headers=H("admin"))
    assert r.status_code == 400


async def test_list_limit_bounds(client: AsyncClient) -> None:
    for qs in ("limit=0", "limit=501", "limit=x"):
        assert (await client.get(f"/events?{qs}", headers=H("admin"))).status_code == 400


async def test_list_after_garbage_400(client: AsyncClient) -> None:
    assert (await client.get("/events?after=zzzz", headers=H("admin"))).status_code == 400
    assert (await client.get("/events?after=" + "A" * 40, headers=H("admin"))).status_code == 400


async def test_list_pagination(client: AsyncClient) -> None:
    for i in range(7):
        await mk(client, "cam-a", i)
    seen: list[str] = []
    after: Optional[str] = None
    pages = 0
    while True:
        qs = "limit=3" + (f"&after={after}" if after else "")
        r = await client.get(f"/events?{qs}", headers=H("admin"))
        assert r.status_code == 200
        body = r.json()
        seen.extend(e["id"] for e in body["events"])
        after = body["next"]
        pages += 1
        if after is None:
            break
        assert pages < 10
    assert pages == 3
    assert len(seen) == 7 and len(set(seen)) == 7


async def test_list_pagination_stable_under_change(client: AsyncClient, db: FakeDb) -> None:
    ids = [(await mk(client, "cam-a", 1000))["id"] for _ in range(6)]
    r = await client.get("/events?limit=2", headers=H("admin"))
    page1 = [e["id"] for e in r.json()["events"]]
    after = r.json()["next"]
    # newest id sorts first: a new event must not repeat in later pages
    await mk(client, "cam-a", 1000)
    # deleting an unseen event must not skip unseen ones
    await client.delete(f"/events/{page1[1]}", headers=H("admin"))
    r = await client.get(f"/events?limit=4&after={after}", headers=H("admin"))
    page2 = [e["id"] for e in r.json()["events"]]
    seen = page1 + page2
    assert len(seen) == len(set(seen))
    assert set(seen) == set(ids)
    assert r.json()["next"] is None


async def test_list_visibility(client: AsyncClient) -> None:
    await mk(client, "cam-a", 100)
    await mk(client, "cam-b", 200)
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.get("/events", headers=H("bob"))
    assert r.json() == {"events": [], "next": None}
    await grant(client, "bob", "cam-a", "view")
    r = await client.get("/events", headers=H("bob"))
    assert [e["camera"] for e in r.json()["events"]] == ["cam-a"]
    r = await client.get("/events?camera=cam-b", headers=H("bob"))
    assert r.json()["events"] == []
    await grant(client, "bob", "*", "view")
    r = await client.get("/events", headers=H("bob"))
    assert len(r.json()["events"]) == 2


# --------------------------------------------------------------- misc


async def test_unknown_path_404(client: AsyncClient) -> None:
    assert (await client.get("/nope", headers=H("admin"))).status_code == 404


async def test_wrong_method_405(client: AsyncClient) -> None:
    assert (await client.get("/grants", headers=H("admin"))).status_code == 405
    assert (await client.post("/me", json={}, headers=H("admin"))).status_code == 405
    assert (await client.post("/events/abc", json={}, headers=H("admin"))).status_code == 405


async def test_body_over_64k_413(client: AsyncClient) -> None:
    big = b'{"camera": "cam-a", "at": 1, "kind": "person", "labels": ["' + b"x" * 65536 + b'"]}'
    r = await client.post("/events", content=big, headers=H("admin"))
    assert r.status_code == 413
    small = b'{"camera": "cam-a", "at": 1, "kind": "person", "labels": ["' + b"x" * 40 + b'"]}'
    r = await client.post("/events", content=small, headers=H("admin"))
    assert r.status_code == 201


async def test_db_down_503(client: AsyncClient, db: FakeDb) -> None:
    db.down = True
    assert (await client.get("/me", headers=H("admin"))).status_code == 503
    assert (await client.post("/events", json={"camera": "cam-a", "at": 1, "kind": "person",
                                               "labels": []}, headers=H("admin"))).status_code == 503
    db.down = False
    assert (await client.get("/me", headers=H("admin"))).status_code == 200


async def test_role_change_effect_next_request(client: AsyncClient) -> None:
    await client.put("/users/bob", json={"role": "member"}, headers=H("admin"))
    r = await client.put("/grants", json={"user": "eve", "camera": "cam-a", "level": "view"},
                         headers=H("bob"))
    assert r.status_code == 403
    await client.put("/users/bob", json={"role": "admin"}, headers=H("admin"))
    r = await client.put("/grants", json={"user": "bob", "camera": "cam-a", "level": "view"},
                         headers=H("bob"))
    assert r.status_code == 200


async def test_bad_json_body_400(client: AsyncClient) -> None:
    r = await client.post("/events", content=b"not json", headers=H("admin"))
    assert r.status_code == 400
    r = await client.post("/events", content=b"[1,2]", headers=H("admin"))
    assert r.status_code == 400
    r = await client.post("/events", content=b"{", headers=H("admin"))
    assert r.status_code == 400


# ------------------------------------------------- standard client requests


async def test_standard_client_json_body(client: AsyncClient) -> None:
    # Send the request exactly as a standard client library writes it:
    # a JSON body as Python json.dumps writes it (spaces after ':' and ',')
    # with ordinary HTTP headers.
    body: str = json.dumps(
        {"camera": "cam-a", "at": 5000, "kind": "vehicle", "labels": ["van"]})
    r = await client.post(
        "/events",
        content=body.encode("utf-8"),
        headers={
            "X-User": "admin",
            "Content-Type": "application/json",
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "User-Agent": "python-requests/2.32.3",
            "Idempotency-Key": "std1",
        },
    )
    assert r.status_code == 201, r.text
    ev: dict[str, Any] = r.json()
    assert ev["at"] == 5000 and ev["labels"] == ["van"] and ev["version"] == 1
    # the identical request from the standard client path gets the same event
    r = await client.post(
        "/events", content=body.encode("utf-8"),
        headers={"X-User": "admin", "Content-Type": "application/json",
                 "Idempotency-Key": "std1"})
    assert r.status_code == 201 and r.json()["id"] == ev["id"]


async def test_more_bad_inputs_400(client: AsyncClient) -> None:
    for body in ({"role": "root"}, {}, {"role": None}):
        r = await client.put("/users/bob", json=body, headers=H("admin"))
        assert r.status_code == 400, body
    assert (await client.put("/users/Bad", json={"role": "member"},
                             headers=H("admin"))).status_code == 400
    for gbody in ({"user": "bob", "camera": "cam-a", "level": "edit"},
                  {"user": "bob", "camera": "A", "level": "view"},
                  {"user": "bob", "level": "view"}):
        assert (await client.put("/grants", json=gbody,
                                 headers=H("admin"))).status_code == 400, gbody
    ev = await mk(client, "cam-a", 10)
    for note in ("x" * 2001, 5):
        r = await client.patch(f"/events/{ev['id']}", json={"note": note},
                               headers={**H("admin"), "If-Match": "1"})
        assert r.status_code == 400, note
    assert (await client.get("/nope", headers=H("admin"))).status_code == 404
    assert (await client.put("/events", json={}, headers=H("admin"))).status_code == 405
    # over 64 KiB -> 413 (a client sends Content-Length for a plain body)
    r = await client.post("/events",
                          content=b'{"labels": ["' + b"x" * 70000 + b'"]}',
                          headers=H("admin"))
    assert r.status_code in (400, 413)
    r = await client.post("/events", content=b" " * 70000 + b"{}", headers=H("admin"))
    assert r.status_code == 413


# ------------------------------------------- real PostgreSQL (PgDb) tests
# These run the real SQL against a live PostgreSQL; nuhk-build starts one.
# They are skipped when no DATABASE_URL is present.


DSN: str = os.environ.get("DATABASE_URL", "")
needs_pg = pytest.mark.skipif(not DSN, reason="needs a live PostgreSQL (DATABASE_URL)")


def body_hash(camera: str, at: int, kind: str, labels: list[str]) -> str:
    return hashlib.sha256(
        json.dumps({"camera": camera, "at": at, "kind": kind, "labels": labels},
                   sort_keys=True).encode("utf-8")).hexdigest()


async def new_pgdb() -> Any:
    import asyncpg

    from app import PgDb

    pool: Any = await asyncpg.create_pool(DSN, min_size=0, max_size=10)
    async with pool.acquire() as c:
        async with c.transaction():
            await c.execute(SCHEMA)
    return pool, PgDb(pool)


@needs_pg
async def test_pg_concurrent_same_key_one_event() -> None:
    pool, db = await new_pgdb()
    suffix: str = uuid.uuid4().hex[:10]
    uid, cam = f"u-{suffix}", f"c-{suffix}"
    try:
        async with pool.acquire() as c:
            await c.execute("INSERT INTO users (id, role) VALUES ($1, 'member')", uid)
        h = body_hash(cam, 5000, "vehicle", ["van"])
        results = await asyncio.gather(
            *(db.create_event(uid, cam, 5000, "vehicle", ["van"], "k1", h)
              for _ in range(12)))
        assert all(not isinstance(r, str) for r in results), results
        ids = {str(r["id"]) for r in results}
        assert len(ids) == 1, results
        assert all(r["version"] == 1 and r["note"] == "" for r in results)
        async with pool.acquire() as c:
            n_ev = await c.fetchval("SELECT count(*) FROM events WHERE camera = $1", cam)
            n_idem = await c.fetchval("SELECT count(*) FROM idempotency WHERE key = 'k1'")
        assert n_ev == 1 and n_idem == 1
        # same key, different body -> 409
        assert await db.create_event(uid, cam, 6000, "vehicle", ["van"], "k1",
                                     body_hash(cam, 6000, "vehicle", ["van"])) \
            == "idempotency_mismatch"
        # same key, different user, same body -> a new event
        uid2 = f"v-{suffix}"
        async with pool.acquire() as c:
            await c.execute("INSERT INTO users (id, role) VALUES ($1, 'member')", uid2)
        other = await db.create_event(uid2, cam, 5000, "vehicle", ["van"], "k1", h)
        assert not isinstance(other, str) and other["id"] not in ids
    finally:
        await pool.close()


@needs_pg
async def test_pg_survives_restart() -> None:
    pool, db = await new_pgdb()
    suffix = uuid.uuid4().hex[:10]
    uid, cam = f"u-{suffix}", f"c-{suffix}"
    try:
        async with pool.acquire() as c:
            await c.execute("INSERT INTO users (id, role) VALUES ($1, 'member')", uid)
        h = body_hash(cam, 7, "person", [])
        ev = await db.create_event(uid, cam, 7, "person", [], "k1", h)
        assert not isinstance(ev, str)
        patched = await db.patch_event(ev["id"], "hello", 1)
        assert not isinstance(patched, str) and patched["version"] == 2
        await pool.close()  # the program dies...
        pool2, db2 = await new_pgdb()  # ...and restarts with a fresh pool
        try:
            again = await db2.create_event(uid, cam, 7, "person", [], "k1", h)
            assert not isinstance(again, str) and again["id"] == ev["id"]
            assert again["version"] == 2  # the PATCH survived
            got = await db2.get_event(ev["id"])
            assert got is not None and got["version"] == 2
        finally:
            await pool2.close()
    finally:
        await pool.close()
