"""End-to-end tests through the ASGI app. Skipped unless DATABASE_URL
points at a reachable PostgreSQL."""
from __future__ import annotations

import asyncio
import os
from typing import Any, Coroutine

import asyncpg
import httpx
import pytest

DSN: str = os.environ.get("DATABASE_URL", "")


def _db_available() -> bool:
    if not DSN:
        return False

    async def _ok() -> bool:
        try:
            conn = await asyncpg.connect(DSN, timeout=2)
            await conn.close()
            return True
        except Exception:
            return False

    return asyncio.run(_ok())


pytestmark = pytest.mark.skipif(not _db_available(), reason="DATABASE_URL not reachable")

import app as A  # noqa: E402


def _run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(coro)


def _client(user: str | None = None) -> httpx.AsyncClient:
    headers = {"X-User": user} if user is not None else {}
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=A.app), base_url="http://svc", headers=headers)


def setup_function() -> None:
    async def _reset() -> None:
        await A.ensure_schema()
        conn = await asyncpg.connect(DSN, timeout=5)
        await conn.execute("TRUNCATE idempotency, events, grants, users")
        await conn.close()
        await A.ensure_admin()

    _run(_reset())


def _mk(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"camera": "gate", "at": 1700000000000, "kind": "person", "labels": ["a"]}
    body.update(over)
    return body


class TestAuth:
    def test_missing_and_unknown_user(self) -> None:
        async def t() -> None:
            async with _client() as c:
                assert (await c.get("/me")).status_code == 401
            async with _client("nobody") as c:
                assert (await c.get("/me")).status_code == 401
            async with _client("BAD USER!") as c:
                assert (await c.get("/me")).status_code == 401
        _run(t())

    def test_admin_me(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                r = await c.get("/me")
                assert r.status_code == 200
                assert r.json() == {"user": "admin", "role": "admin", "grants": []}
        _run(t())


class TestEvents:
    def test_crud(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                r = await c.post("/events", json=_mk())
                assert r.status_code == 201
                ev = r.json()
                assert ev["note"] == "" and ev["version"] == 1 and ev["labels"] == ["a"]
                eid = ev["id"]
                assert (await c.get(f"/events/{eid}")).status_code == 200
                r = await c.patch(f"/events/{eid}", json={"note": "hi"}, headers={"If-Match": "1"})
                assert r.status_code == 200 and r.json()["note"] == "hi" and r.json()["version"] == 2
                assert (await c.patch(f"/events/{eid}", json={"note": "x"}, headers={"If-Match": "1"})).status_code == 412
                assert (await c.patch(f"/events/{eid}", json={"note": "x"})).status_code == 428
                assert (await c.delete(f"/events/{eid}")).status_code == 200
                assert (await c.get(f"/events/{eid}")).status_code == 404
                assert (await c.delete(f"/events/{eid}")).status_code == 404
        _run(t())

    def test_validation(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                for bad in (_mk(kind="ghost"), _mk(at=-5), _mk(camera="GATE"), _mk(labels=["a"] * 17)):
                    assert (await c.post("/events", json=bad)).status_code == 400
                assert (await c.post("/events", content="{not json")).status_code == 400
                assert (await c.post("/events", content=b"x" * (64 * 1024 + 1),
                                     headers={"content-type": "application/json"})).status_code == 413
        _run(t())

    def test_member_perms(self) -> None:
        async def t() -> None:
            async with _client("admin") as admin, _client("bob") as bob:
                assert (await admin.put("/users/bob", json={"role": "member"})).status_code == 200
                ev = (await admin.post("/events", json=_mk())).json()
                assert (await bob.post("/events", json=_mk(camera="gate"))).status_code == 403
                assert (await bob.get(f"/events/{ev['id']}")).status_code == 404  # hidden
                assert (await admin.put("/grants", json={"user": "bob", "camera": "gate", "level": "view"})).status_code == 200
                assert (await bob.get(f"/events/{ev['id']}")).status_code == 200
                assert (await bob.patch(f"/events/{ev['id']}", json={"note": "n"}, headers={"If-Match": "1"})).status_code == 403
                # manage replaces view
                await admin.put("/grants", json={"user": "bob", "camera": "gate", "level": "manage"})
                r = await bob.patch(f"/events/{ev['id']}", json={"note": "n"}, headers={"If-Match": "1"})
                assert r.status_code == 200
                # revoking applies to the next request
                await admin.request("DELETE", "/grants", json={"user": "bob", "camera": "gate"})
                assert (await bob.get(f"/events/{ev['id']}")).status_code == 404
                # star grant
                await admin.put("/grants", json={"user": "bob", "camera": "*", "level": "view"})
                assert (await bob.get(f"/events/{ev['id']}")).status_code == 200
                me = (await bob.get("/me")).json()
                assert me["grants"] == [{"camera": "*", "level": "view"}]
        _run(t())

    def test_device_rules(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                await c.put("/users/cam1", json={"role": "device"})
                assert (await c.put("/grants", json={"user": "cam1", "camera": "gate", "level": "manage"})).status_code == 422
                assert (await c.put("/grants", json={"user": "cam1", "camera": "gate", "level": "view"})).status_code == 200
                # a manage grant cannot coexist with device role
                await c.put("/users/bob", json={"role": "member"})
                await c.put("/grants", json={"user": "bob", "camera": "gate", "level": "manage"})
                assert (await c.put("/users/bob", json={"role": "device"})).status_code == 409
                await c.request("DELETE", "/grants", json={"user": "bob", "camera": "gate"})
                assert (await c.put("/users/bob", json={"role": "device"})).status_code == 200
        _run(t())


class TestIdempotency:
    def test_replay_and_conflict(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                h = {"Idempotency-Key": "k1"}
                r1 = await c.post("/events", json=_mk(), headers=h)
                r2 = await c.post("/events", json=_mk(), headers=h)
                assert r1.status_code == 201 and r2.status_code == 201
                assert r1.json() == r2.json()
                listing = (await c.get("/events")).json()["events"]
                assert len(listing) == 1
                assert (await c.post("/events", json=_mk(at=5), headers=h)).status_code == 409
                # other user can reuse the key
                await c.put("/users/bob", json={"role": "admin"})
                async with _client("bob") as b:
                    r3 = await b.post("/events", json=_mk(), headers=h)
                    assert r3.status_code == 201 and r3.json()["id"] != r1.json()["id"]
        _run(t())

    def test_concurrent_same_key(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                rs = await asyncio.gather(*[
                    c.post("/events", json=_mk(), headers={"Idempotency-Key": "race"}) for _ in range(5)
                ])
                assert all(r.status_code == 201 for r in rs)
                ids = {r.json()["id"] for r in rs}
                assert len(ids) == 1
                assert len((await c.get("/events")).json()["events"]) == 1
        _run(t())


class TestList:
    def test_ordering_paging_and_filters(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                for i in range(5):
                    await c.post("/events", json=_mk(at=1000 + i, kind="person" if i % 2 else "vehicle"))
                page = (await c.get("/events", params={"limit": 2})).json()
                ats = [e["at"] for e in page["events"]]
                assert ats == [1004, 1003]
                seen = list(ats)
                nxt = page["next"]
                while nxt:
                    page = (await c.get("/events", params={"limit": 2, "after": nxt})).json()
                    seen += [e["at"] for e in page["events"]]
                    nxt = page["next"]
                assert seen == [1004, 1003, 1002, 1001, 1000]
                assert (await c.get("/events", params={"kind": "person"})).json()["events"][0]["at"] == 1003
                r = (await c.get("/events", params={"camera": "gate", "from": "1001", "to": "1004"})).json()
                assert [e["at"] for e in r["events"]] == [1003, 1002, 1001] and r["next"] is None
                # delete during paging: no skip of survivors
                first = (await c.get("/events", params={"limit": 2})).json()
                await c.delete(f"/events/{first['events'][1]['id']}")
                second = (await c.get("/events", params={"limit": 2, "after": first["next"]})).json()
                assert [e["at"] for e in second["events"]] == [1003, 1002]
                assert (await c.get("/events", params={"after": "junk!"})).status_code == 400
                assert (await c.get("/events", params={"limit": "0"})).status_code == 400
                assert (await c.get("/events", params={"limit": "501"})).status_code == 400
                assert (await c.get("/events", params={"kind": "ghost"})).status_code == 400
        _run(t())


class TestVisibility:
    """A member's listing is restricted by grants; a camera filter outside
    the grant set yields an empty page (200), never 403."""

    def test_listing_restricted_to_grants(self) -> None:
        async def t() -> None:
            async with _client("admin") as admin, _client("m") as m:
                assert (await admin.put("/users/m", json={"role": "member"})).status_code == 200
                ev_a = (await admin.post("/events", json=_mk(camera="a"))).json()
                ev_b = (await admin.post("/events", json=_mk(camera="b"))).json()
                assert (await admin.put("/grants", json={"user": "m", "camera": "a", "level": "view"})).status_code == 200
                r = await m.get("/events", params={"limit": 500})
                assert r.status_code == 200
                assert [e["id"] for e in r.json()["events"]] == [ev_a["id"]]
                assert (await m.get(f"/events/{ev_a['id']}")).status_code == 200
                assert (await m.get(f"/events/{ev_b['id']}")).status_code == 404
                assert (await m.get("/events/999999999")).status_code == 404
                # the filter for a camera with no grant is an empty 200 page
                r = await m.get("/events", params={"camera": "b", "limit": 500})
                assert r.status_code == 200 and r.json() == {"events": [], "next": None}
                # view does not let you write
                assert (await m.post("/events", json=_mk(camera="a"))).status_code == 403
                assert (await m.patch(f"/events/{ev_a['id']}", json={"note": "n"},
                                      headers={"If-Match": "1"})).status_code == 403
                assert (await m.delete(f"/events/{ev_a['id']}")).status_code == 403
                assert (await admin.get(f"/events/{ev_a['id']}")).json()["version"] == 1
                # members never touch users or grants
                assert (await m.put("/users/x", json={"role": "member"})).status_code == 403
                assert (await m.put("/grants", json={"user": "m", "camera": "a", "level": "manage"})).status_code == 403
                assert (await m.request("DELETE", "/users/m")).status_code == 403
        _run(t())

    def test_no_grants_sees_empty_listing(self) -> None:
        async def t() -> None:
            async with _client("admin") as admin, _client("m") as m:
                await admin.put("/users/m", json={"role": "member"})
                await admin.post("/events", json=_mk())
                r = await m.get("/events")
                assert r.status_code == 200 and r.json() == {"events": [], "next": None}
        _run(t())


class TestUsersAndAdmin:
    def test_last_admin(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                assert (await c.put("/users/admin", json={"role": "member"})).status_code == 409
                assert (await c.delete("/users/admin")).status_code == 409
                await c.put("/users/ada", json={"role": "admin"})
                assert (await c.delete("/users/admin")).status_code == 200
                assert (await c.delete("/users/ghost")).status_code == 404
        _run(t())

    def test_concurrent_last_admin_delete(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                rs = await asyncio.gather(*[c.delete("/users/admin") for _ in range(4)])
                assert all(r.status_code == 409 for r in rs)
                assert (await c.get("/me")).json()["role"] == "admin"
        _run(t())

    def test_grant_delete_missing(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                assert (await c.request("DELETE", "/grants", json={"user": "admin", "camera": "gate"})).status_code == 404
        _run(t())


class TestErrors:
    def test_routing(self) -> None:
        async def t() -> None:
            async with _client("admin") as c:
                assert (await c.get("/nope")).status_code == 404
                assert (await c.post("/me", json={})).status_code == 405
                assert (await c.get("/grants")).status_code == 405
        _run(t())
