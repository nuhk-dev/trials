"""Unit tests for the pure logic in app.py. No database needed."""
from __future__ import annotations

import base64
import json
from typing import Any

import pytest

import app as A


def make_event_body(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"camera": "gate", "at": 1700000000000, "kind": "person", "labels": ["a", "b"]}
    body.update(over)
    return body


class TestHasAccess:
    def test_none(self) -> None:
        assert A.has_access({}, "gate", False) is False

    def test_view(self) -> None:
        g = {"gate": "view"}
        assert A.has_access(g, "gate", False) is True
        assert A.has_access(g, "gate", True) is False
        assert A.has_access(g, "other", False) is False

    def test_manage_includes_view(self) -> None:
        g = {"gate": "manage"}
        assert A.has_access(g, "gate", True) is True
        assert A.has_access(g, "gate", False) is True

    def test_star(self) -> None:
        g = {"*": "view"}
        assert A.has_access(g, "anything", False) is True
        assert A.has_access(g, "anything", True) is False
        assert A.has_access({"*": "manage"}, "anything", True) is True

    def test_best_of_two(self) -> None:
        assert A.has_access({"gate": "view", "*": "manage"}, "gate", True) is True
        assert A.has_access({"gate": "manage", "*": "view"}, "gate", True) is True


class TestCursor:
    def test_roundtrip(self) -> None:
        cur = A.encode_cursor(12345, "abc123")
        assert A.decode_cursor(cur) == (12345, "abc123")

    def test_rejects_junk(self) -> None:
        for bad in ["", "!!!not base64!!!", "aGVsbG8", "e30=", "eyJhIjoibm90YS5udW1iZXIiLCJpIjoiYSJ9"]:
            with pytest.raises(A.ApiError) as ei:
                A.decode_cursor(bad)
            assert ei.value.status == 400

    def test_rejects_wrong_shape(self) -> None:
        for obj in [{"x": 1}, {"a": 1}, {"a": 1, "i": 2}, {"a": True, "i": "x"}, {"a": 1, "i": ""}]:
            raw = base64.urlsafe_b64encode(json.dumps(obj).encode())
            with pytest.raises(A.ApiError):
                A.decode_cursor(raw.decode())


class TestEventBody:
    def test_ok(self) -> None:
        assert A.validate_event_body(make_event_body()) == {
            "camera": "gate", "at": 1700000000000, "kind": "person", "labels": ["a", "b"]
        }

    def test_labels_order_kept(self) -> None:
        labels = ["z", "a", "m"]
        assert A.validate_event_body(make_event_body(labels=labels))["labels"] == labels

    def test_bad_bodies(self) -> None:
        bad_cases: list[dict[str, Any]] = [
            make_event_body(camera="Gate"),           # uppercase
            make_event_body(camera=""),               # empty
            make_event_body(camera="x" * 41),
            make_event_body(at=-1),
            make_event_body(at="1700000000000"),      # string
            make_event_body(at=True),                 # bool is not an int here
            make_event_body(kind="ghost"),
            make_event_body(labels=["a"] * 17),       # too many
            make_event_body(labels=["a", "a"]),       # duplicates
            make_event_body(labels=[""]),             # empty label
            make_event_body(labels=["x" * 41]),
            make_event_body(labels="a"),              # not a list
            make_event_body(extra=1),                 # unknown field
            {"camera": "gate"},                       # missing fields
        ]
        for body in bad_cases:
            with pytest.raises(A.ApiError) as ei:
                A.validate_event_body(body)
            assert ei.value.status == 400

    def test_at_zero_ok(self) -> None:
        assert A.validate_event_body(make_event_body(at=0))["at"] == 0


class TestGrantBody:
    def test_ok(self) -> None:
        assert A.validate_grant_body({"user": "bob", "camera": "*", "level": "view"}) == ("bob", "*", "view")

    def test_bad(self) -> None:
        for body in [
            {"user": "BOB", "camera": "gate", "level": "view"},
            {"user": "bob", "camera": "Gate!", "level": "view"},
            {"user": "bob", "camera": "gate", "level": "own"},
            {"user": "bob", "camera": "gate"},
        ]:
            with pytest.raises(A.ApiError) as ei:
                A.validate_grant_body(body)
            assert ei.value.status == 400


class TestUserBody:
    def test_ok(self) -> None:
        assert A.validate_user_body({"role": "member"}) == "member"

    def test_bad(self) -> None:
        for body in [{"role": "superuser"}, {"role": 1}, {"role": "admin", "x": 1}, {}]:
            with pytest.raises(A.ApiError):
                A.validate_user_body(body)


class TestPatchBody:
    def test_ok(self) -> None:
        assert A.validate_patch_body({"note": "hello"}) == "hello"
        assert A.validate_patch_body({"note": "x" * 2000}) == "x" * 2000

    def test_bad(self) -> None:
        for body in [{"note": "x" * 2001}, {"note": None}, {"note": 1}, {"other": "x"}]:
            with pytest.raises(A.ApiError):
                A.validate_patch_body(body)


class TestIntParam:
    def test_ok(self) -> None:
        assert A.parse_query_int("42", "limit") == 42
        assert A.parse_query_int("0", "limit") == 0

    def test_bad(self) -> None:
        for bad in ["1.5", "", "abc", "1_0", " 7"]:
            with pytest.raises(A.ApiError):
                A.parse_query_int(bad, "limit")


class TestBodyHash:
    def test_stable_and_order_free(self) -> None:
        a = A.body_hash({"camera": "g", "at": 1, "kind": "person", "labels": ["x"]})
        b = A.body_hash({"kind": "person", "labels": ["x"], "camera": "g", "at": 1})
        assert a == A.body_hash({"at": 1, "camera": "g", "kind": "person", "labels": ["x"]}) and a == b

    def test_changes_with_body(self) -> None:
        a = A.body_hash({"camera": "g", "at": 1, "kind": "person", "labels": []})
        b = A.body_hash({"camera": "g", "at": 2, "kind": "person", "labels": []})
        assert a != b
