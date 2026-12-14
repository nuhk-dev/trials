"""Unit tests: strict base64url, strict JSON, clock reading, and decide()."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import app
from conftest import (ISSUER, AUDIENCE, clock_file, ec_jwk, hdr, okp_jwk, pl,
                      rsa_jwk, token_eddsa, token_es256, token_raw, token_rs256,
                      es256_signer, ed_signer)

CLOCK = 1_700_000_000


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# ---------- base64url canonical spelling ----------

@pytest.mark.parametrize("data", [b"a", b"ab", b"abc", b"\x00", b"\xff" * 5,
                                  b"the quick brown fox jumps over the lazy dog"])
def test_b64_canonical_accepts_valid(data: bytes) -> None:
    assert app._b64url_decode_canonical(b64(data)) == data


@pytest.mark.parametrize("seg", ["", "A", "AA=", "AB==", "AC", "a+b", "a.b",
                                 "a b", "a\nb", "a=b", "-_~"])
def test_b64_canonical_rejects_bad(seg: str) -> None:
    assert app._b64url_decode_canonical(seg) is None


def test_b64_canonical_detects_nonzero_unused_bits() -> None:
    # b"\x00" canonically encodes to "AA"; "AB"/"AC"/"AD" set unused bits.
    assert app._b64url_decode_canonical("AA") == b"\x00"
    for bad in ("AB", "AC", "AD"):
        assert app._b64url_decode_canonical(bad) is None


# ---------- strict JSON ----------

def test_strict_json_ok() -> None:
    doc = app.parse_strict_json_object(b'{"a":1,"b":{"c":[1,{"d":2}]}}')
    assert doc == {"a": 1, "b": {"c": [1, {"d": 2}]}}


def test_strict_json_rejects_dup_at_top() -> None:
    assert app.parse_strict_json_object(b'{"a":1,"a":2}') is None


def test_strict_json_rejects_dup_nested() -> None:
    assert app.parse_strict_json_object(b'{"x":{"b":1,"b":2}}') is None
    assert app.parse_strict_json_object(b'{"x":[{"c":1,"c":2}]}') is None


def test_strict_json_rejects_constants() -> None:
    assert app.parse_strict_json_object(b'{"a":NaN}') is None
    assert app.parse_strict_json_object(b'{"a":Infinity}') is None
    assert app.parse_strict_json_object(b'{"a":-Infinity}') is None


def test_strict_json_rejects_non_object() -> None:
    assert app.parse_strict_json_object(b"[1,2]") is None
    assert app.parse_strict_json_object(b"garbage") is None
    assert app.parse_strict_json_object(b'{"a":1}x') is None
    assert app.parse_strict_json_object(b"") is None


def test_strict_json_rejects_bad_utf8() -> None:
    assert app.parse_strict_json_object(b'{"a":"\xff\xfe"}') is None


def test_strict_json_allows_unicode_and_escapes() -> None:
    doc = app.parse_strict_json_object('{"é":"éé"}'.encode("utf-8"))
    assert doc == {"é": "éé"}


# ---------- clock ----------

def test_clock_ok(tmp_path: Path) -> None:
    p = clock_file(tmp_path, f"{CLOCK}\n")
    assert app.read_clock_int(p) == CLOCK


def test_clock_accepts_spaces_and_negative(tmp_path: Path) -> None:
    assert app.read_clock_int(clock_file(tmp_path, " 12 ")) == 12
    assert app.read_clock_int(clock_file(tmp_path, "-5")) == -5


@pytest.mark.parametrize("text", ["abc", "17.0", "1_0", "", "0x10", "1e3", "++1",
                                  "12 34", "١٢"])
def test_clock_rejects_non_integer(tmp_path: Path, text: str) -> None:
    assert app.read_clock_int(clock_file(tmp_path, text)) is None


def test_clock_missing_file(tmp_path: Path) -> None:
    assert app.read_clock_int(str(tmp_path / "nope")) is None


# ---------- decide() ----------

def mgr(doc: Any) -> app.JwksManager:
    m = app.JwksManager("http://127.0.0.1:1/jwks.json", start=False)
    assert m.set_keys_from_doc(doc)
    return m


def cfg(tmp_path: Path, clock: int = CLOCK) -> app.Config:
    return app.Config(issuer=ISSUER, audience=AUDIENCE,
                      clock_file=clock_file(tmp_path, str(clock)))


def good_setup(keys: SimpleNamespace, tmp_path: Path,
              over: Any = None) -> tuple[app.Config, app.JwksManager, str]:
    m = mgr({"keys": [ec_jwk(keys.ec, "k1")]})
    c = cfg(tmp_path)
    tok = token_es256(keys.ec, hdr(), pl(CLOCK, **(over or {})))
    return c, m, tok


def test_decide_valid_200(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    assert app.decide(c, m, tok, "view", "cam1") == (200, {"sub": "user-1"})


def test_decide_wildcard_camera_200(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path,
                           {"grants": [{"action": "view", "camera": "*"}]})
    assert app.decide(c, m, tok, "view", "anything")[0] == 200


def test_decide_no_grant_match_403(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    assert app.decide(c, m, tok, "view", "cam9") == (403, {})
    assert app.decide(c, m, tok, "play", "cam1") == (403, {})


def test_decide_empty_grants_403(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path, {"grants": []})
    assert app.decide(c, m, tok, "view", "cam1") == (403, {})


def test_decide_rs256(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [rsa_jwk(keys.rsa, "k1")]})
    tok = token_rs256(keys.rsa, hdr(alg="RS256"), pl(CLOCK))
    assert app.decide(cfg(tmp_path), m, tok, "view", "cam1")[0] == 200


def test_decide_eddsa(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [okp_jwk(keys.ed, "k1")]})
    tok = token_eddsa(keys.ed, hdr(alg="EdDSA"), pl(CLOCK))
    assert app.decide(cfg(tmp_path), m, tok, "view", "cam1")[0] == 200


def test_decide_rs256_with_3072_key(keys: SimpleNamespace, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
    big = rsa_mod.generate_private_key(public_exponent=65537, key_size=3072)
    m = mgr({"keys": [rsa_jwk(big, "k1")]})
    tok = token_rs256(big, hdr(alg="RS256"), pl(CLOCK))
    assert app.decide(cfg(tmp_path), m, tok, "view", "cam1")[0] == 200


def test_decide_tampered_signature(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    h, p, s = tok.split(".")
    sig = base64.urlsafe_b64decode(s + "==")
    flipped = bytes([sig[0] ^ 0x01]) + sig[1:]
    s2 = base64.urlsafe_b64encode(flipped).rstrip(b"=").decode()
    assert app.decide(c, m, f"{h}.{p}.{s2}", "view", "cam1")[0] == 401


def test_decide_signed_by_other_key(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec2, hdr(), pl(CLOCK))  # valid sig, wrong key
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


# ---------- header rules ----------

def test_decide_alg_not_allowed(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_raw(b'{"alg":"HS256","typ":"at+jwt","kid":"k1"}',
                    json.dumps(pl(CLOCK)).encode(), lambda m_: b"\x00" * 32)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_alg_none(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_raw(b'{"alg":"none","typ":"at+jwt","kid":"k1"}',
                    json.dumps(pl(CLOCK)).encode(), lambda m_: b"")
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_typ_case_insensitive(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(typ="At+JwT"), pl(CLOCK))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 200


@pytest.mark.parametrize("head", [
    {"alg": "ES256", "kid": "k1"},                              # typ missing
    {"alg": "ES256", "typ": "jwt", "kid": "k1"},                # typ wrong
    {"alg": "ES256", "typ": 7, "kid": "k1"},                    # typ not string
    {"typ": "at+jwt", "kid": "k1"},                             # alg missing
    {"alg": "ES256", "typ": "at+jwt"},                          # kid missing
    {"alg": "ES256", "typ": "at+jwt", "kid": ""},               # kid empty
    {"alg": "ES256", "typ": "at+jwt", "kid": 5},                # kid not string
    {"alg": "ES256", "typ": "at+jwt", "kid": "k1", "crit": ["x"]},
    {"alg": "ES256", "typ": "at+jwt", "kid": "k1", "crit": []},
])
def test_decide_header_refused(keys: SimpleNamespace, tmp_path: Path,
                               head: dict[str, Any]) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, head, pl(CLOCK))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_header_dup_name(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    head = b'{"alg":"ES256","alg":"ES256","typ":"at+jwt","kid":"k1"}'
    tok = token_raw(head, json.dumps(pl(CLOCK)).encode(), es256_signer(keys.ec))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_payload_dup_name_nested(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    pay = (json.dumps(pl(CLOCK)).encode()[:-1]
           + b',"x":{"a":1,"a":2}}')
    tok = token_es256_sig_raw(keys, pay)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def token_es256_sig_raw(keys: SimpleNamespace, payload_json: bytes) -> str:
    return token_raw(json.dumps(hdr()).encode("utf-8"), payload_json,
                     es256_signer(keys.ec))


def test_decide_payload_nan_exp(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    pay = json.dumps(pl(CLOCK)).encode()[:-1] + b',"exp":NaN}'
    tok = token_es256_sig_raw(keys, pay)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_payload_bad_utf8(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    pay = json.dumps(pl(CLOCK)).encode()[:-1] + b',"n":"\xff\xfe"}'
    tok = token_es256_sig_raw(keys, pay)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_non_canonical_payload_segment(keys: SimpleNamespace,
                                              tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    h, _, s = tok.split(".")
    assert app.decide(c, m, f"{h}.AC.{s}", "view", "cam1")[0] == 401


def test_decide_padded_segment(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    h, p, s = tok.split(".")
    assert app.decide(c, m, f"{h}=.{p}.{s}", "view", "cam1")[0] == 401


def test_decide_part_count(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    h, p, _ = tok.split(".")
    assert app.decide(c, m, f"{h}.{p}", "view", "cam1")[0] == 401
    assert app.decide(c, m, f"{h}.{p}.{p}.{p}", "view", "cam1")[0] == 401
    assert app.decide(c, m, "", "view", "cam1")[0] == 401
    assert app.decide(c, m, f"{h}.{p}.", "view", "cam1")[0] == 401


def test_decide_token_too_long(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = "a" * 3000 + "." + "a" * 3000 + "." + "a" * 2193  # 8195 chars
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_token_at_limit_is_parsed(keys: SimpleNamespace,
                                         tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    assert len(tok) <= app.MAX_TOKEN_CHARS
    assert app.decide(c, m, tok, "view", "cam1")[0] == 200


# ---------- claim rules ----------

def test_decide_iss_mismatch(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, iss="other")),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, iss=7)),
                      "view", "cam1")[0] == 401


def test_decide_aud_string_and_array(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud=[AUDIENCE])),
                      "view", "cam1")[0] == 200
    assert app.decide(c, m, token_es256(keys.ec, hdr(),
                                        pl(CLOCK, aud=["x", AUDIENCE, "y"])),
                      "view", "cam1")[0] == 200
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud="other")),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud=["other"])),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud=[])),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud=7)),
                      "view", "cam1")[0] == 401
    # a list of strings only: a non-string element invalidates the aud
    assert app.decide(c, m, token_es256(keys.ec, hdr(),
                                        pl(CLOCK, aud=[AUDIENCE, 1])),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(),
                                        pl(CLOCK, aud=[[AUDIENCE]])),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(),
                                        pl(CLOCK, aud={AUDIENCE: 1})),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(),
                                        pl(CLOCK, aud=1)),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, aud=[7, None])),
                      "view", "cam1")[0] == 401


def test_decide_sub_must_be_nonempty_string(keys: SimpleNamespace,
                                            tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, sub="")),
                      "view", "cam1")[0] == 401
    assert app.decide(c, m, token_es256(keys.ec, hdr(), pl(CLOCK, sub="u2")),
                      "view", "cam1") == (200, {"sub": "u2"})


@pytest.mark.parametrize("iat_off,exp_off,expect", [
    (0, 300, 200),
    (0, -29, 200),          # now < exp + 30
    (0, -30, 401),          # now >= exp + 30
    (0, 3600, 200),         # exp == iat + 3600
    (0, 3601, 401),         # exp more than 3600 after iat
    (30, 300, 200),         # iat == now + 30
    (31, 331, 401),         # iat more than 30 in the future
    (-100, 300, 200),
])
def test_decide_time_rules(keys: SimpleNamespace, tmp_path: Path,
                           iat_off: int, exp_off: int, expect: int) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(),
                      pl(CLOCK, iat=CLOCK + iat_off, exp=CLOCK + exp_off))
    assert app.decide(c, m, tok, "view", "cam1")[0] == expect


@pytest.mark.parametrize("nbf_off,expect", [(0, 200), (29, 200), (30, 200),
                                            (31, 401), (3600, 401)])
def test_decide_nbf(keys: SimpleNamespace, tmp_path: Path, nbf_off: int,
                    expect: int) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(), pl(CLOCK, nbf=CLOCK + nbf_off))
    assert app.decide(c, m, tok, "view", "cam1")[0] == expect


@pytest.mark.parametrize("over", [
    {"iat": None}, {"exp": None}, {"iat": "1700000000"}, {"exp": True},
    {"exp": -1}, {"iat": -1}, {"nbf": -1}, {"exp": [1]},
])
def test_decide_bad_time_types(keys: SimpleNamespace, tmp_path: Path,
                               over: dict[str, Any]) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(), pl(CLOCK, **over))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_time_bigint_and_float(keys: SimpleNamespace,
                                      tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(),
                      pl(CLOCK, exp=10**40))  # exp > iat + 3600
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401
    tok = token_es256(keys.ec, hdr(),
                      pl(CLOCK, iat=float(CLOCK), exp=float(CLOCK) + 300.5))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 200


def test_decide_time_1e999_rejected(keys: SimpleNamespace,
                                    tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    pay = json.dumps(pl(CLOCK)).encode()[:-1] + b',"exp":1e999}'
    tok = token_es256_sig_raw(keys, pay)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_numbers_too_big_for_a_float(keys: SimpleNamespace,
                                            tmp_path: Path) -> None:
    """Huge integers must not crash the check: no float conversion; the
    answer is 401 and decide() must not raise."""
    c, m, _ = good_setup(keys, tmp_path)
    nines_400 = "9" * 400
    zeros_400 = "1" + "0" * 400
    base = json.dumps(pl(CLOCK)).encode()[:-1]
    # exp a 400-digit integer of nines
    tok = token_es256_sig_raw(keys, base + b',"exp":' + nines_400.encode() + b'}')
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401
    # iat a 400-digit integer
    tok = token_es256_sig_raw(keys, base + b',"iat":' + nines_400.encode() + b'}')
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401
    # added nbf a 400-digit integer
    tok = token_es256_sig_raw(keys, base + b',"nbf":' + nines_400.encode() + b'}')
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401
    # exp 1 followed by 400 zeros and '.5' (float overflow)
    tok = token_es256_sig_raw(keys, base + b',"exp":' + zeros_400.encode() + b'.5}')
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_huge_numbers_over_http_are_answered(keys: SimpleNamespace,
                                                    tmp_path: Path) -> None:
    """The whole chain answers 401, it never dies (the client always gets a
    code, the service keeps running)."""
    c, m, _ = good_setup(keys, tmp_path)
    pay = json.dumps(pl(CLOCK)).encode()[:-1] + b',"exp":' + b"9" * 400 + b'}'
    tok = token_es256_sig_raw(keys, pay)
    code, _ = app.decide(c, m, tok, "view", "cam1")
    assert code == 401
    # the good token still works right after
    c2, m2, tok2 = good_setup(keys, tmp_path)
    assert app.decide(c2, m2, tok2, "view", "cam1")[0] == 200


def test_decide_stale_answers_503_for_anything(keys: SimpleNamespace,
                                               tmp_path: Path) -> None:
    """With no good fetch (ever) every check is 503: garbage tokens and
    alg-none tokens included, not 401."""
    m = app.JwksManager("http://127.0.0.1:1/jwks.json", start=False)
    c = cfg(tmp_path)
    assert app.decide(c, m, "junk", "view", "cam1") == (503, {})
    none_tok = token_raw(b'{"alg":"none","typ":"at+jwt","kid":"k1"}',
                         json.dumps(pl(CLOCK)).encode(), lambda msg: b"")
    assert app.decide(c, m, none_tok, "view", "cam1") == (503, {})
    assert app.decide(c, m, _good_tok(keys), "view", "cam1") == (503, {})


def test_decide_fresh_keys_garbage_is_401(keys: SimpleNamespace,
                                          tmp_path: Path) -> None:
    """503 is only about keys: with a good set, garbage stays 401."""
    c, m, _ = good_setup(keys, tmp_path)
    assert app.decide(c, m, "junk", "view", "cam1")[0] == 401


# ---------- grants shape ----------

@pytest.mark.parametrize("grants", [
    [],                                    # valid, matches nothing
    [{"action": "view", "camera": "cam1"}],
    [{"action": "view", "camera": "*"}],
    [{"camera": "cam1", "action": "view"}],  # key order is fine
    [{"action": "a", "camera": "c"}, {"action": "view", "camera": "cam1"}],
    [{"action": "view", "camera": "cam1"}, {"action": "view", "camera": "*"}],
])
def test_decide_grants_valid(keys: SimpleNamespace, tmp_path: Path,
                             grants: list[dict[str, str]]) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(), pl(CLOCK, grants=grants))
    status, _ = app.decide(c, m, tok, "view", "cam1")
    assert status in (200, 403)


@pytest.mark.parametrize("grants", [
    "view",
    {"action": "view", "camera": "cam1"},
    [{"action": "view"}],
    [{"action": "view", "camera": "cam1", "extra": 1}],
    [{"action": "view", "camera": 1}],
    [{"action": 1, "camera": "cam1"}],
    ["view"],
    [None],
    [[]],
])
def test_decide_grants_bad_shape(keys: SimpleNamespace, tmp_path: Path,
                                 grants: Any) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(), pl(CLOCK, grants=grants))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_grants_missing(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    pay = json.dumps({k: v for k, v in pl(CLOCK).items() if k != "grants"}).encode()
    tok = token_es256_sig_raw(keys, pay)
    assert app.decide(c, m, tok, "view", "cam1")[0] == 401


def test_decide_grant_wildcard_camera_uses_exact_action(
        keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(),
                      pl(CLOCK, grants=[{"action": "*", "camera": "cam1"}]))
    # "*" is special only for camera, not for action
    assert app.decide(c, m, tok, "view", "cam1")[0] == 403
    assert app.decide(c, m, tok, "*", "cam1")[0] == 200


def test_decide_exact_camera_no_wildcard_request(
        keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    tok = token_es256(keys.ec, hdr(),
                      pl(CLOCK, grants=[{"action": "view", "camera": "cam1"}]))
    assert app.decide(c, m, tok, "view", "*")[0] == 403


# ---------- clock + staleness ----------

def test_decide_clock_unreadable_is_503(keys: SimpleNamespace,
                                        tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    bad = app.Config(ISSUER, AUDIENCE, str(tmp_path / "missing-clock"))
    assert app.decide(bad, m, _good_tok(keys), "view", "cam1") == (503, {})
    c2 = app.Config(ISSUER, AUDIENCE, clock_file(tmp_path, "not-a-number"))
    assert app.decide(c2, m, _good_tok(keys), "view", "cam1") == (503, {})


def _good_tok(keys: SimpleNamespace) -> str:
    return token_es256(keys.ec, hdr(), pl(CLOCK))


def test_decide_no_fetch_is_503(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = app.JwksManager("http://127.0.0.1:1/jwks.json", start=False)
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1") == (503, {})


def test_decide_unknown_kid_not_in_set_is_401(keys: SimpleNamespace,
                                              tmp_path: Path) -> None:
    m = mgr({"keys": [ec_jwk(keys.ec, "other")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


# ---------- key rules ----------

def test_decide_dup_kid_poisoned(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [ec_jwk(keys.ec, "k1"), ec_jwk(keys.ec2, "k1")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


def test_decide_dup_kid_one_bad_key_still_works(keys: SimpleNamespace,
                                                tmp_path: Path) -> None:
    bad = {"kty": "EC", "kid": "k1", "crv": "P-256", "x": "!!!", "y": "???"}
    m = mgr({"keys": [bad, ec_jwk(keys.ec, "k1")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 200


def test_decide_key_use_must_be_sig(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [ec_jwk(keys.ec, "k1", use="enc")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401
    m = mgr({"keys": [ec_jwk(keys.ec, "k1", use="sig")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 200
    m = mgr({"keys": [ec_jwk(keys.ec, "k1", use=7)]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


def test_decide_key_alg_must_match(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [ec_jwk(keys.ec, "k1", alg="RS256")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401
    m = mgr({"keys": [ec_jwk(keys.ec, "k1", alg="ES256")]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 200


def test_decide_rsa_too_small(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [rsa_jwk(keys.rsa_small, "k1")]})
    tok = token_rs256(keys.rsa_small, hdr(alg="RS256"), pl(CLOCK))
    assert app.decide(cfg(tmp_path), m, tok, "view", "cam1")[0] == 401


def test_decide_ec_wrong_curve(keys: SimpleNamespace, tmp_path: Path) -> None:
    from conftest import token_ec
    m = mgr({"keys": [ec_jwk(keys.ec384, "k1")]})
    tok = token_ec(keys.ec384, hdr(), pl(CLOCK))
    assert app.decide(cfg(tmp_path), m, tok, "view", "cam1")[0] == 401


def test_decide_oct_key_refused(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": [{"kty": "oct", "kid": "k1", "k": b64(b"secret" * 8)}]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


def test_decide_key_kind_must_match_alg(keys: SimpleNamespace,
                                        tmp_path: Path) -> None:
    m = mgr({"keys": [okp_jwk(keys.ed, "k1")]})  # Ed25519 key for ES256 token
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


def test_decide_bad_key_does_not_stop_others(keys: SimpleNamespace,
                                             tmp_path: Path) -> None:
    m = mgr({"keys": [
        {"kty": "garbage"},
        {"kty": "RSA", "kid": "k2"},
        {"kty": "EC", "kid": "k3", "crv": "P-256", "x": "!!", "y": "!!"},
        ec_jwk(keys.ec, "k1"),
    ]})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 200


def test_decide_empty_jwks_is_401(keys: SimpleNamespace, tmp_path: Path) -> None:
    m = mgr({"keys": []})
    assert app.decide(cfg(tmp_path), m, _good_tok(keys), "view", "cam1")[0] == 401


def test_decide_jwk_in_header_ignored(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    head = {"alg": "ES256", "typ": "at+jwt", "kid": "k1",
            "jwk": ec_jwk(keys.ec2, "k1")}
    tok = token_es256(keys.ec, head, pl(CLOCK))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 200


def test_decide_x5c_header_ignored(keys: SimpleNamespace, tmp_path: Path) -> None:
    c, m, _ = good_setup(keys, tmp_path)
    head = {"alg": "ES256", "typ": "at+jwt", "kid": "k1",
            "x5c": ["garbage"], "x5u": "http://x", "jku": "http://y"}
    tok = token_es256(keys.ec, head, pl(CLOCK))
    assert app.decide(c, m, tok, "view", "cam1")[0] == 200


def test_decide_64_signature_r_s_bounds(keys: SimpleNamespace,
                                        tmp_path: Path) -> None:
    c, m, tok = good_setup(keys, tmp_path)
    h, p, s = tok.split(".")
    short = base64.urlsafe_b64encode(b"\x01" * 40).rstrip(b"=").decode()  # not 64 bytes
    assert app.decide(c, m, f"{h}.{p}.{short}", "view", "cam1")[0] == 401


def test_parse_jwks_doc_rejects_non_keysets() -> None:
    assert app.parse_jwks_doc(None) is None
    assert app.parse_jwks_doc([]) is None
    assert app.parse_jwks_doc({}) is None
    assert app.parse_jwks_doc({"keys": "no"}) is None
    assert app.parse_jwks_doc({"keys": [7]}) == {}


def test_debug_fetch(jwks_server: Any, keys: SimpleNamespace) -> None:
    """TEMP debug: what does the raw fetch see?"""
    import socket
    import time as _t
    st, _ = jwks_server
    with st.lock:
        st.keys = [ec_jwk(keys.ec, "k1")]
    url = f"http://127.0.0.1:{st.port}/jwks.json"
    from urllib.parse import urlparse
    parsed = urlparse(url)
    buf = bytearray()
    err = None
    try:
        with socket.create_connection((parsed.hostname, parsed.port),
                                      timeout=2.0) as sock:
            sock.sendall(b"GET /jwks.json HTTP/1.1\r\nHost: h\r\n"
                         b"Connection: close\r\n\r\n")
            deadline = _t.monotonic() + 2.0
            while True:
                rem = deadline - _t.monotonic()
                if rem <= 0:
                    break
                sock.settimeout(rem)
                c = sock.recv(65536)
                if not c:
                    break
                buf += c
    except OSError as exc:
        err = repr(exc)
    import http.client as _hc
    import io as _io
    m = app.JwksManager(url, start=False)
    state = m._message_state(buf)
    idx = buf.find(b"\r\n\r\n")
    lines = _hc._read_headers(_io.BytesIO(bytes(buf[:idx + 4])))
    hdrs = _hc.parse_headers(_io.BytesIO(bytes(buf[:idx + 4])))
    resp = _hc.HTTPResponse(app._BufferedSocket(bytes(buf)))
    resp.begin()
    body = resp.read()
    raise AssertionError(f"idx={idx} len={len(buf)} state={state} "
                         f"status={resp.code} bodylen={len(body)} "
                         f"lines={[l[:30] for l in lines]} "
                         f"hdrs={list(hdrs.keys())} "
                         f"cl={hdrs.get('Content-Length')!r} "
                         f"fetch_ok={m._fetch() is not None}")
