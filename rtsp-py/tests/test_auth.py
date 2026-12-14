import hashlib
import re

from app import AuthState, parse_www_authenticate


def test_parse_digest_challenge() -> None:
    value = (
        'Digest realm="cam realm", nonce="abc123", '
        'opaque="op1", stale=true, algorithm=MD5, qop="auth,auth-int"'
    )
    chs = parse_www_authenticate(value)
    assert len(chs) == 1
    ch = chs[0]
    assert ch.scheme == "digest"
    assert ch.realm == "cam realm"
    assert ch.nonce == "abc123"
    assert ch.opaque == "op1"
    assert ch.qop == "auth"
    assert ch.stale is True


def test_parse_digest_and_basic_prefers_digest() -> None:
    value = 'Digest realm="r1", nonce="n1", Basic realm="r2"'
    chs = parse_www_authenticate(value)
    assert [c.scheme for c in chs] == ["digest", "basic"]
    assert chs[0].realm == "r1"
    assert chs[1].realm == "r2"
    assert chs[1].qop is None


def _fields(header: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, quoted, bare in re.findall(
        r'(\w+)=(?:"([^"]*)"|([^,\s]+))', header[len("Digest ") :]
    ):
        out[key] = quoted if quoted else bare
    return out


def test_digest_matches_rfc2617_formula() -> None:
    auth = AuthState(
        "Mufasa",
        "Circle Of Life",
        parse_www_authenticate(
            'Digest realm="testrealm@host.com", '
            'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth"'
        )[0],
    )
    fields = _fields(auth.header("GET", "/dir/index.html"))

    def md5(s: str) -> str:
        return hashlib.md5(s.encode()).hexdigest()

    ha1 = md5("Mufasa:testrealm@host.com:Circle Of Life")
    ha2 = md5("GET:/dir/index.html")
    expected = md5(
        f"{ha1}:dcd98b7102dd2f0e8b11d0f600bfb0c093:"
        f"{fields['nc']}:{fields['cnonce']}:auth:{ha2}"
    )
    assert fields["response"] == expected
    assert fields["qop"] == "auth"
    assert fields["nc"] == "00000001"
    assert fields["algorithm"] == "MD5"
    assert fields["username"] == "Mufasa"
    assert fields["uri"] == "/dir/index.html"


def test_digest_without_qop() -> None:
    auth = AuthState(
        "u", "p", parse_www_authenticate('Digest realm="r", nonce="n", opaque="o"')[0]
    )
    fields = _fields(auth.header("DESCRIBE", "rtsp://h:554/live"))

    def md5(s: str) -> str:
        return hashlib.md5(s.encode()).hexdigest()

    expected = md5(f"{md5('u:r:p')}:n:{md5('DESCRIBE:rtsp://h:554/live')}")
    assert fields["response"] == expected
    assert "qop" not in fields
    assert fields["opaque"] == "o"


def test_basic_header() -> None:
    auth = AuthState("user", "pw", parse_www_authenticate('Basic realm="r"')[0])
    assert auth.header("GET", "x") == "Basic dXNlcjpwdw=="
