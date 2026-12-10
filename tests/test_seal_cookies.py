from __future__ import annotations

from pontive.cookies import (
    CHUNK_SIZE,
    CookieAttributes,
    clear_chunked,
    parse_cookies,
    read_chunked,
    serialize_cookie,
    write_chunked,
)
from pontive.seal import seal, unseal
from tests.conftest import Clock

SECRET = "x" * 40

# Sealed by @pontive/server's seal() (jose EncryptJWT), valid until 2126. Its id predates
# pontive-spec 50; the blob is opaque here.
NODE_SEALED = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..UhcyDSQfhzrI7GeB.TGhNQAkNyntb5rsJ3N5y1dmlfQzVe-eN4SHA_HdoI3mFxKM5oVwRwe3v3IjxC-CDE186cxPkb0GBv98a3ABh2uzLD-eZkAYea9R9QphVopthJqP7pW8FQsmlaVvcVuhahc35KWFSgM05ZE9SaV_rXXxf8y1HGBGVjL0zjf0fkh5VMl0RrdnaaXH5jWcxDhY.5ebOueAtKAeCUtDa-zpsmA"


def test_reads_what_pontive_server_sealed() -> None:
    payload = unseal(NODE_SEALED, SECRET)
    assert payload is not None
    assert payload["accessToken"] == "at"
    assert payload["user"] == {"id": "usr_1", "emailVerified": True}


def test_round_trip_and_expiry(clock: Clock) -> None:
    value = seal({"a": 1}, SECRET, 60)
    assert value.startswith("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..")
    assert unseal(value, SECRET) == {"a": 1, "iat": int(clock.now()), "exp": int(clock.now()) + 60}
    clock.advance(61)
    assert unseal(value, SECRET) is None


def test_tamper_and_wrong_secret() -> None:
    value = seal({"a": 1}, SECRET, 60)
    head, key, iv, ciphertext, tag = value.split(".")
    for bad in (
        # The first character of a base64url segment is all data; the last may
        # carry unused bits, so changing it can leave the bytes as they were.
        ".".join([head, key, iv, ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:], tag]),
        ".".join([head, key, iv, ciphertext, ("A" if tag[0] != "A" else "B") + tag[1:]]),
        ".".join(["eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0", key, iv, ciphertext, tag]),
        value + ".x",
        "",
    ):
        assert unseal(bad, SECRET) is None
    assert unseal(value, "y" * 40) is None


def test_cookie_serialization() -> None:
    assert (
        serialize_cookie("n", "v", CookieAttributes(10, secure=False))
        == "n=v; Path=/; HttpOnly; SameSite=Lax; Max-Age=10"
    )
    assert serialize_cookie("n", "v", CookieAttributes(10, secure=False, same_site="None")).endswith("; Secure")
    assert parse_cookies("a=1; b = 2; a=3; junk; =x") == {"a": "1", "b": "2"}


def test_chunks() -> None:
    cookies: dict[str, str] = {"s.1": "old", "s.2": "old", "s.3": "old"}
    out = write_chunked(cookies, "s", "z" * (CHUNK_SIZE + 10), CookieAttributes(60, secure=True))
    assert [c.split("=")[0] for c in out] == ["s", "s.1", "s.2", "s.3"]
    assert "Max-Age=0" in out[2] and "Max-Age=0" in out[3]
    assert read_chunked(cookies, "s") == "z" * (CHUNK_SIZE + 10)
    cleared = clear_chunked(cookies, "s", CookieAttributes(0, secure=True))
    assert len(cleared) == 2 and cookies == {}
