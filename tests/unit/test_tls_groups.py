"""configure_hybrid_context() must never weaken key exchange.

Releases up to 1.0.0 called set_ecdh_curve("prime256v1") when the context had no set_groups(), which is
the case for the standard library's ssl module. That limits a context to P-256 alone: it removed X25519
and, on OpenSSL 3.5 and later, the X25519MLKEM768 hybrid group that is otherwise offered by default.
"""

from __future__ import annotations

import ssl
import struct
import warnings

import pytest

from quantum_safe.protocols.tls import (
    HybridTLSConfig,
    check_hybrid_support,
    configure_hybrid_context,
)


def offered_groups(ctx: ssl.SSLContext) -> list[int]:
    """The supported_groups of the ClientHello that ``ctx`` actually sends."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    conn = ctx.wrap_bio(incoming, outgoing, server_hostname="example.org")
    with pytest.raises(ssl.SSLWantReadError):
        conn.do_handshake()
    data = outgoing.read()
    pos = 5 + 4 + 2 + 32  # record header, handshake header, version, random
    pos += 1 + data[pos]  # session id
    pos += 2 + struct.unpack_from("!H", data, pos)[0]  # cipher suites
    pos += 1 + data[pos]  # compression methods
    end = pos + 2 + struct.unpack_from("!H", data, pos)[0]
    pos += 2
    while pos < end:
        kind, length = struct.unpack_from("!HH", data, pos)
        if kind == 10:  # supported_groups
            count = struct.unpack_from("!H", data, pos + 4)[0] // 2
            return list(struct.unpack_from(f"!{count}H", data, pos + 6))
        pos += 4 + length
    raise AssertionError("no supported_groups extension in the ClientHello")


class FakeContext:
    """A context with set_groups(), which accepts only the group names it knows (as OpenSSL does)."""

    def __init__(self, known: set[str], takes: type = str) -> None:
        self.known = known
        self.takes = takes
        self.groups: list[str] | None = None
        self.curves: list[str] = []
        self.minimum_version = ssl.TLSVersion.TLSv1_2

    def set_groups(self, groups: object) -> None:
        if not isinstance(groups, self.takes):
            raise TypeError(f"expected {self.takes.__name__}")
        names = groups.split(":") if isinstance(groups, str) else list(groups)  # type: ignore[call-overload]
        if any(name not in self.known for name in names):
            raise ssl.SSLError("unknown group")
        self.groups = names

    def set_ecdh_curve(self, name: str) -> None:
        self.curves.append(name)


OPENSSL_35 = {"X25519MLKEM768", "X25519", "P-256"}
OQS = {"x25519_mlkem768", "X25519", "P-256"}


def _configure(ctx: object, **options: object) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        configure_hybrid_context(ctx, HybridTLSConfig(**options))  # type: ignore[arg-type]


def test_stock_context_offers_the_same_groups_afterwards():
    before = offered_groups(ssl.create_default_context())
    ctx = ssl.create_default_context()
    if hasattr(ctx, "set_groups"):
        pytest.skip("this Python can select groups itself")
    _configure(ctx)
    assert offered_groups(ctx) == before
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3


def test_stock_context_warns_that_nothing_was_selected():
    ctx = ssl.create_default_context()
    if hasattr(ctx, "set_groups"):
        pytest.skip("this Python can select groups itself")
    with pytest.warns(UserWarning, match="groups were left unchanged"):
        configure_hybrid_context(ctx)


@pytest.mark.parametrize(
    ("known", "hybrid"), [(OPENSSL_35, "X25519MLKEM768"), (OQS, "x25519_mlkem768")]
)
@pytest.mark.parametrize("takes", [str, list])
def test_selects_the_hybrid_group_the_library_knows(known, hybrid, takes):
    ctx = FakeContext(known, takes)
    _configure(ctx)
    assert ctx.groups == [hybrid, "X25519", "P-256"]
    assert ctx.curves == []


def test_require_hybrid_offers_no_classical_group():
    ctx = FakeContext(OPENSSL_35)
    _configure(ctx, require_hybrid=True)
    assert ctx.groups == ["X25519MLKEM768"]


def test_without_classical_fallback_offers_only_the_hybrid_group():
    ctx = FakeContext(OPENSSL_35)
    _configure(ctx, fallback_classical=False)
    assert ctx.groups == ["X25519MLKEM768"]


def test_require_hybrid_raises_when_no_hybrid_group_is_accepted():
    ctx = FakeContext({"X25519", "P-256"})
    with pytest.raises(ssl.SSLError, match="Hybrid TLS is required"):
        _configure(ctx, require_hybrid=True)
    assert ctx.groups is None and ctx.curves == []


def test_no_hybrid_group_accepted_leaves_the_context_alone():
    ctx = FakeContext({"X25519", "P-256"})
    with pytest.warns(UserWarning, match="groups were left unchanged"):
        configure_hybrid_context(ctx)  # type: ignore[arg-type]
    assert ctx.groups is None and ctx.curves == []


def test_support_report_lists_the_built_in_hybrid_groups():
    info = check_hybrid_support()
    if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
        assert "X25519MLKEM768" in info["hybrid_groups"]
    else:
        assert info["hybrid_groups"] == []
        assert "3.5" in info["recommendation"]
