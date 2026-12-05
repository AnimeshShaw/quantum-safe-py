"""
quantum_safe.protocols.tls
~~~~~~~~~~~~~~~~~~~~~~~~~~~

TLS hybrid key exchange configuration helpers.

TLS 1.3 hybrid key agreement is specified in RFC 10024, which defines the
groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. OpenSSL 3.5
and later implements them and offers X25519MLKEM768 by default. Older OpenSSL
releases need a provider such as oqs-provider.

What this module does
---------------------
1. HybridTLSConfig: a validated config dataclass for TLS hybrid settings.
2. configure_hybrid_context(): selects hybrid groups on a context that has a
   ``set_groups`` method. The standard library's ``ssl.SSLContext`` has none
   before Python 3.15; on such a context the groups are **left unchanged**, so
   that whatever OpenSSL offers by default (including X25519MLKEM768 on 3.5+)
   stays in place, and a warning says that nothing was selected.
3. check_hybrid_support(): what the linked OpenSSL provides.

The helper never narrows key exchange to a classical curve.
"""

from __future__ import annotations

import ssl
import warnings
from dataclasses import dataclass
from typing import Any

# IANA-registered TLS group names for hybrid key exchange
# These are the standard names used in OpenSSL's set_groups() call
_HYBRID_GROUPS = {
    # X25519+ML-KEM-768: the primary recommended hybrid group
    "X25519+ML-KEM-768": "X25519MLKEM768",
    # X25519+ML-KEM-512: smaller, level 1
    "X25519+ML-KEM-512": "X25519MLKEM512",
    # Classical-only fallbacks (used when OQS isn't available)
    "X25519": "X25519",
    "P-256": "P-256",
    "P-384": "P-384",
}

# OQS provider group names (used with OpenSSL + OQS provider)
_OQS_GROUP_NAMES = {
    "X25519+ML-KEM-768": "x25519_mlkem768",
    "X25519+ML-KEM-512": "x25519_mlkem512",
}

# OpenSSL release that implements the RFC 10024 groups itself
_NATIVE_HYBRID_OPENSSL = (3, 5)
_RFC10024_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

# Priority order: hybrid first, classical fallback
_DEFAULT_GROUP_PREFERENCE = [
    "X25519MLKEM768",  # hybrid primary
    "X25519",  # classical fallback
    "P-256",  # classical fallback
]


@dataclass
class HybridTLSConfig:
    """Configuration for hybrid TLS key exchange.

    Attributes:
        kem_algorithm:      The hybrid KEM algorithm to request.
                            Default: "X25519+ML-KEM-768".
        fallback_classical: If True (default), include classical X25519 as a
                            fallback group. This allows handshaking with peers
                            that don't support hybrid.
        require_hybrid:     If True, reject connections from peers that don't
                            support hybrid key exchange. Default False — too
                            disruptive for most deployments today.
        min_tls_version:    Minimum TLS version. Default TLS 1.3 — never
                            negotiate lower.
        oqs_provider_path:  Path to OQS OpenSSL provider .so/.dylib.
                            If None, we search standard provider locations.
    """

    kem_algorithm: str = "X25519+ML-KEM-768"
    fallback_classical: bool = True
    require_hybrid: bool = False
    min_tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
    oqs_provider_path: str | None = None

    def __post_init__(self) -> None:
        """Check that ``kem_algorithm`` has a known TLS group; ``ValueError`` otherwise."""
        if self.kem_algorithm not in _HYBRID_GROUPS:
            raise ValueError(
                f"Unknown KEM algorithm '{self.kem_algorithm}'. "
                f"Valid options: {list(_HYBRID_GROUPS)}"
            )

    @property
    def group_preference(self) -> list[str]:
        """Ordered list of TLS group names to pass to set_groups().

        Hybrid groups are listed first. Classical groups follow as fallbacks
        if fallback_classical is True.

        For a hybrid ``kem_algorithm`` the OQS provider name (for example ``x25519_mlkem768``)
        comes first, then the IANA name (``X25519MLKEM768``), then ``X25519`` and ``P-256`` when
        the classical fallback is on.
        """
        groups = []

        # Add the requested hybrid group (OQS name first, IANA name second)
        oqs_name = _OQS_GROUP_NAMES.get(self.kem_algorithm)
        iana_name = _HYBRID_GROUPS.get(self.kem_algorithm)

        if oqs_name:
            groups.append(oqs_name)
        if iana_name and iana_name not in groups:
            groups.append(iana_name)

        if self.fallback_classical:
            groups.extend(["X25519", "P-256"])

        return groups


def check_hybrid_support() -> dict[str, Any]:
    """Report what the linked OpenSSL provides for TLS hybrid key exchange.

    Returns a dict with:
        openssl_version:  OpenSSL version string
        oqs_provider:     always False; this function does not load providers
        hybrid_groups:    the RFC 10024 groups built into OpenSSL 3.5 and later, else empty
        recommendation:   Human-readable recommendation

    The answer comes from the OpenSSL version. A build or a system configuration can
    still disable a group, and only a handshake shows what was negotiated.
    """
    built_in = ssl.OPENSSL_VERSION_INFO[:2] >= _NATIVE_HYBRID_OPENSSL
    if built_in:
        recommendation = (
            f"{ssl.OPENSSL_VERSION} implements the hybrid groups of RFC 10024 and offers "
            "X25519MLKEM768 by default. Leave the group list at its default unless you have "
            "to restrict it."
        )
    else:
        recommendation = (
            f"{ssl.OPENSSL_VERSION} has no built-in hybrid group. Use OpenSSL 3.5 or later, "
            "or install oqs-provider: https://github.com/open-quantum-safe/oqs-provider"
        )
    return {
        "openssl_version": ssl.OPENSSL_VERSION,
        "oqs_provider": False,
        "hybrid_groups": list(_RFC10024_GROUPS) if built_in else [],
        "recommendation": recommendation,
    }


def _select_groups(ctx: Any, config: HybridTLSConfig) -> bool:  # noqa: ANN401
    """Set hybrid groups through ``ctx.set_groups`` if the context has it. True on success.

    A group list with one unknown name is rejected as a whole, so each spelling of the hybrid
    group is tried on its own. With ``require_hybrid`` no classical group is listed.
    """
    setter = getattr(ctx, "set_groups", None)
    if setter is None:
        return False
    use_classical = config.fallback_classical and not config.require_hybrid
    classical = ["X25519", "P-256"] if use_classical else []
    spellings = [
        name
        for name in (
            _HYBRID_GROUPS.get(config.kem_algorithm),
            _OQS_GROUP_NAMES.get(config.kem_algorithm),
        )
        if name and name != config.kem_algorithm
    ]
    for hybrid in spellings:
        groups = [hybrid, *classical]
        # CPython takes a colon-separated string; some other bindings take a list.
        for value in (":".join(groups), groups):
            try:
                setter(value)
            except TypeError:
                continue
            except (ssl.SSLError, ValueError):
                break
            return True
    return False


def configure_hybrid_context(
    ctx: ssl.SSLContext,
    config: HybridTLSConfig | None = None,
) -> ssl.SSLContext:
    """Configure an ssl.SSLContext for hybrid key exchange.

    This modifies the context in-place and also returns it for chaining.

    Args:
        ctx:    An ssl.SSLContext to configure. You create this with
                ssl.create_default_context() or ssl.SSLContext().
        config: HybridTLSConfig. If None, uses default (X25519+ML-KEM-768
                with classical fallback).

    Returns:
        The modified ssl.SSLContext.

    Raises:
        ssl.SSLError: if ``config.require_hybrid`` is True and no hybrid group could be
                      selected on this context.

    The minimum TLS version of the context is set to ``config.min_tls_version``. If the
    context has a ``set_groups`` method that accepts a hybrid group, that group is selected,
    followed by X25519 and P-256 unless ``require_hybrid`` is True or ``fallback_classical``
    is False. Otherwise the groups are left exactly as they were and a warning is issued.

    Example::

        import ssl
        from quantum_safe.protocols.tls import configure_hybrid_context

        ctx = configure_hybrid_context(ssl.create_default_context())
        # With OpenSSL 3.5+ the context offers X25519MLKEM768 first.
    """
    if config is None:
        config = HybridTLSConfig()

    # Enforce minimum TLS version — never go below 1.3
    ctx.minimum_version = config.min_tls_version

    if _select_groups(ctx, config):
        return ctx

    if config.require_hybrid:
        raise ssl.SSLError(
            "Hybrid TLS is required but no hybrid group could be selected on this context. "
            "Python's ssl module cannot select groups before 3.15; set require_hybrid=False "
            "or configure the groups in OpenSSL."
        )

    default = (
        "OpenSSL 3.5 and later offers X25519MLKEM768 by default"
        if ssl.OPENSSL_VERSION_INFO[:2] >= _NATIVE_HYBRID_OPENSSL
        else f"{ssl.OPENSSL_VERSION} offers no hybrid group by default"
    )
    warnings.warn(
        f"No hybrid group could be selected on this context, so its groups were left "
        f"unchanged; {default}.",
        stacklevel=2,
    )
    return ctx


def get_hybrid_group_name(kem_algorithm: str) -> str:
    """Return the TLS group name for a given hybrid KEM algorithm.

    Useful when configuring TLS in environments that accept group names
    directly (e.g. Go's tls.Config.CurvePreferences, nginx ssl_ecdh_curve).

    Args:
        kem_algorithm: e.g. "X25519+ML-KEM-768"

    Returns:
        IANA TLS group name, e.g. "X25519MLKEM768"

    Raises:
        ValueError: if the algorithm is not a known TLS group
    """
    name = _HYBRID_GROUPS.get(kem_algorithm)
    if name is None:
        raise ValueError(
            f"No TLS group name for KEM algorithm '{kem_algorithm}'. "
            f"Known mappings: {dict(_HYBRID_GROUPS)}"
        )
    return name
