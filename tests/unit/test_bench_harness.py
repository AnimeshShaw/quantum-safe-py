"""The benchmark harness must measure what its labels say (issues #17, #18 and #19)."""

from __future__ import annotations

import pytest

from tests.bench import bench_kem, paper_numbers
from tests.bench.bench_stats import trim_tails


@pytest.mark.parametrize(
    ("count", "kept"), [(5, 5), (10, 10), (99, 99), (100, 98), (1000, 980), (3000, 2940)]
)
def test_trim_removes_at_most_one_percent_from_each_tail(count: int, kept: int) -> None:
    samples = [float(i) for i in range(count)]
    trimmed = trim_tails(samples)
    assert len(trimmed) == kept
    removed = (count - kept) // 2
    assert trimmed[0] == float(removed) and trimmed[-1] == float(count - 1 - removed)


def test_a_burst_with_a_failing_worker_raises() -> None:
    calls = []

    def worker() -> None:
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError("decapsulation failed")

    with pytest.raises(RuntimeError, match="decapsulation failed"):
        bench_kem.run_burst(8, worker)


def test_mock_pqc_rows_do_no_classical_work(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives.asymmetric import x25519

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a row labelled as ML-KEM ran X25519")

    operations = bench_kem.mock_pqc_operations()
    monkeypatch.setattr(x25519.X25519PrivateKey, "generate", forbidden, raising=False)
    monkeypatch.setattr(x25519.X25519PrivateKey, "from_private_bytes", forbidden, raising=False)
    assert [label for label, _ in operations] == ["keygen", "encapsulate", "decapsulate"]
    for _, operation in operations:
        operation()


def test_overhead_subtracts_every_primitive_the_hybrid_operation_performs() -> None:
    # X25519 keygen 20, exchange 30; ML-KEM 5, 6, 7; hybrid 35, 66, 47.
    times = {
        "x_kg": 20,
        "x_dh": 30,
        "m_kg": 5,
        "m_en": 6,
        "m_de": 7,
        "h_kg": 35,
        "h_en": 66,
        "h_de": 47,
    }
    runs = [
        {
            paper_numbers.K[key]: {
                "median_us": value + step / 100,
                "p95_us": value,
                "p99_us": value,
                "cov_pct": 1.0,
            }
            for key, value in times.items()
        }
        for step in range(3)
    ]
    for run in runs:  # the independently timed rows that the function cross-checks against
        for operation in ("keygen", "encapsulate", "decapsulate"):
            run[f"HybridKEM {operation} (Real ML-KEM-768)"] = {"median_us": 50.0}
    out = paper_numbers.decomposition(runs)
    # encapsulation also generates an ephemeral X25519 key: 66 - 20 - 30 - 6 = 10
    assert out["overhead_keygen"]["median"] == pytest.approx(10, abs=0.05)
    assert out["overhead_encapsulate"]["median"] == pytest.approx(10, abs=0.05)
    assert out["overhead_decapsulate"]["median"] == pytest.approx(10, abs=0.05)
    # the classical exchange is two key generations and two exchanges
    assert out["handshake_classical"]["median"] == pytest.approx(100, abs=0.05)
