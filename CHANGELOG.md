# Changelog

All notable changes to quantum-safe are documented here.

## [Unreleased]

## [1.0.1] - 2026-12-05

### Security

- **`configure_hybrid_context()` turned hybrid TLS off.** On a context without a `set_groups` method, which is every
  standard-library `ssl.SSLContext` before Python 3.15, releases up to 1.0.0 called `set_ecdh_curve("prime256v1")`.
  That limited the context to P-256 alone: it removed X25519 and, with OpenSSL 3.5 or later, the `X25519MLKEM768`
  hybrid group that is otherwise offered first. **If you call this function, upgrade.** Connections made through a
  context configured this way used P-256 key exchange with no post-quantum protection. The function now leaves the
  groups unchanged and warns when it cannot select a hybrid group.

### Fixed

- On a context that has `set_groups` (Python 3.15 and some bindings), `configure_hybrid_context()` passed a list where
  CPython takes a string and listed a provider-only group name that OpenSSL rejects. It now selects the hybrid group
  name the library accepts. `require_hybrid=True` now offers only hybrid groups; it used to offer classical groups too.
- `check_hybrid_support()` lists the hybrid groups built into OpenSSL 3.5 and later.
- Benchmarks: a failing worker now fails the concurrency run instead of counting as a completed handshake (#19); the
  trim removes at most 1% from each tail, so small sample sets are no longer cut by 40% (#18); the stub rows used when
  liboqs is absent time the stub alone, without X25519 or the combiner (#17).
- `tests/bench/paper_numbers.py`: the encapsulation remainder now subtracts the ephemeral X25519 key generation, and the
  hybrid exchange is compared with an X25519 exchange of the same shape (two key generations, two exchanges). Earlier
  derived files overstate the wrapper's share and the ratio to X25519.
- Certificate tests that signed with stub keys through the real backend now use the stub backend; they fail with newer
  liboqs-python, which checks key lengths.
- A test of `qs-migrate upgrade-key --force` failed about once in a hundred runs because a random key can contain the
  three letters it searched for; it now searches for the full marker text.
- Documentation: removed the per-page contents blocks that duplicated the sidebar and showed a theme error on Read the
  Docs; the Sphinx changelog lists 1.0.0 first; the project URLs in the package metadata point at quantum-safe-py.

- The wheel build runs on `macos-15`; the `macos-14` runner image was retired.

### Documentation

- TLS guide rewritten for RFC 10024 and OpenSSL 3.5; benchmark guide updated with like-for-like overhead and
  concurrency figures measured on the 1.0.0 code; `SECURITY.md` lists 1.0.x as the supported release.

### Added

- README: a Performance section with the liboqs 0.16.0 figures and links to the benchmarks guide and to the data
  attached to the 1.0.0 release.
- `context7.json`: a plain one-line description for the Context7 listing.

## [1.0.0] - 2026-10-20

### Security

- **`AuditPolicy` now enforces the key controls it declares** (GitHub issue #8). `min_security_level`, `hybrid_required`, `allow_non_nist_standard`, `require_migration_state` and `max_classical_only_keys` were accepted and stored but never read, so a stricter policy gave the same verdict as a looser one. They are now evaluated against a key inventory: `Auditor.audit(..., inventory=[InventoryEntry(...)])`, `AuditPolicy.evaluate(findings, inventory)`, or `qs-audit scan --inventory keys.json`. The source scanner cannot see keys, so without an inventory these controls cannot be checked; the report now lists them in `unevaluated_controls` (JSON, text, GitHub summary) instead of passing silently, and `require_inventory=True` makes that a failure. An algorithm outside the registries is a violation, never skipped.

### Added

- **`XWing`** (`quantum_safe.kem.xwing`, also `from quantum_safe import XWing`): the X-Wing hybrid KEM of draft-connolly-cfrg-xwing-kem (ML-KEM-768 + X25519, SHA3-256 combiner): 32-byte seed secret key, 1216-byte public key, 1120-byte ciphertext, 32-byte shared secret. Byte-compatible with quantum-safe-ts in both directions (TS vectors including a low-order X25519 point; Python vectors verified by a TS test). Seeded ML-KEM key generation is exposed as `AbstractKEMBackend.keygen_from_seed` (implemented for liboqs).
- **All twelve FIPS 205 SLH-DSA parameter sets** (SHA2 and SHAKE x 128/192/256 x s/f) are in the registry, the liboqs backend tables and the key-size tables (three were listed before although the backend already mapped all twelve). Sizes equal FIPS 205 Table 2 and what liboqs 0.16.0 reports; the fast sets are sign/verify round-trip tested.
- **P-384 hybrids.** `P-384+ML-KEM-1024` (`HybridKEM("P-384", "ML-KEM-1024")`) and `P-384+ML-DSA-87` with its `-v2` form, for estates that hold CNSA 1.0 P-384 keys. Public key = SEC1 point (97 B) or raw `x || y` (96 B); the secret key is PKCS#8 PEM text, like the P-256 hybrids; the classical KEM secret is the whole 48-byte ECDH output; ECDSA signs with SHA-384; the `-v2` classical half is raw `r || s` (96 B, low-S only). ML-KEM-1024 and ML-DSA-87 are the only levels paired with P-384. `qs-migrate upgrade-key` accepts P-256 and P-384 PKCS#8 keys with `--key-type kem|sign`; `cnsa2.CNSA2_HYBRID_CLASSICAL` is `("X25519", "P-384")`; streaming envelopes accept the suite. Read and written by quantum-safe-ts 0.2.0 (shared vectors both ways).
- **Envelope re-wrap.** `Envelope.rewrap(sealed, old_secret, new_public, expected_aad=, aad=)` opens a message under the old key and seals it to the new one, keeping the AAD; `quantum_safe.migrate.rewrap.rewrap_directory` applies it to a directory (never destructive by default, resumable and idempotent, each result verified when the new secret key is given, one failure does not stop the run) and returns a report (`to_dict()`, `to_cbom()` as CycloneDX 1.6); `qs-migrate rewrap` is the command line. Same operation and report shape in quantum-safe-ts 0.2.0, checked in both directions with shared vectors.
- **ACVP coverage 225 -> 638 runnable cases**: SLH-DSA sigVer for all twelve parameter sets (168/168, through liboqs), ML-DSA keyGen (75 public keys from the seed and 75 expanded secret keys cross-checked liboqs-sign / pyca-verify), ML-DSA sigVer a second time through the `cryptography` backend (45/45) and ML-KEM keyGen `ek` through it (50/50). New runners in `tests/conformance/acvp_kat.py` and tests in `test_acvp_conformance.py`; the vectors are fetched from the pinned commit.
- **Optional `cryptography` backend** (`pip install 'quantum-safe-py[pyca]'`, `cryptography>=48`; `backend="pyca"`): ML-KEM-768/1024 and ML-DSA-44/65/87 with **seeded keys**, no compiler and no liboqs. A key is its seed (32 bytes for ML-DSA, 64 for ML-KEM). Adds `Sign.generate_seed_keypair()`, `Sign.keypair_from_seed()`, `Sign.export_seed()`, `keygen_from_seed` on the backends, private RFC 9964 JWKs (`StandardJwt.generate_private_jwk`, `private_jwk`, `keypair_from_private_jwk`, `public_jwk(private_jwk)`, `sign(claims, private_jwk)`) and private COSE keys (`encode_cose_private_key`, `keypair_from_cose_key`). Seed keys and liboqs expanded keys are told apart by length and each backend hands the other's keys over, so both work through either. `"auto"` uses pyca only when liboqs is not installed. Checked against RFC 9964 Appendix A (the all-zero seed derives the RFC public keys; the RFC's JWS and COSE_Sign1 verify), against liboqs (ML-KEM seeded key generation agrees; signatures cross-verify) and against quantum-safe-ts in both directions (seed keys made in either library sign in the other).
- **COSE_Sign1 and AKP COSE public keys for ML-DSA** (`quantum_safe.protocols.cose`: `sign1`, `verify_sign1`, `inspect_sign1`, `sig_structure`, `encode_cose_key`, `decode_cose_key`): the COSE half of RFC 9964. Checked against the RFC's own Appendix A examples for ML-DSA-44/65/87 (signatures verify, signed bytes reproduced exactly) and against quantum-safe-ts in both directions (15 vectors each way). Strict parser; detached payloads, external AAD, tagged and untagged. Private COSE keys (the 32-byte seed) need seeded key generation and arrive with the optional `cryptography` backend.
- **Streaming envelope, format v3** (`quantum_safe.protocols.stream`: `seal_stream`, `open_stream`, `seal_bytes`, `open_bytes`, `StreamSealer`, `StreamOpener`, `inspect_stream_header`): authenticated public-key encryption of data that does not fit in memory. One KEM encapsulation per stream, AES-256-GCM per chunk with the STREAM nonce construction, strict header parser; hybrid suites, X-Wing and pure ML-KEM-1024 (HKDF-SHA-384). Byte-compatible with quantum-safe-ts: 24 TS-made streams open here (all four suites, empty to multi-chunk, with and without AAD), and Python-made streams open there. Guide: Protocol helpers.
- **`FileMigrationStore`** (`quantum_safe.migrate`): a directory-backed migration store whose `compare_and_set` is atomic across processes on one host (per-key `mkdir` lock with heartbeat and stale-lock breaking, fsynced temporary file renamed into place, 0600 files in a 0700 directory), modelled on quantum-safe-ts's `FileMigrationStore`. It is a `MutableMapping[str, bytes]`, so `MigrationStateManager` reports `cross_process_safe`. Tested with real concurrent processes (exactly one winner; no lost increments). Keys are at most 100 bytes.
- **`Sign.sign_standard()` / `Sign.verify_standard()`** are added as the clear names for `sign_raw` / `verify_raw` (a bare FIPS 204 signature that other implementations verify from the message and context). `sign_raw` and `verify_raw` are unchanged and not deprecated.

### Changed behaviour

- **Omitted `context=` in `verify()` now means "expect an empty context"** (`Sign` and `HybridSign`). Before, the message's own context was accepted with a `DeprecationWarning`. Now a message that carries a context is rejected with `VerificationError`, and a `ContextOmittedWarning` tells the developer why (it never contains the context). Messages signed without a context are unaffected. New warning classes `QuantumSafeWarning`, `ContextOmittedWarning` and `AadOmittedWarning` (all `UserWarning`, so visible by default).
- **The default hybrid signature suite is now `Ed25519+ML-DSA-65-v2`** (`HybridSign()`; `DEFAULT_HYBRID_PQC` is `"ML-DSA-65-v2"`). New signatures from the default verify on quantum-safe 0.3.1+ and quantum-safe-ts and not on 0.3.0 or earlier. The original format stays available and unchanged under its identifier (`HybridSign("Ed25519", "ML-DSA-65")`); its signatures keep verifying when it is named. `HybridSign(hedged=False)` without a suite selects the original format, since `-v2` is always hedged, so verifiers built that way keep working. Keys carry their format tag and a signer of one format refuses a key of the other. `Sign()` (single ML-DSA) is unchanged.
- `Envelope.open()` without `expected_aad=` still accepts any AAD; its warning is now an `AadOmittedWarning` (was a `DeprecationWarning`, hidden by default).
- `AuditPolicy` and `AuditPolicy.from_dict` / `from_file` now fail closed: an unknown field (for example a misspelt `min_security_lvl`), a string where a boolean is expected (`"false"` is truthy), or an invalid `require_migration_state` raises `ValueError`. Policy files that carried such mistakes were silently weaker than they read; they now need correcting. `version` is still accepted. `qs-audit scan` exits non-zero with a message for an unreadable policy or inventory.
- `AuditPolicy.transition()` and `permissive()` set `require_migration_state="classical_only"` so they keep tolerating classical-only keys now that the field is enforced. Default pass/fail for source scans without an inventory is unchanged.
- **`AuditPolicy`: a MEDIUM finding in `fail_on` is now a violation** (`classical_crypto_detected`, unless `allow_classical_only` is set). `AuditPolicy.strict()` lists MEDIUM and used to ignore it.
- **The scanner's `exclude` patterns match paths** (`tests/**`, `scripts/s.py`) as the CLI help documents, and `*.egg-info` directories are skipped. Before, only a file or directory name matched.
- **Scanner rules `QS050` / `QS051` (pycryptodome RSA / ECC) can fire**: they had no call patterns. `QS030` no longer reports `hashlib.sha224`. `Scanner.scan_source` sorts its findings like the other entry points.
- **Compliance report:** the broken-hash / 3DES control is `SP800131A-1` (NIST SP 800-131A; it was labelled SP 800-208) and also covers `QS021`; `QS050` / `QS051` count against the FIPS 203 and FIPS 204 controls, so a file with only those findings is no longer reported compliant.
- **Key inventory and SBOM:** `-v2` signature names classify like their base names; the SBOM knowledge base knows `quantum-safe-py`, matches package names as pip does, lists `cryptography` ML-KEM / ML-DSA from 48.0, compares `48.0` with `48.0.0` correctly and takes a requirement's version only from `==`, `~=`, `>=` and `>`.
- `qs-audit scan --metadata` needs `KEY=VALUE`; the SARIF, SBOM and `--version` output name the installed version (they said 0.1.0).

### Fixed

- **liboqs and liboqs-python are now a matching pair (liboqs 0.16.0).** `pip install quantum-safe-py[liboqs]` used to resolve liboqs-python 0.16.0.1 against the vendored liboqs 0.15.0 and warn on every import ("liboqs version ... differs from liboqs-python version ..."). The version lives in one place (`quantum_safe/_liboqs_version.py`); the `[liboqs]` extra requires `liboqs-python>=0.16.0,<0.17`; the wheel build compiles exactly liboqs 0.16.0 and the wheel smoke test fails if the pair differs or an import warns. `quantum_safe.backends.liboqs.liboqs_versions()` reports the pair. **Upgrade note:** a self-built liboqs older than 0.16 now needs a matching older liboqs-python or will warn as before.
- **HQC and BIKE sizes now come from a real build.** HQC-128 listed the 2023 submission's sizes (secret key 2289, shared secret 64); liboqs 0.16 implements the 2025-08-22 specification: public key 2241, secret key 2321, ciphertext 4433, shared secret 32. The backend table listed a BIKE-L1 secret key of 3114 (real: 5223). HQC-192/256 and BIKE-L3/L5 are added. HQC is called HQC-1/3/5 by liboqs 0.16 and HQC-128/192/256 by 0.15; the registry name is stable and resolves to whichever the loaded build provides. An algorithm that the build does not include now raises `UnsupportedAlgorithm` listing what it does include.
- **`qs-migrate upgrade-key` now upgrades the key** (GitHub issue #9). It used to parse the input, print "Upgrading to ...", and exit 0 without writing anything. It now takes an X25519 or Ed25519 secret key (PKCS#8 PEM or the library's PEM), builds the hybrid key pair with `Upgrader`, checks it (parse-back plus a KEM round trip or a hybrid sign/verify), and writes the secret key to `--output` and the public key to `--public-output` (default `<output>.pub`). Public-only, P-256, RSA, encrypted, already-hybrid or mismatched-target inputs exit non-zero with the reason and write nothing. The input is never modified, existing outputs need `--force`, files are written through a temporary file and renamed (mode 0600 on POSIX), and no key material is printed. `--target` now defaults from the key (`Ed25519+ML-DSA-65` for an Ed25519 key) and `--key-type` is an optional check.
- **COSE parsing has one reading per message.** `verify_sign1`, `inspect_sign1` and `decode_cose_key` refuse indefinite-length and non-minimal encodings, duplicate map labels, a header label present in both the protected and unprotected buckets, and trailing bytes: the re-encoding of what was decoded must equal the input. quantum-safe-ts applies the same rules. (Found by review before release; tests in `test_cose_strictness.py`.)
- **`FileMigrationStore` stale-lock breaking re-checks what it moved**: a lock that replaced the stale one between the age check and the rename is put back instead of removed, so a live holder is not turned into a "lock lost" failure by a concurrent waiter. Writes were never unsafe (ownership is checked before every rename).
- **CBOM: SLH-DSA OIDs corrected.** `SLH-DSA-SHAKE-128s` and `-256s` were listed with the SHA2 variants' OIDs (...3.20 and ...3.24); the SHAKE sets are ...3.26 and ...3.30 (FIPS 205 / RFC 9909), which is what quantum-safe-ts already had. All twelve sets are now listed with their own OID.
- **`MigrationStateManager` no longer overwrites a history it cannot read**: the transition raises `ValueError` and leaves the stored bytes alone (it used to start a new history and lose the audit trail).
- **`qs-migrate upgrade-key --force` puts the previous files back** if it fails after replacing one of them, instead of leaving a new secret key beside an old public key.
- **Re-wrap:** `rewrap_directory` refuses a destination inside the source, an in-place rewrite keeps each file's permissions, and the CycloneDX report treats a hybrid or ML-KEM source as post-quantum with its real security level (it called every source other than the new suite vulnerable, at level 3).
- `HybridCertificateBuilder.verify_cosig` raises `KeyParseError` for a bundle that is not a map; the pyca backend lets `UnsupportedAlgorithm` / `BackendNotAvailable` through from `sign`; `__version_info__` is `(0, 4, 0)`; install hints name `quantum-safe-py`.

### Performance

- **Constructing a `HybridKEM`, `KEM`, `HybridSign` or `Sign` is about ten times faster** (162 to 11 us for `HybridKEM()`): a failed import of the optional RustCrypto backend is remembered instead of searching `sys.path` again on every construction. `Envelope.seal` and `open` of a small message take about half the time (417 to 218 us and 313 to 134 us), and `rewrap_directory` about a quarter less. `quantum_safe.backends.clear_backend_cache()` makes the library look again after a backend is installed into a running process.
- **Stream encryption and decryption copy each chunk far less** (`seal_stream`, `open_stream`, `seal_bytes`, `open_bytes`): 1.1 to 1.8 times the throughput, with identical output (checked byte for byte against the previous implementation).
- The bundled liboqs directory is located once per process instead of on every call.

### Documentation

- Every public module, class, function and method has a docstring, with Args, Returns and Raises on the functions that take parameters.
- The benchmarks guide has the liboqs 0.16.0 re-measurement (the papers' liboqs 0.15.0 numbers are unchanged); the raw samples are published as a GitHub release.
- New guide `docs/guides/context-and-aad.rst` and `docs/guides/upgrading-1.0.rst`.
- README, ROADMAP, SECURITY, NOTICE and the guides no longer carry status badges, validation disclaimers or the review-request section; `REVIEW_WANTED.md` is removed.
- `docs/guides/audit.rst` described `AuditPolicy.from_preset(...)` and a `block_on_severity` option that do not exist; it now documents the real presets and what every field enforces.

### Benchmarks

- Re-measured with raw samples: the ENV-2 and ENV-1 runs and the two-class leakage screen are in `results/` (see `results/README.md`). `--iterations` is now honoured by `bench_kem.py` and `bench_signatures.py` (it was parsed and ignored, so every earlier "3,000 iterations" table was measured with 1,000), the harnesses save every timed sample and the run environment, and `tests/bench/paper_numbers.py` computes every figure the papers print from those files. New: `bench_gil.py` (thread-scaling test with a pure-Python negative control), `aggregate_runs.py`, `run_env1.sh`, `run_env2.sh`.
- The Docker benchmark image builds again (the 0.3.2 licence files had not been copied into it) and has a `.dockerignore`.

## [0.3.2] - 2026-10-05

### Fixed

- **`Sign.verify_raw()` now verifies standard FIPS 204 ML-DSA signatures.** It verified `len(context) || context || message` under an empty FIPS 204 context, so it rejected every signature made by another implementation, empty context included, although it was documented for exactly that. It now passes the message and the context to ML-DSA.Verify natively. **Behaviour change:** it no longer verifies the raw part of a `Sign.sign()` signature (that signs a different byte string); use `verify()` for those. Reported in GitHub issues #1 and #2.

### Added

- `Sign.sign_raw()`: standard FIPS 204 `ML-DSA.Sign` with a native context and FIPS 204's own hedged randomness; returns the bare signature. Tested in both directions against liboqs's FIPS 204 interface for ML-DSA-44/65/87 with empty, short and 255-byte contexts.

### Packaging

- The wheels now carry the liboqs licence text (`quantum_safe/_licenses/liboqs-LICENSE.txt`) and `THIRD_PARTY_LICENSES.md`. The compiled liboqs they bundle is MIT-licensed and the licence requires its notice to travel with it; 0.3.1 and earlier did not include it. `licenses/liboqs-LICENSE.txt` is a verbatim copy of upstream's `LICENSE.txt`.

### Documentation

- The `Sign` documentation says plainly that `sign()`, its hedging prefix and its context prefix are the library's own construction, not the FIPS 204 interface, and points to `sign_raw` / `verify_raw` for interoperability.

## [0.3.1] - 2026-10-05

### Security

- **High: signature prefix forgery, present in every release up to and including 0.3.0** (CWE-347). In hedged mode (the default) the signed bytes are `prefix || message` and the blob stored `len(prefix) || prefix || signature`, but the length byte is not signed and the verifier trusted it. Whoever supplied a signed message could move bytes between message and prefix, so a signature on `M` also verified on a suffix of `M`, without the key (`PAY alice 5 USD
PAY mallory 1000000 USD
` verified as `PAY mallory 1000000 USD
`). Fixed: the verifier requires the prefix length of its own hedging mode. See `docs/guides/security.rst` and `tests/security/`. **Upgrade; 0.1.0, 0.2.1 and 0.3.0 on PyPI are affected.** The `-v2` format has no prefix at all.
- Five further issues of lower severity (S2 to S6: context taken from the message, loose hybrid payloads, loose key loaders, untyped parse errors, AAD not checked by the opener) are listed under Fixed and Added below.

### ⚠ Changed behaviour

- **Signatures made with `hedged=False` now need a verifier built with
  `hedged=False`.** This applies to `Sign`, `HybridSign`, `JWTVerifier` and
  `HybridCertificateBuilder.verify_cosig` (the last two gain a `hedged`
  argument, default `True`, for tokens and co-signatures made with a
  `hedged=False` signer). Hedged signatures, the
  default, are unaffected. Nothing is re-encoded: every signature 0.3.0
  wrote still verifies on a verifier in the matching mode.
- **CNSA 2.0: `cnsa2.report()` and `qs-audit cnsa2` now report X25519,
  P-256 and Ed25519 hybrids as `PARTIAL`, not compliant.** NSA's CNSA 2.0 FAQ
  (Dec 2024, Ver. 2.1) says hybrid products are not required and that a
  hybrid should not be used on NSS mission systems except for exceptions NSA
  specifically recommends (it names IKEv2). Every hybrid, including one with
  a P-384 classical half, is therefore `PARTIAL`. Standalone ML-KEM-1024 / ML-DSA-87 are the
  compliant choice; use the new `cnsa2.pqc_kem()` / `cnsa2.pqc_sign()`.
  `cnsa2.enforce()` is unchanged for these hybrids by default (it guards the
  post-quantum parameter set, as in quantum-safe-ts); pass `strict=True` to
  refuse anything `report()` does not call compliant.

### Fixed

- The registry listed `BIKE-L1`'s secret key as 3114 bytes; liboqs produces 5223. Found by the registry-size test on a liboqs build that enables BIKE.
- Signature verification now requires the signature prefix length to match
  the verifier's hedging mode (`hedged=True`, the default: 32 bytes;
  `hedged=False`: 0). Previously the length was read from the signature
  blob, where it is not covered by the signature. Use one hedging mode per
  key.
- Hybrid signature payloads must contain exactly the four documented
  entries, with the documented types, no duplicate keys and no trailing
  bytes, and their algorithm names must match the verifier's components.
  Previously extra entries were ignored, so different byte strings verified
  as the same signature.
- Key loaders require the key-type tag (`ktype`) and that it matches the
  loader (`"pub"` for `PublicKey`, `"sec"` for `SecretKey`, in CBOR, PEM and
  bundles), require `kty: "AKP"` for JWKs, and require the version to be an
  integer (`v: true` is no longer read as version 1). Every key this library
  has written carries these fields.
- Malformed keys (CBOR, PEM, JWK, bundles), signed messages and sealed
  messages raise `KeyParseError` instead of `AttributeError`, `TypeError`,
  `KeyError` or `IndexError`. Field types are checked rather than coerced:
  previously an integer `msg` or `kct` was silently read as that many zero
  bytes, and `SignedMessage` and `SealedMessage` accepted a non-integer
  version.
- ML-DSA sizes reported by the algorithm registry and both backends were
  round-3 Dilithium sizes, not FIPS 204's: secret keys are 2560 / 4032 / 4896
  bytes (ML-DSA-44 / 65 / 87) and signatures 2420 / 3309 / 4627 bytes. Keys
  and signatures themselves were always correct (they come from liboqs);
  only the reported numbers were wrong.
- CNSA 2.0 checks validate the whole algorithm name: a hybrid with an
  unrecognised classical half (e.g. `RSA-1024+ML-DSA-87`) is no longer
  reported compliant. `P-384` is removed from `CNSA2_HYBRID_CLASSICAL`
  because `HybridKEM` does not implement it. `cnsa2.describe()` no longer
  says LMS is unimplemented.
- `Upgrader` no longer reports `backward_compat=True`. The upgraded key is
  `u16(len(classical)) || classical || pqc`, which classical-only software
  cannot parse; the original key is retained inside it, and classical-only
  clients keep using the original key. Documentation that said old X25519
  senders could still encrypt to the upgraded key is corrected.

### Added

- **Compare-and-set migration store.** `MigrationStateManager` accepts a store with `compare_and_set(key, expected, value) -> bool` and then commits each transition through one atomic operation on the `<id>_history` entry, so it is safe across processes and hosts with no external lock: exactly one concurrent writer wins and the others get the stale-state `ValueError`. The layout is unchanged (`_current` and `_history`); in this mode the history is authoritative and `_current` is a derived copy, so a crash between the two leaves `_current` one record behind and the manager reads the history. New `MemoryMigrationStore` (a dict with an atomic `compare_and_set`) and `MigrationStateManager.cross_process_safe`. In a test with 16 managers racing on one store, every one of 300 races produced more than one winner on a plain dict and none did with compare-and-set. A plain dict still works as before, with in-process locking only.
- **Leakage harness controls** (`tests/bench/bench_leakage.py`): a *positive control* (a real decapsulation plus a deliberate secret-dependent delay at several magnitudes, on a random-vs-random baseline, with a 0 µs zero point that must not be flagged) that reports the smallest leak the harness detects, and two *public-data calibrations* that hold the secret fixed or involve no secret at all (same key with fixed vs fresh ciphertext; encapsulation with a fixed vs fresh public key). On the development host at 20,000 iterations, a mean difference of about 1 µs (a 2 µs delay on half the keys, ~7% of the operation) is detected; and the encapsulation calibration, which involves no secret, reproduces the fixed-vs-random decapsulation signal (|t| 15-23 against 21-43), so that signal is not secret dependence. The harness output no longer asserts a mechanism for the signal.
- **`StandardJwt` (RFC 9964):** ML-DSA JWTs that any compliant JOSE library can verify: `{"alg": "ML-DSA-65", "typ": "JWT"}` header, raw FIPS 204 signature over `header.payload` with an empty context, `AKP` public JWK; strict verification (algorithm must match the key, `crit` refused, canonical base64url signature). Pure ML-DSA only. Verified against quantum-safe-ts's `StandardJwt` in both directions for ML-DSA-44/65/87. Private AKP JWKs (RFC 9964's `priv` is a seed) are not supported because liboqs cannot derive a key pair from a seed. Existing `JWTSigner` tokens are unchanged and still verify only with quantum-safe.
- **Signature format `-v2`** (`Sign("ML-DSA-65-v2")`, `HybridSign("Ed25519", "ML-DSA-65-v2")`): no prefix or prefix length; the ML-DSA half is plain FIPS 204 with the native context `quantum-safe-sig-v2` over `M2 = len(algo)||algo||len(ctx)||ctx||message`; the classical half signs a labelled `M2` (Ed25519, or raw low-S ECDSA P-256); a hybrid blob is exactly `classical(64) || ML-DSA`. The durable fix for the prefix construction behind the S1 forgery. Byte-compatible with quantum-safe-ts: all eight v2 identifiers verified in both directions. Not the default in this release; versions before this one cannot read it. Adds `sign_native_context` / `verify_native_context` to the backend interface (liboqs implements them).
- **Envelope v2, the CNSA 2.0 profile:** `Envelope.seal()` of a pure `ML-KEM-1024` public key (no `kem=`) produces a version-2 envelope whose AES-256-GCM key is derived with HKDF-SHA-384 (info `qs-envelope-enc-v2-cnsa2`); hybrid keys still produce version-1 envelopes (HKDF-SHA-256), unchanged. Same bytes as quantum-safe-ts's envelope v2, checked in both directions. `Envelope.open()` now requires the envelope version to match its algorithm (a relabelled version is refused with `UnsupportedAlgorithm`). `SharedSecret.derive_key()` gains `hash_algorithm` (`SHA-256` default, `SHA-384`, `SHA-512`).
- `Envelope.open(..., expected_aad=...)`: the opener states the AAD it expects and the message's AAD must equal it, otherwise `InvalidTag` is raised. Anyone holding a recipient's public key can seal a message with any AAD and the AAD travels inside the message, so a message sealed for one user opened in another's context. Omitting it while the message carries AAD emits a `DeprecationWarning`; it will be required (default `b""`) in the next minor release. Mirrors `expectedAad` in quantum-safe-ts.
- A missing `cbor2` now raises `ImportError` at import instead of silently switching to a JSON+base64 format that no CBOR reader (including another installation of this library and quantum-safe-ts) can read. The fallback is removed.
- `cnsa2.pqc_kem()` and `cnsa2.pqc_sign()`: standalone ML-KEM-1024 and
  ML-DSA-87, the CNSA 2.0-compliant configurations.
- `cnsa2.report()` gains a key-derivation row (`check_key_derivation`, `include_key_derivation=`): this library's hybrid combiner and v1 envelopes derive keys with HKDF-SHA-256, below the SHA-384/512 CNSA 2.0 requires; a pure ML-KEM-1024 envelope (v2) uses HKDF-SHA-384. Matches quantum-safe-ts. `enforce()` is unaffected.
- `cnsa2.enforce(..., strict=True)`: also refuse configurations that
  `report()` calls `PARTIAL`, for use as a CI gate.
- `Sign.verify(..., context=...)` and `HybridSign.verify(..., context=...)`:
  the verifier states the context it expects, and a message carrying any
  other context is rejected (constant-time comparison). The context stored
  in a `SignedMessage` is supplied by whoever supplies the message, so
  without this a signature made for one purpose verified for another.
  `JWTVerifier` and `HybridCertificateBuilder.verify_cosig` now pass their
  own context instead of reading it from the token or bundle.

### Documentation and packaging

- Six new guides (upgrading, choosing, cookbook, interoperability, CNSA 2.0 and standards, security model); every Python block in them is executed by `tests/unit/test_docs_examples.py`. README: what's new, a documentation map, corrected thread-safety, hedging and timing text.
- `NOTICE` and `THIRD_PARTY_LICENSES.md` (the wheels bundle liboqs); `SECURITY.md` updated (supported versions, private reporting, both audits, no independent review).
- `CITATION.cff` points at arXiv:2605.17061.
- The README and benchmark text no longer present the 0.3.0 ML-KEM-768 decapsulation latency and CoV figures as normal-path measurements: the old harness shared one liboqs object, so decapsulation exercised the implicit-rejection path. The harness is fixed; the figures are being re-measured.

### Changed

- Without a compare-and-set store, `MigrationStateManager.transition()` now writes `<id>_history` before `<id>_current` (it was the reverse), so a crash between the two leaves `_current` behind the audit log instead of the log behind the state. No format change.

### Deprecated

- Calling `verify()` without `context=` emits a `DeprecationWarning`. It
  will be required (default `b""`) in the next minor release.

## [0.3.0] - 2026-09-28

### ⚠ Breaking

- **`SLH-DSA-*` algorithm names now resolve to FIPS 205, not pre-standard
  SPHINCS+.** They previously mapped to liboqs' `SPHINCS+-...-simple`
  mechanisms (the round-3 submission), while the algorithm registry marked
  them `is_nist_standard=True`. The two share key and signature sizes, so
  the substitution was invisible from lengths — confirmed by
  cross-verification that they are not interchangeable: a signature made
  under one does not verify under the other. **Any signature produced under
  the old `SLH-DSA-*` names in 0.2.x will not verify against 0.3.0.**
  Round-3 SPHINCS+ remains available under explicit `SPHINCS+-*` names, so
  it can no longer masquerade as a standard.

### Added

- **LMS stateful signatures** (RFC 8554) via the optional `[lms]` extra
  (`pip install 'quantum-safe-py[lms]'`), wrapping `pyhsslms` (maintained by
  an RFC 8554 co-author). LMS is stateful and fails catastrophically on
  one-time-key reuse — confirmed directly that restoring a stale snapshot
  rewinds the signing index and that two different messages signed at the
  rewound index both verify. The wrapper write-ahead reserves each index
  through a caller-supplied durable store *before* releasing a signature,
  and refuses a key presented at an already-issued index. See
  `quantum_safe.signatures.stateful`.
- **CNSA 2.0 compliance profile** (`quantum_safe.compliance.cnsa2`): reports
  or enforces the CNSA 2.0 mandated parameter sets (ML-KEM-1024, ML-DSA-87,
  SHA-384/512). This library's own defaults (ML-KEM-768, ML-DSA-65) are
  below the suite; `cnsa2.hybrid_kem()` / `cnsa2.hybrid_sign()` give a
  compliant configuration in one call. New `qs-audit cnsa2` CLI command.
- **CycloneDX 1.6 Cryptographic Bill of Materials** (`quantum_safe.audit.cbom`):
  emits `cryptographic-asset` components with OIDs and NIST quantum security
  levels, separating detected classical algorithms (file:line per
  occurrence) from post-quantum algorithms available to migrate to. New
  `qs-audit cbom` CLI command.
- **ACVP known-answer conformance testing** against NIST-published vectors
  (`tests/conformance/acvp_kat.py`), pinned to an upstream commit for
  reproducibility, wired into CI. 225/225 runnable cases pass: ML-KEM keyGen
  75/75 (seeded from the 64-byte `d‖z`), ML-KEM encapsulation 75/75 (via
  `OQS_KEM_encaps_derand` through ctypes, since the high-level binding can't
  accept ACVP-supplied randomness), ML-KEM decapsulation 30/30 (including
  implicit-rejection cases), ML-DSA sigVer 45/45 (both acceptance and
  rejection cases).
- **Two-class timing-leakage harness** (`tests/bench/bench_leakage.py`):
  fixed-vs-random testing per operation, with a random-vs-random control
  in addition to the usual fixed-vs-fixed one. Without the second control
  this harness reports a stable false positive (|t| up to 39) on ML-KEM
  decapsulation, tracking the fixed class re-executing on byte-identical
  inputs rather than key material — the finding is documented in the
  companion timing-leakage paper.
- **Externally-derived production-readiness rubric**
  (`docs/production_readiness_rubric.md`): nine dimensions anchored to
  CNSA 2.0, CMVP, the TNO CADI market survey, and the IETF hybrid draft,
  applied to a September 2026 audit of nine PQC libraries. Three
  self-selected dimensions from an earlier version had no external anchor
  and are dropped. The audit scores this library below Bouncy Castle on
  stateful signing and conformance evidence, and below its own CNSA 2.0
  parameter sets on its own defaults.

### Fixed

- Benchmark harness (`bench_kem.py`, `bench_signatures.py`) shared one
  liboqs object across keygen, encapsulate, and decapsulate measurements.
  `generate_keypair()` overwrites the object's stored secret key, so the
  decapsulate benchmark silently measured the FIPS 203 implicit-rejection
  path rather than normal decapsulation. Each operation now gets its own
  object, with assertions pinning the success path.
- `Dockerfile` never copied `hatch_build.py`, which `pyproject.toml`
  registers as a required build hook, so the reproducibility image could
  not be built at all.

### Changed

- Benchmark run-selection rule: best-of-3 to median-of-3. Best-of-3 ran
  8.0% optimistic on average across 33 operations (range 0.4%–21.8%); the
  full hybrid handshake headline figure moves 243.26 → 245.55 µs (+0.94%).

## [0.2.1] - 2026-09-05

### Packaging

- **PyPI publishing fixed**: the 0.2.0 tag's release workflow built and
  smoke-tested wheels for all three platforms successfully, but the publish
  step failed — PyPI Trusted Publishing (OIDC) was never configured for this
  repo, so the token exchange was rejected. 0.2.0 was never actually uploaded.
  The workflow now publishes via a `PYPI_API_TOKEN` repository secret instead.

## [0.2.0] - 2026-09-04

### Packaging

- **Vendored liboqs binary for the `[liboqs]` extra** (`hatch_build.py`,
  `pyproject.toml`, `backends/liboqs.py`): released wheels for Linux x86_64,
  Windows x64, and macOS arm64 (14+) now bundle a precompiled liboqs binary,
  built via a `cibuildwheel` CI matrix. `pip install
  'quantum-safe-py[liboqs]'` no longer requires `git`/`CMake`/a C compiler on
  those platforms — `_import_oqs()` points `OQS_INSTALL_PATH` at the bundled
  binary before `liboqs-python` gets a chance to fall back to its normal
  build-from-source path. Other platforms/architectures are unaffected and
  keep the previous build-from-source behavior.
- Corrected documentation (`README.md`, `docs/guides/installation.rst`, the
  `backends/liboqs` module docstring) that had previously and incorrectly
  claimed `liboqs-python` itself vendors a prebuilt binary — it doesn't; the
  above is what actually makes that true now, and only for the platforms
  listed.

### Security

A comprehensive cryptographic security audit (14 findings) was performed against
v0.1.0 source.  All findings have been remediated in this release.

#### HIGH severity

- **Memory zeroization hardened** (`types/keys.py`, `types/kem.py`):
  `_ZeroizingBytes.__del__` and `SharedSecret.__del__` now use `ctypes.memset`
  against the live `bytearray` buffer instead of a Python byte-loop.  The Python
  optimizer can elide dead stores; `ctypes.memset` operates at the C level and
  cannot be optimized away.

- **`SecretKey._raw_bytearray` property added** (`types/keys.py`):
  Callers that need a mutable copy they can zero after use (e.g. backends passing
  key material to C libraries) now have a first-class way to obtain one.  The
  property documents the zero-after-use pattern with `ctypes.memset`.

- **Version rollback rejected** (`types/keys.py`):
  Deserialized CBOR key payloads with `version < 1` are now rejected with
  `KeyParseError`.  Previously an attacker who could tamper with stored key
  material could downgrade the version field to bypass future format hardening.

#### MEDIUM severity

- **Serialization payload size cap** (`_internal/serialization.py`):
  `loads()` now rejects payloads larger than 10 MB in both the cbor2 and JSON
  fallback paths, guarding against memory-exhaustion via deeply nested or padded
  structures.

- **P-256 ECDH output length guard** (`kem/hybrid.py`):
  `_encapsulate_classical` and `_decapsulate_classical` now assert the P-256 ECDH
  output is at least 32 bytes before passing it to the HKDF combiner.

- **liboqs secret key local copy zeroed** (`backends/liboqs.py`):
  `LiboqsKEMBackend.decapsulate` and `LiboqsSignatureBackend.sign` convert the
  incoming `bytes` to a `bytearray`, pass the bytes view to the C library, and
  zero the local copy in a `finally` block via `ctypes.memset`.

- **Public key size validation** (`types/keys.py`):
  `PublicKey.__init__` now validates the raw byte length against known FIPS sizes
  for all non-hybrid algorithms (ML-KEM-512/768/1024, ML-DSA-44/65/87,
  SLH-DSA variants).  This prevents key-type confusion attacks where, for example,
  ML-DSA bytes are accepted as an ML-KEM public key.

- **Migration state manager is thread-safe** (`migrate/state.py`):
  `MigrationStateManager.transition()` now holds a per-key `threading.Lock` across
  the read-check-write critical section, eliminating the TOCTOU race that could
  allow two concurrent callers to both observe the same current state and both
  commit conflicting transitions.

- **Hybrid signature verification is timing-safe** (`signatures/hybrid.py`):
  `HybridSign.verify()` previously returned early after the classical sub-signature
  failed, creating a timing oracle that revealed which component was invalid.
  Both sub-signatures are now verified unconditionally before the combined result
  is checked.

- **`HybridSign` constructor bypass removed** (`protocols/jwt.py`, `protocols/x509.py`):
  `JWTSigner`, `JWTVerifier`, and `HybridCertificateBuilder` were constructing
  `HybridSign` via `__new__` plus manual attribute assignment, bypassing
  `validate_hybrid_combination()`.  All three now use the normal constructor.

#### LOW severity

- **`PublicKey.__repr__` fingerprint cached** (`types/keys.py`):
  `_cached_fp` slot added; SHA-256 is computed once and cached, preventing
  repeated full-key hashing on every repr call (e.g. in log-heavy environments).

- **`generate_nonce()` warns on short nonces** (`types/keys.py`):
  Nonces shorter than 12 bytes now emit a `UserWarning` pointing to the 12-byte
  AEAD minimum (e.g. AES-GCM).

- **Hash-pinning documentation added** (`pyproject.toml`):
  A comment block above the liboqs optional dependency explains how to generate
  a hash-pinned `requirements.txt` for production installs.

- **liboqs-python upper version bound** (`pyproject.toml`):
  `liboqs-python` is now pinned to `>=0.10.0,<0.12` to prevent silent breakage
  if the upstream package makes incompatible API changes in a future minor release.

---

## [Unreleased] — Benchmark refresh 2026-03-29

### Changed

- **Benchmark methodology**: iterations increased from 1,000 to 3,000 per operation for tighter
  confidence intervals; CPU pinning (`--cpuset-cpus="0,1"`) added to Docker runs to eliminate
  cross-core migration noise; best-of-3 independent runs selected as authoritative result.
- **Headline numbers updated** (ENV-2, Docker/WSL2 Linux):
  - Full hybrid KEM handshake: **~243 µs** (was ~301 µs — 19% improvement via methodology)
  - HybridKEM keygen (real ML-KEM-768): **~99 µs** (was ~113 µs)
  - Throughput @ 5,000 concurrent users: **~2,848 ops/s** (was ~2,009 ops/s)
  - Throughput degradation 100→5,000 users: **−4.9%** (confirms GIL release and linear scaling)
- **ENV-1 refreshed** (Windows 11 native, 3,000 iterations): full hybrid KEM handshake **~587 µs**
- **Cross-environment comparison**: Linux 2.4× faster than Windows full handshake; 6.2× faster
  on raw ML-KEM-768 keygen (build flag effect: `-DOQS_DIST_BUILD=ON` enables AVX2/AVX-512)
- `results/BENCHMARKS.md`: complete rewrite with dual-environment tables, combiner overhead
  breakdown, CoV reference table, and paper headline numbers
- Old benchmark files archived to `results/old_benchmarks/`

---

## [0.1.0] — unreleased

### Added

#### Core type system

- `PublicKey`, `SecretKey`, `KeyPair` with algorithm metadata and migration state
- `_ZeroizingBytes` — best-effort secret material zeroization on deletion
- `CipherText`, `HybridCipherText`, `SharedSecret` — distinct types prevent misuse
- `SignedMessage`, `HybridSignature` — self-describing signed message format
- Key serialization: PEM (with `qs-version`/`qs-algo` headers), CBOR, JWK
- Cross-format round-trip: Python ↔ TypeScript ↔ Rust use the same envelope

#### KEM module

- `KEM` — single-algorithm PQC KEM with backend dispatch
- `HybridKEM` — X25519+ML-KEM combined KEM (default: X25519+ML-KEM-768)
- HKDF-SHA256 hybrid combiner following draft-ietf-tls-hybrid-design
- P-256 support as alternative classical companion
- Algorithm registry: ML-KEM-512/768/1024, BIKE-L1, HQC-128

#### Signatures module

- `Sign` — single-algorithm PQC signer with hedged mode
- `HybridSign` — Ed25519+ML-DSA combined signer (default: Ed25519+ML-DSA-65)
- Hedged mode (default on): random prefix prevents fault injection attacks
- Context string support for domain separation (per FIPS 204 §5.2)
- Algorithm registry: ML-DSA-44/65/87, SLH-DSA-SHAKE-128s/128f

#### Backends

- `liboqs` backend — full algorithm set via liboqs-python
- `rustcrypto` backend — stub (FIPS-subset, pending PyO3 crate publication)
- Auto-selection: tries rustcrypto first, falls back to liboqs
- `list_available_backends()` for diagnostics

#### Protocol helpers

- `Envelope.seal()` / `Envelope.open()` — KEM + AES-256-GCM authenticated encryption
- `JWTSigner` / `JWTVerifier` — PQC JWT (draft-ietf-jose-pqc-signatures identifiers)
- `HybridTLSConfig` / `configure_hybrid_context()` — TLS hybrid key exchange
- `HybridCertificateBuilder` — X.509 certs with PQC co-signature extension

#### Migration tooling

- `Scanner` — AST-based classical crypto detector (14 rules covering `cryptography`, `pycryptodome`, and stdlib `hashlib`; SARIF output)
- `MigrationStateManager` — state machine for per-key migration tracking
- `Upgrader` — upgrades classical keys to hybrid while preserving backward compat
- `FernetShim`, `JWTShim` — drop-in shims with usage logging
- `qs-migrate` CLI with `scan`, `upgrade-key`, `status` subcommands

#### Audit and compliance

- `Auditor` — orchestrates scan + policy evaluation
- `AuditPolicy` — configurable policy (presets: standard, strict, transition, permissive)
- `NISTComplianceChecker` — maps findings to FIPS 203/204/205, SP 800-208, CISA checklist
- `SBOMEnricher` — CycloneDX SBOM enrichment with PQC-readiness annotations
- `qs-audit` CLI with `scan`, `sbom`, `requirements`, `compliance` subcommands
- CI gate: `Auditor.ci_gate()` returns exit code 0/1 and writes SARIF/JSON

#### Internal

- `_internal.serialization` — cbor2 (required) with JSON+base64 fallback for constrained environments
- `exceptions.py` — full 3-level exception hierarchy with machine-readable `code` fields

### Known limitations (v0.1.0)

- RustCrypto backend is a stub — `is_available()` returns False until PyO3 crate ships
- noble (JavaScript/WASM) backend is JS-only — not available in Python
- TLS `set_groups()` requires OQS-patched OpenSSL — degrades gracefully without it
- X.509 co-signature OID (`1.3.6.1.4.1.99999.1`) is a placeholder — register before production use
- TypeScript/Rust scanner rules are planned for v0.2
