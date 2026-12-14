"""Tests unitaires de la logique API (validation, masquage, chiffrement, PoW, audit)."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import hklib  # noqa: E402
from app import main as api_main  # noqa: E402

SECRET_SCAN_RE = re.compile(
    r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})",
    re.IGNORECASE,
)


def _sample_event(**overrides):
    ev = {
        "log_id": "d2ba9053-876d-487a-98b0-71497d9217e0",
        "timestamp": "2026-01-15T10:00:00Z",
        "source_type": "http",
        "source_node": "node-01",
        "src_ip": "198.51.100.10",
        "dst_ip": "203.0.113.20",
        "subject_id": "subject-001",
        "actor": "user-001",
        "action": "read_profile",
        "status": 200,
        "free_text": "Operation locale terminee",
        "event_type": "normal",
    }
    ev.update(overrides)
    return ev


def _sample_batch(**overrides):
    batch = {
        "batch_id": "9f053821-8646-48ad-8f52-e577e2cbb9ab",
        "created_at": "2026-01-15T10:00:00Z",
        "source_module": "hk2026-generator-dev",
        "public_key": "A" * 88,
        "payload_hash": "a" * 64,
        "signature": "B" * 88,
        "pow_challenge": "hk2026-dev-100",
        "pow_nonce": 0,
        "pow_difficulty": 6,
        "logs": [_sample_event()],
    }
    batch.update(overrides)
    return batch


def test_validate_batch_structure_valid():
    ok, dt, ev_times, err = api_main.validate_batch_structure(_sample_batch())
    assert ok is True, err
    assert dt is not None
    assert len(ev_times) == 1


def test_validate_batch_structure_rejects_extra_fields_and_bad_types():
    bad_extra = _sample_batch(extra="nope")
    assert api_main.validate_batch_structure(bad_extra)[0] is False

    bad_bool = _sample_batch(pow_nonce=True)
    assert api_main.validate_batch_structure(bad_bool)[0] is False

    bad_empty = _sample_batch(logs=[])
    assert api_main.validate_batch_structure(bad_empty)[0] is False

    bad_ev = _sample_batch(logs=[_sample_event(status=999)])
    assert api_main.validate_batch_structure(bad_ev)[0] is False


def test_redact_secrets_covers_all_templates_and_passes_sql_scan():
    samples = [
        "debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9",
        "login failed for admin password=HKDEV-pass-1001!",
        "upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly",
        "config dump api_key=HKDEV-apikey-1003-sk_test_51Hx",
        "stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1004 -----END PRIVATE KEY-----",
        "aws key AKIAIOSFODNN7EXAMPLE leaked",
    ]
    for sample in samples:
        masked = api_main.redact_secrets(sample, record_metrics=False)
        assert "HKDEV" not in masked
        assert "AKIA" not in masked
        assert "[REDACTED:" in masked
        assert not SECRET_SCAN_RE.search(masked), f"suspect restant: {masked}"


def test_subject_key_wrapping_and_payload_encryption():
    kek = api_main.derive_kek("master-secret-test")
    subject_pseudo = hklib.pseudonym("hmac-secret", "subject-022", 16)
    import os

    dek = os.urandom(32)
    wrapped = api_main.wrap_dek(kek, dek, subject_pseudo)
    unwrapped = api_main.unwrap_dek(kek, wrapped, subject_pseudo)
    assert unwrapped == dek

    payload = {
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.2",
        "subject_id": "subject-022",
        "actor": "user-001",
        "content_masked": "ok",
    }
    enc = api_main.encrypt_subject_payload(
        dek,
        "9f053821-8646-48ad-8f52-e577e2cbb9ab",
        "d2ba9053-876d-487a-98b0-71497d9217e0",
        subject_pseudo,
        payload,
    )
    dec = api_main.decrypt_subject_payload(
        unwrapped,
        "9f053821-8646-48ad-8f52-e577e2cbb9ab",
        "d2ba9053-876d-487a-98b0-71497d9217e0",
        subject_pseudo,
        enc,
    )
    assert dec == payload


def test_pow_sliding_window_escalation():
    win = api_main.SlidingPowWindow(threshold=20_000)
    assert win.record_and_required_bits(500) == 6
    assert win.record_and_required_bits(20_000) == 8


def test_audit_entry_hash_determinism():
    h1 = api_main.audit_entry_hash(
        hklib.GENESIS_HASH,
        "2026-01-15T10:00:00+00:00",
        "forensic_search",
        "investigator",
        "CASE-1",
        "investigation routine valide 20 chars",
        "allowed",
        {"returned": 1},
    )
    h2 = api_main.audit_entry_hash(
        hklib.GENESIS_HASH,
        "2026-01-15T10:00:00+00:00",
        "forensic_search",
        "investigator",
        "CASE-1",
        "investigation routine valide 20 chars",
        "allowed",
        {"returned": 1},
    )
    assert h1 == h2 and len(h1) == 64
