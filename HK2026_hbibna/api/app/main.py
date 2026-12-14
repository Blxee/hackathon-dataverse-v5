"""API HK 2026 — Chronique de confiance (équipe hbibna).

Pipeline complet :
  - Ingestion sécurisée (`POST /ingest/batch`) avec 7 contrôles ordonnés et PoW dynamique ;
  - Minimisation, pseudonymisation HMAC, masquage de secrets et chiffrement par sujet (AES-GCM) ;
  - Arbre de Merkle par lot et chaîne de garde sérialisée ;
  - Réplication asynchrone résiliente vers N1 (versionné), N2 et N3 (WORM COMPLIANCE) ;
  - Vérification périodique d'intégrité de N1 contre custody/N2 et auto-réparation ;
  - Recherche forensique contrôlée, journal d'audit chaîné et crypto-effacement.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import os
import re
import time
from typing import Any
import uuid

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
import urllib3

from app import hklib

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
WORM_NODES = ("n2", "n3")


# --- configuration (noms imposés par le jury) -----------------------------------


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(
        default_factory=lambda: os.environ.get(
            "HK_GENERATOR_PUBLIC_KEY_B64", ""
        )
    )
    generator_key_fingerprint: str = field(
        default_factory=lambda: os.environ.get(
            "HK_GENERATOR_KEY_FINGERPRINT", ""
        ).lower()
    )
    jury_token: str = field(
        default_factory=lambda: os.environ.get("HK_JURY_TOKEN", "")
    )
    approval_a: str = field(
        default_factory=lambda: os.environ.get("HK_APPROVAL_A", "")
    )
    approval_b: str = field(
        default_factory=lambda: os.environ.get("HK_APPROVAL_B", "")
    )
    hmac_key: str = field(
        default_factory=lambda: os.environ.get("HK_HMAC_KEY", "")
    )
    master_key: str = field(
        default_factory=lambda: os.environ.get("HK_MASTER_KEY", "")
    )
    db_dsn: str = field(
        default_factory=lambda: (
            f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
            f"password={os.environ.get('HK_DB_PASSWORD', '')}"
        )
    )
    minio_user: str = field(
        default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", "")
    )
    minio_password: str = field(
        default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", "")
    )
    hot_retention_hours: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_HOT_RETENTION_HOURS", "24")
        )
    )
    worm_retention_days: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_WORM_RETENTION_DAYS", "365")
        )
    )
    integrity_interval_s: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")
        )
    )


MINIO_HOSTS = {
    "n1": "warm-n1:9000",
    "n2": "cold-n2:9000",
    "n3": "cold-n3:9000",
}


# --- métriques obligatoires et tableau de bord --------------------------------


class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter(
        "hk_logs_received_total", "Événements reçus (avant contrôles)"
    )
    logs_accepted = Counter(
        "hk_logs_accepted_total", "Événements acceptés et stockés"
    )
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(
            0.005,
            0.01,
            0.02,
            0.03,
            0.05,
            0.075,
            0.1,
            0.15,
            0.25,
            0.5,
            1.0,
            2.5,
        ),
    )
    pow_validations = Counter(
        "hk_pow_validations_total",
        "Contrôles de preuve de travail",
        ["result"],
    )
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge(
        "hk_replication_lag_seconds", "Retard de réplication", ["node"]
    )
    storage_healthy = Gauge(
        "hk_storage_healthy", "1 si le stockage répond", ["node"]
    )
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp",
        "Horodatage Unix de la dernière vérification",
    )
    integrity_incidents = Counter(
        "hk_integrity_incidents_total", "Corruptions détectées"
    )
    restorations = Counter(
        "hk_restorations_total", "Restaurations", ["source", "target"]
    )
    secret_redactions = Counter(
        "hk_secret_redactions_total", "Secrets masqués", ["kind"]
    )
    privacy_erasure = Counter(
        "hk_privacy_erasure_total", "Crypto-effacements", ["result"]
    )
    forensic_access = Counter(
        "hk_forensic_access_total", "Accès forensiques", ["result"]
    )

    http_requests = Counter(
        "hk_http_requests_total",
        "Requêtes HTTP par route, méthode et code",
        ["route", "method", "code"],
    )
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
    )
    build_info = Gauge(
        "hk_build_info", "Identité du rendu (valeur 1)", ["team"]
    )
    custody_chain_length = Gauge(
        "hk_custody_chain_length",
        "Nombre de maillons dans custody (lu en base)",
    )
    privacy_subjects = Gauge(
        "hk_privacy_subjects",
        "Sujets dont la clé est active ou détruite (lu en base)",
        ["state"],
    )
    integrity_incidents_open = Gauge(
        "hk_integrity_incidents_open",
        "Incidents d'intégrité non résolus (lu en base)",
    )
    rejections = Counter(
        "hk_rejections_total", "Lots refusés par cause", ["cause"]
    )
    pow_window_events = Gauge(
        "hk_pow_window_events",
        "Événements comptés dans la fenêtre glissante de 1 s",
    )
    replication_writes = Counter(
        "hk_replication_writes_total",
        "Écritures d'objets par nœud",
        ["node", "result"],
    )
    replication_pending = Gauge(
        "hk_replication_pending_objects",
        "Objets en attente de copie par nœud",
        ["node"],
    )
    integrity_objects_verified = Counter(
        "hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés"
    )
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
    )
    chain_valid = Gauge(
        "hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"]
    )
    audit_entries = Counter(
        "hk_audit_entries_total",
        "Lignes ajoutées au journal d'audit",
        ["action", "result"],
    )
    forensic_denials = Counter(
        "hk_forensic_denials_total",
        "Accès forensiques refusés par motif",
        ["reason"],
    )


REJECTION_CAUSES = (
    "structure",
    "pow",
    "hash",
    "key",
    "signature",
    "clock",
    "replay",
)
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.build_info.labels(
        team=os.environ.get("HK_TEAM_SLUG", "inconnue")
    ).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- validation de schéma, masquage de secrets et cryptographie ----------------


BATCH_KEYS = frozenset(
    {
        "batch_id",
        "created_at",
        "source_module",
        "public_key",
        "payload_hash",
        "signature",
        "pow_challenge",
        "pow_nonce",
        "pow_difficulty",
        "logs",
    }
)
EVENT_KEYS = frozenset(
    {
        "log_id",
        "timestamp",
        "source_type",
        "source_node",
        "src_ip",
        "dst_ip",
        "subject_id",
        "actor",
        "action",
        "status",
        "free_text",
        "event_type",
    }
)
SOURCE_TYPES = frozenset({"http", "ssh", "db"})
EVENT_TYPES = frozenset(
    {"normal", "ddos", "brute_force", "sqli", "secret_leak"}
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

PEM_PRIV_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.DOTALL | re.IGNORECASE,
)
BEARER_RE = re.compile(
    r"(?i)(?<!\[)(\bbearer\s+)(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{6,})"
)
SESSION_COOKIE_RE = re.compile(
    r"(?i)(?<!\[)(\b(?:session_?id|sessid|csrftoken|auth_cookie)\s*[=:]\s*)(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,\]\"']+)"
)
HEADER_COOKIE_RE = re.compile(
    r"(?i)(?<!\[)(\b(?:set-)?cookie\s*:\s*[^;\r\n=]+=\s*)(?!\[REDACTED:)([^;\r\n]+)"
)
PASSWORD_RE = re.compile(
    r"(?i)(?<!\[)(\b(?:password|passwd|pwd|passphrase)\s*[=:]\s*)(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,\]\"']+)"
)
KEY_ASSIGN_RE = re.compile(
    r"(?i)(?<!\[)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|secret)\s*[=:]\s*)(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,\]\"']+)"
)
TOKEN_ASSIGN_RE = re.compile(
    r"(?i)(?<!\[)(\b(?:auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|jwt)\s*[=:]\s*)(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,\]\"']+)"
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
STRIPE_KEY_RE = re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b")
JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)

SECRET_PREFILTER_RE = re.compile(
    r"(?i)(?:bearer|password|passwd|pwd|passphrase|cookie|session_?id|sessid|csrftoken|api[_-]?key|secret|token|jwt|private\s+key|AKIA|sk_(?:live|test)|pk_(?:live|test)|eyJ)"
)

REDACTION_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (PEM_PRIV_RE, "[REDACTED:key]", "key"),
    (BEARER_RE, r"\1[REDACTED:token]", "token"),
    (SESSION_COOKIE_RE, r"\1[REDACTED:cookie]", "cookie"),
    (HEADER_COOKIE_RE, r"\1[REDACTED:cookie]", "cookie"),
    (PASSWORD_RE, r"\1[REDACTED:password]", "password"),
    (KEY_ASSIGN_RE, r"\1[REDACTED:key]", "key"),
    (TOKEN_ASSIGN_RE, r"\1[REDACTED:token]", "token"),
    (AWS_KEY_RE, "[REDACTED:key]", "key"),
    (STRIPE_KEY_RE, "[REDACTED:key]", "key"),
    (JWT_RE, "[REDACTED:token]", "token"),
)


def redact_secrets(text: str, *, record_metrics: bool = True) -> str:
    """Masque les secrets détectés avant tout stockage et alimente la métrique."""
    if not text or not SECRET_PREFILTER_RE.search(text):
        return text
    cleaned = text
    for pattern, replacement, kind in REDACTION_RULES:
        cleaned, count = pattern.subn(replacement, cleaned)
        if count and record_metrics:
            metrics.secret_redactions.labels(kind=kind).inc(count)
    return cleaned


def parse_iso_datetime(value: Any) -> datetime | None:
    """Parse une date ISO-8601 avec fuseau horaire (ex. Z ou +00:00)."""
    if not isinstance(value, str) or ("T" not in value and "t" not in value):
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_batch_structure(
    body: Any,
) -> tuple[bool, datetime | None, list[datetime] | None, str]:
    """Valide l'enveloppe et les 1..500 événements selon batch/event.schema.json."""
    if not isinstance(body, dict) or set(body.keys()) != BATCH_KEYS:
        return False, None, None, "enveloppe invalide"

    batch_id = body["batch_id"]
    if not isinstance(batch_id, str) or not UUID_RE.match(batch_id):
        return False, None, None, "batch_id invalide"

    created_dt = parse_iso_datetime(body["created_at"])
    if created_dt is None:
        return False, None, None, "created_at invalide"

    source_module = body["source_module"]
    if not isinstance(source_module, str) or not 1 <= len(source_module) <= 64:
        return False, None, None, "source_module invalide"

    public_key = body["public_key"]
    if (
        not isinstance(public_key, str)
        or not 80 <= len(public_key) <= 1024
        or not B64_RE.match(public_key)
    ):
        return False, None, None, "public_key invalide"

    payload_hash = body["payload_hash"]
    if not isinstance(payload_hash, str) or not HEX64_RE.match(payload_hash):
        return False, None, None, "payload_hash invalide"

    signature = body["signature"]
    if (
        not isinstance(signature, str)
        or not 80 <= len(signature) <= 256
        or not B64_RE.match(signature)
    ):
        return False, None, None, "signature invalide"

    pow_challenge = body["pow_challenge"]
    if (
        not isinstance(pow_challenge, str)
        or not 8 <= len(pow_challenge) <= 128
    ):
        return False, None, None, "pow_challenge invalide"

    if not _is_strict_int(body["pow_nonce"]) or body["pow_nonce"] < 0:
        return False, None, None, "pow_nonce invalide"

    if not _is_strict_int(body["pow_difficulty"]) or body[
        "pow_difficulty"
    ] not in (6, 8):
        return False, None, None, "pow_difficulty invalide"

    logs = body["logs"]
    if not isinstance(logs, list) or not 1 <= len(logs) <= 500:
        return False, None, None, "logs doit contenir 1 à 500 événements"

    event_times: list[datetime] = []
    for ev in logs:
        if not isinstance(ev, dict) or set(ev.keys()) != EVENT_KEYS:
            return False, None, None, "structure d'événement invalide"
        if not isinstance(ev["log_id"], str) or not UUID_RE.match(
            ev["log_id"]
        ):
            return False, None, None, "log_id invalide"
        ev_dt = parse_iso_datetime(ev["timestamp"])
        if ev_dt is None:
            return False, None, None, "timestamp d'événement invalide"
        event_times.append(ev_dt)
        if ev["source_type"] not in SOURCE_TYPES:
            return False, None, None, "source_type invalide"
        if (
            not isinstance(ev["source_node"], str)
            or not 1 <= len(ev["source_node"]) <= 64
        ):
            return False, None, None, "source_node invalide"
        if (
            not isinstance(ev["src_ip"], str)
            or not 2 <= len(ev["src_ip"]) <= 45
        ):
            return False, None, None, "src_ip invalide"
        if (
            not isinstance(ev["dst_ip"], str)
            or not 2 <= len(ev["dst_ip"]) <= 45
        ):
            return False, None, None, "dst_ip invalide"
        if (
            not isinstance(ev["subject_id"], str)
            or not 1 <= len(ev["subject_id"]) <= 128
        ):
            return False, None, None, "subject_id invalide"
        if (
            not isinstance(ev["actor"], str)
            or not 1 <= len(ev["actor"]) <= 128
        ):
            return False, None, None, "actor invalide"
        if (
            not isinstance(ev["action"], str)
            or not 1 <= len(ev["action"]) <= 512
        ):
            return False, None, None, "action invalide"
        if not _is_strict_int(ev["status"]) or not 0 <= ev["status"] <= 599:
            return False, None, None, "status invalide"
        if not isinstance(ev["free_text"], str) or len(ev["free_text"]) > 4096:
            return False, None, None, "free_text invalide"
        if ev["event_type"] not in EVENT_TYPES:
            return False, None, None, "event_type invalide"

    return True, created_dt, event_times, ""


def derive_kek(master_key: str) -> bytes:
    """Dérive une clé AES-256 à partir de HK_MASTER_KEY."""
    return hashlib.sha256(master_key.encode("utf-8")).digest()


def wrap_dek(kek: bytes, dek: bytes, subject_pseudo: str) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, dek, subject_pseudo.encode("utf-8"))
    return nonce + ct


def unwrap_dek(kek: bytes, wrapped: bytes, subject_pseudo: str) -> bytes:
    nonce, ct = wrapped[:12], wrapped[12:]
    return AESGCM(kek).decrypt(nonce, ct, subject_pseudo.encode("utf-8"))


def encrypt_subject_payload(
    dek: bytes,
    batch_id: str,
    log_id: str,
    subject_pseudo: str,
    payload: dict[str, Any],
) -> str:
    nonce = os.urandom(12)
    aad = f"{batch_id}:{log_id}:{subject_pseudo}".encode("utf-8")
    ct = AESGCM(dek).encrypt(nonce, hklib.canonical_json(payload), aad)
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_subject_payload(
    dek: bytes,
    batch_id: str,
    log_id: str,
    subject_pseudo: str,
    encoded: str,
) -> dict[str, Any]:
    raw = base64.b64decode(encoded)
    nonce, ct = raw[:12], raw[12:]
    aad = f"{batch_id}:{log_id}:{subject_pseudo}".encode("utf-8")
    pt = AESGCM(dek).decrypt(nonce, ct, aad)
    return json.loads(pt.decode("utf-8"))


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def audit_entry_hash(
    previous_hash: str,
    at_iso: str,
    action: str,
    role: str | None,
    case_id: str | None,
    reason: str | None,
    result: str,
    details: dict[str, Any],
) -> str:
    payload = hklib.canonical_json(
        {
            "at": at_iso,
            "action": action,
            "role": role,
            "case_id": case_id,
            "reason": reason,
            "result": result,
            "details": details,
        }
    )
    return hklib.sha256_hex(f"{previous_hash}:".encode("utf-8") + payload)


# --- état partagé & fenêtre glissante PoW -------------------------------------


class SlidingPowWindow:
    """Fenêtre glissante de 1 000 ms pour le basculement PoW 6 <-> 8 bits."""

    def __init__(self, threshold: int = 20_000) -> None:
        self.threshold = threshold
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _prune(self, now: float) -> None:
        cutoff = now - 1.0
        while self._entries and self._entries[0][0] < cutoff:
            _, count = self._entries.popleft()
            self._total -= count

    def record_and_required_bits(self, event_count: int) -> int:
        now = time.monotonic()
        self._prune(now)
        self._entries.append((now, event_count))
        self._total += event_count
        difficulty = 8 if self._total > self.threshold else 6
        metrics.pow_window_events.set(self._total)
        metrics.pow_difficulty.set(difficulty)
        return difficulty

    def refresh(self) -> int:
        now = time.monotonic()
        self._prune(now)
        difficulty = 8 if self._total > self.threshold else 6
        metrics.pow_window_events.set(self._total)
        metrics.pow_difficulty.set(difficulty)
        return difficulty


# --- accès base de données : journal d'audit, clés sujets, chaînes ------------


async def append_audit_log(
    app: FastAPI,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    """Ajoute une ligne chaînée dans audit_log (sans donnée personnelle en clair)."""
    clean_details = details or {}
    at_dt = datetime.now(timezone.utc)
    at_iso = at_dt.astimezone(timezone.utc).isoformat()
    async with app.state.audit_lock:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                await conn.execute("SELECT pg_advisory_xact_lock(2)")
                cur = await conn.execute(
                    "SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                )
                row = await cur.fetchone()
                prev_hash = row[0] if row else hklib.GENESIS_HASH
                cur_hash = audit_entry_hash(
                    prev_hash,
                    at_iso,
                    action,
                    role,
                    case_id,
                    reason,
                    result,
                    clean_details,
                )
                await conn.execute(
                    """
                    INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        at_dt,
                        action,
                        role,
                        case_id,
                        reason,
                        result,
                        Jsonb(clean_details),
                        prev_hash,
                        cur_hash,
                    ),
                )
        metrics.audit_entries.labels(action=action, result=result).inc()
        return cur_hash


async def verify_chains(app: FastAPI) -> tuple[bool, bool]:
    """Recalcule l'intégralité des chaînes custody et audit_log et met à jour hk_chain_valid."""
    custody_ok = True
    audit_ok = True
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            SELECT batch_id::text, payload_hash, merkle_root, created_at,
                   source_module, pow_nonce, pow_difficulty, previous_hash, current_hash
            FROM custody
            ORDER BY seq ASC
            """
        )
        expected_prev = hklib.GENESIS_HASH
        async for row in cur:
            (
                batch_id,
                p_hash,
                m_root,
                created_at,
                src_mod,
                nonce,
                diff,
                prev_h,
                cur_h,
            ) = row
            recomputed = hklib.custody_hash(
                expected_prev,
                batch_id,
                p_hash,
                m_root,
                created_at,
                src_mod,
                nonce,
                diff,
            )
            if prev_h != expected_prev or cur_h != recomputed:
                custody_ok = False
                break
            expected_prev = cur_h

        cur = await conn.execute(
            """
            SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash
            FROM audit_log
            ORDER BY seq ASC
            """
        )
        expected_prev = hklib.GENESIS_HASH
        async for row in cur:
            (
                at_dt,
                action,
                role,
                case_id,
                reason,
                result,
                details,
                prev_h,
                cur_h,
            ) = row
            at_iso = at_dt.astimezone(timezone.utc).isoformat()
            recomputed = audit_entry_hash(
                expected_prev,
                at_iso,
                action,
                role,
                case_id,
                reason,
                result,
                details if isinstance(details, dict) else {},
            )
            if prev_h != expected_prev or cur_h != recomputed:
                audit_ok = False
                break
            expected_prev = cur_h

    metrics.chain_valid.labels(chain="custody").set(1 if custody_ok else 0)
    metrics.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)
    app.state.chains_valid = {"custody": custody_ok, "audit": audit_ok}
    return custody_ok, audit_ok


async def ensure_subject_deks(
    app: FastAPI, subject_pseudos: set[str]
) -> dict[str, bytes | None]:
    """Récupère ou crée les clés DEK par sujet (cache + table subject_keys)."""
    cache: dict[str, bytes | None] = app.state.subject_dek_cache
    kek: bytes = app.state.kek
    missing = [sp for sp in subject_pseudos if sp not in cache]
    if missing:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                (missing,),
            )
            rows = await cur.fetchall()
            found: set[str] = set()
            for sp, wrapped, destroyed_at in rows:
                found.add(sp)
                if destroyed_at is not None or wrapped is None:
                    cache[sp] = None
                else:
                    cache[sp] = unwrap_dek(kek, bytes(wrapped), sp)

            to_create = [sp for sp in missing if sp not in found]
            if to_create:
                new_rows: list[tuple[str, bytes]] = []
                new_deks: dict[str, bytes] = {}
                for sp in to_create:
                    dek = os.urandom(32)
                    new_deks[sp] = dek
                    new_rows.append((sp, wrap_dek(kek, dek, sp)))
                async with conn.transaction():
                    async with conn.cursor() as insert_cur:
                        await insert_cur.executemany(
                            "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) ON CONFLICT (subject_pseudo) DO NOTHING",
                            new_rows,
                        )
                cur = await conn.execute(
                    "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                    (to_create,),
                )
                for sp, wrapped, destroyed_at in await cur.fetchall():
                    if destroyed_at is not None or wrapped is None:
                        cache[sp] = None
                    else:
                        cache[sp] = unwrap_dek(kek, bytes(wrapped), sp)

    return {sp: cache[sp] for sp in subject_pseudos}


def pseudo_cached(app: FastAPI, value: str) -> str:
    cache: dict[str, str] = app.state.pseudo_cache
    res = cache.get(value)
    if res is not None:
        return res
    res = hklib.pseudonym(app.state.settings.hmac_key, value, 16)
    if len(cache) > 65536:
        cache.clear()
    cache[value] = res
    return res


# --- stockage MinIO, réplication et rattrapage --------------------------------


@dataclass
class ReplicationJob:
    batch_id: str
    object_key: str
    manifest_key: str
    object_bytes: bytes | None
    manifest_bytes: bytes | None
    object_sha256: str
    manifest_sha256: str
    enqueued_mono: float


def _put_minio_object(client: Minio, key: str, data: bytes) -> str | None:
    res = client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        len(data),
        content_type="application/json",
    )
    return res.version_id


def _get_minio_object(client: Minio, key: str) -> bytes:
    resp = client.get_object(BUCKET, key)
    try:
        return resp.read()
    finally:
        resp.close()
        resp.release_conn()


async def upload_batch_to_node(
    app: FastAPI,
    node: str,
    batch_id: str,
    object_key: str,
    manifest_key: str,
    object_bytes: bytes,
    manifest_bytes: bytes,
    object_sha256: str,
    manifest_sha256: str,
    enqueued_mono: float,
) -> bool:
    client = app.state.minio[node]
    try:
        obj_ver = await asyncio.wait_for(
            asyncio.to_thread(
                _put_minio_object, client, object_key, object_bytes
            ),
            timeout=4,
        )
        man_ver = await asyncio.wait_for(
            asyncio.to_thread(
                _put_minio_object, client, manifest_key, manifest_bytes
            ),
            timeout=4,
        )
        lag = max(0.0, time.monotonic() - enqueued_mono)
        meta = {
            node: {
                "key": object_key,
                "version_id": obj_ver,
                "sha256": object_sha256,
                "size": len(object_bytes),
                "manifest_key": manifest_key,
                "manifest_version_id": man_ver,
                "manifest_sha256": manifest_sha256,
            }
        }
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s::uuid",
                (Jsonb(meta), batch_id),
            )
        app.state.node_down[node] = False
        app.state.node_last_sync[node] = datetime.now(timezone.utc)
        app.state.node_last_lag[node] = lag
        metrics.replication_writes.labels(node=node, result="ok").inc()
        metrics.storage_healthy.labels(node=node).set(1)
        return True
    except Exception:  # noqa: BLE001
        metrics.replication_writes.labels(node=node, result="failed").inc()
        metrics.storage_healthy.labels(node=node).set(0)
        return False


async def _fetch_from_peer(
    app: FastAPI,
    exclude_node: str,
    object_key: str,
    manifest_key: str,
    expected_obj_sha: str | None,
    expected_man_sha: str | None,
) -> tuple[bytes, bytes] | None:
    """Récupère l'objet et le manifeste depuis un nœud sain (priorité N2, N3, N1)."""
    order = [n for n in ("n2", "n3", "n1") if n != exclude_node]
    for peer in order:
        client = app.state.minio[peer]
        try:
            obj_bytes = await asyncio.wait_for(
                asyncio.to_thread(_get_minio_object, client, object_key),
                timeout=3,
            )
            if (
                expected_obj_sha
                and hklib.sha256_hex(obj_bytes) != expected_obj_sha
            ):
                continue
            man_bytes = await asyncio.wait_for(
                asyncio.to_thread(_get_minio_object, client, manifest_key),
                timeout=3,
            )
            if (
                expected_man_sha
                and hklib.sha256_hex(man_bytes) != expected_man_sha
            ):
                continue
            return obj_bytes, man_bytes
        except Exception:  # noqa: BLE001
            continue
    return None


def _update_replication_metrics(app: FastAPI, node: str) -> None:
    pending_dict: dict[str, ReplicationJob] = app.state.pending_repl[node]
    qsize = app.state.repl_queues[node].qsize()
    total_pending = len(pending_dict) + qsize
    metrics.replication_pending.labels(node=node).set(total_pending)
    if pending_dict:
        oldest = min(job.enqueued_mono for job in pending_dict.values())
        metrics.replication_lag.labels(node=node).set(
            round(max(0.0, time.monotonic() - oldest), 4)
        )
    else:
        metrics.replication_lag.labels(node=node).set(
            round(app.state.node_last_lag.get(node, 0.0), 4)
        )


async def replication_worker(app: FastAPI, node: str) -> None:
    """Consomme la file de réplication d'un nœud et enregistre les échecs pour rattrapage."""
    queue: asyncio.Queue[ReplicationJob] = app.state.repl_queues[node]
    pending: dict[str, ReplicationJob] = app.state.pending_repl[node]
    while True:
        job = await queue.get()
        try:
            if app.state.node_down.get(node):
                keep_bytes = len(pending) < 256
                pending[job.batch_id] = ReplicationJob(
                    job.batch_id,
                    job.object_key,
                    job.manifest_key,
                    job.object_bytes if keep_bytes else None,
                    job.manifest_bytes if keep_bytes else None,
                    job.object_sha256,
                    job.manifest_sha256,
                    job.enqueued_mono,
                )
                continue

            obj_bytes = job.object_bytes
            man_bytes = job.manifest_bytes
            if obj_bytes is None or man_bytes is None:
                fetched = await _fetch_from_peer(
                    app,
                    node,
                    job.object_key,
                    job.manifest_key,
                    job.object_sha256,
                    job.manifest_sha256,
                )
                if fetched is None:
                    pending[job.batch_id] = ReplicationJob(
                        job.batch_id,
                        job.object_key,
                        job.manifest_key,
                        None,
                        None,
                        job.object_sha256,
                        job.manifest_sha256,
                        job.enqueued_mono,
                    )
                    continue
                obj_bytes, man_bytes = fetched

            ok = await upload_batch_to_node(
                app,
                node,
                job.batch_id,
                job.object_key,
                job.manifest_key,
                obj_bytes,
                man_bytes,
                job.object_sha256,
                job.manifest_sha256,
                job.enqueued_mono,
            )
            if ok:
                pending.pop(job.batch_id, None)
            else:
                app.state.node_down[node] = True
                # Garde au plus 256 lots en RAM pendant une panne pour borner la mémoire
                keep_bytes = len(pending) < 256
                pending[job.batch_id] = ReplicationJob(
                    job.batch_id,
                    job.object_key,
                    job.manifest_key,
                    obj_bytes if keep_bytes else None,
                    man_bytes if keep_bytes else None,
                    job.object_sha256,
                    job.manifest_sha256,
                    job.enqueued_mono,
                )
        finally:
            _update_replication_metrics(app, node)
            queue.task_done()


async def replication_catchup_loop(app: FastAPI) -> None:
    """Rattrape les réplications en retard dès qu'un nœud redevient joignable."""
    tick = 0
    while True:
        await asyncio.sleep(2)
        tick += 1
        # Toutes les 10 s, vérifie en base s'il manque un nœud sur d'anciens lots
        if tick % 5 == 0:
            try:
                async with app.state.db.connection(timeout=5) as conn:
                    cur = await conn.execute(
                        """
                        SELECT batch_id::text, storage, received_at
                        FROM custody
                        WHERE NOT (storage ? 'n1' AND storage ? 'n2' AND storage ? 'n3')
                        ORDER BY seq ASC
                        LIMIT 500
                        """
                    )
                    for batch_id, storage, received_at in await cur.fetchall():
                        st = storage if isinstance(storage, dict) else {}
                        ref = next(iter(st.values()), None)
                        if not ref:
                            continue
                        obj_key = ref.get("key", f"batches/{batch_id}.json")
                        man_key = ref.get(
                            "manifest_key", f"manifests/{batch_id}.json"
                        )
                        obj_sha = ref.get("sha256", "")
                        man_sha = ref.get("manifest_sha256", "")
                        age_s = max(
                            0.0,
                            (
                                datetime.now(timezone.utc) - received_at
                            ).total_seconds(),
                        )
                        enq_mono = time.monotonic() - age_s
                        for node in NODES:
                            if (
                                node not in st
                                and batch_id
                                not in app.state.pending_repl[node]
                            ):
                                app.state.pending_repl[node][batch_id] = (
                                    ReplicationJob(
                                        batch_id,
                                        obj_key,
                                        man_key,
                                        None,
                                        None,
                                        obj_sha,
                                        man_sha,
                                        enq_mono,
                                    )
                                )
            except Exception:  # noqa: BLE001
                pass

        for node in NODES:
            pending = app.state.pending_repl[node]
            if not pending:
                _update_replication_metrics(app, node)
                continue
            try:
                healthy = await asyncio.wait_for(
                    asyncio.to_thread(
                        app.state.minio[node].bucket_exists, BUCKET
                    ),
                    timeout=2,
                )
            except Exception:  # noqa: BLE001
                healthy = False
            if not healthy:
                app.state.node_down[node] = True
                metrics.storage_healthy.labels(node=node).set(0)
                _update_replication_metrics(app, node)
                continue
            app.state.node_down[node] = False

            for batch_id in list(pending.keys())[:100]:
                job = pending.get(batch_id)
                if job is None:
                    continue
                obj_bytes = job.object_bytes
                man_bytes = job.manifest_bytes
                if obj_bytes is None or man_bytes is None:
                    fetched = await _fetch_from_peer(
                        app,
                        node,
                        job.object_key,
                        job.manifest_key,
                        job.object_sha256 or None,
                        job.manifest_sha256 or None,
                    )
                    if fetched is None:
                        continue
                    obj_bytes, man_bytes = fetched
                ok = await upload_batch_to_node(
                    app,
                    node,
                    job.batch_id,
                    job.object_key,
                    job.manifest_key,
                    obj_bytes,
                    man_bytes,
                    job.object_sha256 or hklib.sha256_hex(obj_bytes),
                    job.manifest_sha256 or hklib.sha256_hex(man_bytes),
                    job.enqueued_mono,
                )
                if ok:
                    pending.pop(batch_id, None)
                else:
                    break
            _update_replication_metrics(app, node)


# --- vérificateur d'intégrité et auto-réparation ------------------------------


async def _verify_single_n1_batch(
    app: FastAPI,
    sem: asyncio.Semaphore,
    row: tuple[str, dict[str, Any]],
) -> tuple[str, bool, str | None, str | None, str | None]:
    """Retourne (batch_id, ok, object_key, expected_sha, found_sha)."""
    batch_id, st = row
    n1_info = st.get("n1") or {}
    n2_info = st.get("n2") or {}
    n3_info = st.get("n3") or {}
    object_key = n1_info.get("key", f"batches/{batch_id}.json")
    manifest_key = n1_info.get("manifest_key", f"manifests/{batch_id}.json")
    # Vérité attendue depuis custody (ou N2/N3), JAMAIS depuis N1
    expected_sha = (
        n2_info.get("sha256") or n3_info.get("sha256") or n1_info.get("sha256")
    )
    expected_man_sha = (
        n2_info.get("manifest_sha256")
        or n3_info.get("manifest_sha256")
        or n1_info.get("manifest_sha256")
    )
    if not expected_sha:
        return batch_id, False, object_key, "", None

    async with sem:
        try:
            n1_client = app.state.minio["n1"]
            obj_bytes = await asyncio.wait_for(
                asyncio.to_thread(_get_minio_object, n1_client, object_key),
                timeout=3,
            )
            found_sha = hklib.sha256_hex(obj_bytes)
            if found_sha != expected_sha:
                return batch_id, False, object_key, expected_sha, found_sha
            if expected_man_sha:
                man_bytes = await asyncio.wait_for(
                    asyncio.to_thread(
                        _get_minio_object, n1_client, manifest_key
                    ),
                    timeout=3,
                )
                if hklib.sha256_hex(man_bytes) != expected_man_sha:
                    return (
                        batch_id,
                        False,
                        manifest_key,
                        expected_man_sha,
                        hklib.sha256_hex(man_bytes),
                    )
            return batch_id, True, object_key, expected_sha, found_sha
        except Exception:  # noqa: BLE001
            return batch_id, False, object_key, expected_sha, None


async def _repair_n1_batch(
    app: FastAPI,
    batch_id: str,
    st: dict[str, Any],
    corrupt_key: str,
    expected_sha: str,
    found_sha: str | None,
) -> bool:
    """Enregistre l'incident, restaure N1 depuis N2 (repli N3) et clôt dans audit_log."""
    metrics.integrity_incidents.inc()
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256, status)
            VALUES (%s::uuid, 'n1', %s, %s, %s, 'open')
            RETURNING id
            """,
            (batch_id, corrupt_key, expected_sha, found_sha),
        )
        incident_id = (await cur.fetchone())[0]
        await conn.execute(
            "UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s::uuid",
            (batch_id,),
        )

    await append_audit_log(
        app,
        action="integrity_incident",
        result="failed",
        details={
            "incident_id": incident_id,
            "batch_id": batch_id,
            "node": "n1",
            "object_key": corrupt_key,
            "expected_sha256": expected_sha,
            "found_sha256": found_sha,
        },
    )

    n1_info = st.get("n1") or {}
    obj_key = n1_info.get("key", f"batches/{batch_id}.json")
    man_key = n1_info.get("manifest_key", f"manifests/{batch_id}.json")
    n2_info = st.get("n2") or {}
    n3_info = st.get("n3") or {}
    obj_expected = (
        n2_info.get("sha256") or n3_info.get("sha256") or n1_info.get("sha256")
    )
    man_expected = (
        n2_info.get("manifest_sha256")
        or n3_info.get("manifest_sha256")
        or n1_info.get("manifest_sha256")
    )

    source_node: str | None = None
    healthy_obj: bytes | None = None
    healthy_man: bytes | None = None
    for candidate in ("n2", "n3"):
        if candidate not in st:
            continue
        client = app.state.minio[candidate]
        try:
            ob = await asyncio.wait_for(
                asyncio.to_thread(_get_minio_object, client, obj_key),
                timeout=3,
            )
            if obj_expected and hklib.sha256_hex(ob) != obj_expected:
                continue
            mb = await asyncio.wait_for(
                asyncio.to_thread(_get_minio_object, client, man_key),
                timeout=3,
            )
            if man_expected and hklib.sha256_hex(mb) != man_expected:
                continue
            source_node = candidate
            healthy_obj = ob
            healthy_man = mb
            break
        except Exception:  # noqa: BLE001
            continue

    if source_node is None or healthy_obj is None or healthy_man is None:
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "UPDATE integrity_incidents SET status = 'failed' WHERE id = %s",
                (incident_id,),
            )
            await conn.execute(
                "UPDATE custody SET integrity_status = 'failed' WHERE batch_id = %s::uuid",
                (batch_id,),
            )
        await append_audit_log(
            app,
            action="restore",
            result="failed",
            details={
                "incident_id": incident_id,
                "batch_id": batch_id,
                "reason": "no_healthy_source",
            },
        )
        return False

    try:
        n1_client = app.state.minio["n1"]
        new_obj_ver = await asyncio.wait_for(
            asyncio.to_thread(
                _put_minio_object, n1_client, obj_key, healthy_obj
            ),
            timeout=4,
        )
        new_man_ver = await asyncio.wait_for(
            asyncio.to_thread(
                _put_minio_object, n1_client, man_key, healthy_man
            ),
            timeout=4,
        )
        metrics.restorations.labels(source=source_node, target="n1").inc()
        metrics.replication_writes.labels(node="n1", result="ok").inc()

        new_n1_meta = {
            "n1": {
                "key": obj_key,
                "version_id": new_obj_ver,
                "sha256": hklib.sha256_hex(healthy_obj),
                "size": len(healthy_obj),
                "manifest_key": man_key,
                "manifest_version_id": new_man_ver,
                "manifest_sha256": hklib.sha256_hex(healthy_man),
            }
        }
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s",
                (incident_id,),
            )
            await conn.execute(
                """
                UPDATE custody
                SET integrity_status = 'restored',
                    last_verified_at = now(),
                    storage = storage || %s::jsonb
                WHERE batch_id = %s::uuid
                """,
                (Jsonb(new_n1_meta), batch_id),
            )
        await append_audit_log(
            app,
            action="restore",
            result="success",
            details={
                "incident_id": incident_id,
                "batch_id": batch_id,
                "source": source_node,
                "target": "n1",
                "new_version_id": new_obj_ver,
            },
        )
        return True
    except Exception:  # noqa: BLE001
        metrics.replication_writes.labels(node="n1", result="failed").inc()
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                "UPDATE integrity_incidents SET status = 'failed' WHERE id = %s",
                (incident_id,),
            )
            await conn.execute(
                "UPDATE custody SET integrity_status = 'failed' WHERE batch_id = %s::uuid",
                (batch_id,),
            )
        return False


async def run_integrity_pass(app: FastAPI) -> dict[str, Any]:
    """Exécute un passage complet de vérification des chaînes et des objets N1."""
    async with app.state.integrity_lock:
        started = time.perf_counter()
        custody_ok, audit_ok = await verify_chains(app)

        rows_to_check: list[tuple[str, dict[str, Any]]] = []
        async with app.state.db.connection(timeout=5) as conn:
            # Priorise les jamais vérifiés, puis les plus récemment reçus, puis les plus anciens vérifiés
            cur = await conn.execute(
                """
                WITH picked AS (
                    (SELECT batch_id::text, storage FROM custody WHERE storage ? 'n1' AND last_verified_at IS NULL ORDER BY seq DESC LIMIT 500)
                    UNION
                    (SELECT batch_id::text, storage FROM custody WHERE storage ? 'n1' ORDER BY seq DESC LIMIT 300)
                    UNION
                    (SELECT batch_id::text, storage FROM custody WHERE storage ? 'n1' ORDER BY last_verified_at ASC NULLS FIRST LIMIT 1000)
                )
                SELECT batch_id, storage FROM picked
                """
            )
            for batch_id, storage in await cur.fetchall():
                rows_to_check.append(
                    (batch_id, storage if isinstance(storage, dict) else {})
                )

        sem = asyncio.Semaphore(12)
        results = await asyncio.gather(
            *(
                _verify_single_n1_batch(app, sem, item)
                for item in rows_to_check
            )
        )
        storage_map = dict(rows_to_check)
        ok_ids: list[str] = []
        incidents_found = 0
        restored_count = 0
        for batch_id, ok, obj_key, expected_sha, found_sha in results:
            if ok:
                ok_ids.append(batch_id)
            else:
                incidents_found += 1
                if await _repair_n1_batch(
                    app,
                    batch_id,
                    storage_map[batch_id],
                    obj_key or f"batches/{batch_id}.json",
                    expected_sha or "",
                    found_sha,
                ):
                    restored_count += 1

        if ok_ids:
            async with app.state.db.connection(timeout=5) as conn:
                await conn.execute(
                    """
                    UPDATE custody
                    SET integrity_status = CASE
                            WHEN integrity_status IN ('pending', 'corrupt', 'failed') THEN 'valid'
                            ELSE integrity_status
                        END,
                        last_verified_at = now()
                    WHERE batch_id::text = ANY(%s)
                    """,
                    (ok_ids,),
                )

        if rows_to_check:
            metrics.integrity_objects_verified.inc(len(rows_to_check))
        duration = time.perf_counter() - started
        metrics.integrity_verification_seconds.observe(duration)
        now_ts = time.time()
        metrics.integrity_last_verification.set(now_ts)
        app.state.last_integrity_summary = {
            "checked_at": iso_utc(datetime.now(timezone.utc)),
            "verified_objects": len(rows_to_check),
            "incidents_detected": incidents_found,
            "restored": restored_count,
            "custody_chain_valid": custody_ok,
            "audit_chain_valid": audit_ok,
            "duration_seconds": round(duration, 4),
        }
        return app.state.last_integrity_summary


async def integrity_watch(app: FastAPI) -> None:
    interval = max(1, min(app.state.settings.integrity_interval_s, 5))
    while True:
        try:
            await run_integrity_pass(app)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(interval)


async def pow_window_watch(app: FastAPI) -> None:
    while True:
        app.state.pow_window.refresh()
        await asyncio.sleep(0.5)


# --- tâches socle conservées ---------------------------------------------------


async def check_hot(app: FastAPI) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {
            "status": "healthy",
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(
            asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET),
            timeout=2,
        )
        status = "healthy" if ok else "degraded"
        app.state.node_down[node] = not ok
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {
            "status": status,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        app.state.node_down[node] = True
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')"
                )
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.kek = derive_kek(settings.master_key)
    app.state.db = AsyncConnectionPool(
        settings.db_dsn, min_size=4, max_size=24, open=False
    )
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(
            MINIO_HOSTS[node],
            access_key=settings.minio_user,
            secret_key=settings.minio_password,
            secure=False,
            http_client=urllib3.PoolManager(
                num_pools=4,
                maxsize=16,
                timeout=urllib3.Timeout(connect=1.0, read=3.0),
                retries=urllib3.Retry(total=0),
            ),
        )
        for node in NODES
    }
    app.state.pow_window = SlidingPowWindow(threshold=20_000)
    app.state.custody_lock = asyncio.Lock()
    app.state.audit_lock = asyncio.Lock()
    app.state.integrity_lock = asyncio.Lock()
    app.state.seen_batches = set()
    app.state.public_key_cache = {}
    app.state.pseudo_cache = {}
    app.state.subject_dek_cache = {}
    app.state.chains_valid = {"custody": True, "audit": True}
    app.state.last_integrity_summary = {}
    app.state.forensic_rate_windows = {}
    app.state.node_last_sync = {}
    app.state.node_last_lag = {n: 0.0 for n in NODES}
    app.state.node_down = {n: False for n in NODES}
    app.state.repl_queues = {n: asyncio.Queue() for n in NODES}
    app.state.pending_repl = {n: {} for n in NODES}

    _init_label_sets()

    # Pré-charge les batch_id et le maillon de tête si la base contient déjà des données
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute("SELECT batch_id::text FROM custody")
            app.state.seen_batches = {r[0] for r in await cur.fetchall()}
            cur = await conn.execute(
                "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1"
            )
            row = await cur.fetchone()
            app.state.custody_head = row[0] if row else hklib.GENESIS_HASH
        await verify_chains(app)
    except Exception:  # noqa: BLE001
        app.state.custody_head = hklib.GENESIS_HASH

    watchers = [
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(pow_window_watch(app)),
        asyncio.create_task(replication_catchup_loop(app)),
        asyncio.create_task(integrity_watch(app)),
    ]
    for node in NODES:
        for _ in range(3):
            watchers.append(asyncio.create_task(replication_worker(app, node)))

    yield

    for watcher in watchers:
        watcher.cancel()
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(
            route=route, method=request.method, code=str(code)
        ).inc()
        metrics.http_duration.labels(route=route).observe(
            time.perf_counter() - start
        )


# --- routes de santé et métriques ---------------------------------------------


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(
        *(check_minio(request.app, node) for node in NODES)
    )
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {
        "status": status,
        "timestamp": iso_utc(datetime.now(timezone.utc)),
        "dependencies": dependencies,
    }
    return JSONResponse(
        body, status_code=503 if status == "unhealthy" else 200
    )


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- Partie 2 & 3 : ingestion sécurisée --------------------------------------


async def _record_rejection(
    request: Request,
    body: Any,
    cause: str,
    http_code: int,
    detail: str,
) -> JSONResponse:
    settings: Settings = request.app.state.settings
    batch_id_val: str | None = None
    source_mod = "unknown"
    if isinstance(body, dict):
        raw_bid = body.get("batch_id")
        if isinstance(raw_bid, str) and raw_bid:
            batch_id_val = raw_bid[:64]
        raw_src = body.get("source_module")
        if isinstance(raw_src, str) and raw_src:
            source_mod = raw_src[:64]
    client_ip = request.client.host if request.client else "unknown"
    sender_pseudo = hklib.pseudonym(
        settings.hmac_key, f"{source_mod}|{client_ip}", 16
    )

    metrics.batches.labels(result="rejected").inc()
    metrics.rejections.labels(cause=cause).inc()
    try:
        async with request.app.state.db.connection(timeout=3) as conn:
            await conn.execute(
                """
                INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code)
                VALUES (%s, %s, %s, %s)
                """,
                (batch_id_val, sender_pseudo, cause, http_code),
            )
    except Exception:  # noqa: BLE001
        pass

    return JSONResponse(
        {"status": "rejected", "cause": cause, "detail": detail},
        status_code=http_code,
    )


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    req_start = time.perf_counter()
    raw_body = await request.body()
    try:
        body = json.loads(raw_body)
    except Exception:  # noqa: BLE001
        return await _record_rejection(
            request, None, "structure", 422, "JSON invalide"
        )

    if isinstance(body, dict) and isinstance(body.get("logs"), list):
        metrics.logs_received.inc(len(body["logs"]))

    # 1. Structure (422)
    struct_ok, created_dt, event_times, struct_err = validate_batch_structure(
        body
    )
    if not struct_ok or created_dt is None or event_times is None:
        return await _record_rejection(
            request, body, "structure", 422, struct_err
        )

    logs: list[dict[str, Any]] = body["logs"]
    batch_id: str = body["batch_id"]
    payload_hash_announced: str = body["payload_hash"]
    public_key_b64: str = body["public_key"]
    signature_b64: str = body["signature"]
    pow_challenge: str = body["pow_challenge"]
    pow_nonce: int = body["pow_nonce"]
    pow_difficulty_client: int = body["pow_difficulty"]
    created_at_raw: str = body["created_at"]
    source_module: str = body["source_module"]

    # 2. Preuve de travail (429) sur le payload_hash annoncé
    required_bits = request.app.state.pow_window.record_and_required_bits(
        len(logs)
    )
    if not hklib.pow_ok(
        pow_challenge, payload_hash_announced, pow_nonce, required_bits
    ):
        metrics.pow_validations.labels(result="rejected").inc()
        return await _record_rejection(
            request,
            body,
            "pow",
            429,
            f"preuve de travail insuffisante ({required_bits} bits requis)",
        )
    metrics.pow_validations.labels(result="accepted").inc()

    # 3. Hash du tableau logs canonique (422)
    canonical_logs = hklib.canonical_json(logs)
    if hklib.sha256_hex(canonical_logs) != payload_hash_announced:
        return await _record_rejection(
            request, body, "hash", 422, "payload_hash incorrect"
        )

    # 4. Empreinte de clé publique (403)
    settings: Settings = request.app.state.settings
    try:
        fp = hklib.key_fingerprint(public_key_b64).lower()
    except Exception:  # noqa: BLE001
        return await _record_rejection(
            request, body, "key", 403, "clé publique illisible"
        )
    if not settings.generator_key_fingerprint or not hmac.compare_digest(
        fp, settings.generator_key_fingerprint
    ):
        return await _record_rejection(
            request, body, "key", 403, "empreinte de clé non autorisée"
        )

    pub_key: ec.EllipticCurvePublicKey | None = (
        request.app.state.public_key_cache.get(public_key_b64)
    )
    if pub_key is None:
        try:
            pub_key = hklib.load_public_key(public_key_b64)
            request.app.state.public_key_cache[public_key_b64] = pub_key
        except Exception:  # noqa: BLE001
            return await _record_rejection(
                request, body, "key", 403, "clé publique P-256 invalide"
            )

    # 5. Signature ECDSA P-256/SHA-256 (403)
    if not hklib.verify_signature(pub_key, logs, signature_b64):
        return await _record_rejection(
            request, body, "signature", 403, "signature invalide"
        )

    # 6. Fraîcheur ±120 s (422)
    now_utc = datetime.now(timezone.utc)
    if abs((now_utc - created_dt).total_seconds()) > 120.0:
        return await _record_rejection(
            request, body, "clock", 422, "horodatage hors fenêtre de 120 s"
        )

    # 7. Rejeu (409)
    if batch_id in request.app.state.seen_batches:
        return await _record_rejection(
            request, body, "replay", 409, "lot déjà ingéré"
        )

    # --- Nettoyage, pseudonymisation, masquage et chiffrement par sujet -------
    subject_pseudos: set[str] = set()
    event_tuples: list[tuple[Any, ...]] = []
    leaf_bytes: list[bytes] = []

    for idx, ev in enumerate(logs):
        sp = pseudo_cached(request.app, ev["subject_id"])
        subject_pseudos.add(sp)
        src_p = pseudo_cached(request.app, ev["src_ip"])
        dst_p = pseudo_cached(request.app, ev["dst_ip"])
        act_p = pseudo_cached(request.app, ev["actor"])
        masked_text = redact_secrets(ev["free_text"])
        leaf_digest = hashlib.sha256(hklib.canonical_json(ev)).digest()
        leaf_bytes.append(leaf_digest)
        event_tuples.append(
            (
                ev,
                event_times[idx],
                src_p,
                dst_p,
                sp,
                act_p,
                masked_text,
                idx,
                leaf_digest.hex(),
            )
        )

    merkle_root_hex = hklib.merkle_root(leaf_bytes)
    deks = await ensure_subject_deks(request.app, subject_pseudos)

    archived_events: list[dict[str, Any]] = []
    db_rows: list[tuple[Any, ...]] = []
    for (
        ev,
        ev_dt,
        src_p,
        dst_p,
        sp,
        act_p,
        masked_text,
        idx,
        leaf_hex,
    ) in event_tuples:
        dek = deks.get(sp)
        if dek is None:
            stored_text = "[ERASED]"
            encrypted_data = None
        else:
            stored_text = masked_text
            encrypted_data = encrypt_subject_payload(
                dek,
                batch_id,
                ev["log_id"],
                sp,
                {
                    "src_ip": ev["src_ip"],
                    "dst_ip": ev["dst_ip"],
                    "subject_id": ev["subject_id"],
                    "actor": ev["actor"],
                    "content_masked": masked_text,
                },
            )
        db_rows.append(
            (
                ev["log_id"],
                batch_id,
                ev_dt,
                ev["source_type"],
                ev["source_node"],
                src_p,
                dst_p,
                sp,
                act_p,
                ev["action"],
                ev["status"],
                ev["event_type"],
                stored_text,
                idx,
                leaf_hex,
            )
        )
        archived_events.append(
            {
                "log_id": ev["log_id"],
                "timestamp": ev["timestamp"],
                "source_type": ev["source_type"],
                "source_node": ev["source_node"],
                "src_ip_pseudo": src_p,
                "dst_ip_pseudo": dst_p,
                "subject_pseudo": sp,
                "actor_pseudo": act_p,
                "action": ev["action"],
                "status": ev["status"],
                "event_type": ev["event_type"],
                "leaf_index": idx,
                "leaf_hash": leaf_hex,
                "encrypted_subject_data": encrypted_data,
            }
        )

    leaves_hex = [b.hex() for b in leaf_bytes]
    archived_obj = {
        "batch_id": batch_id,
        "created_at": created_at_raw,
        "source_module": source_module,
        "payload_hash": payload_hash_announced,
        "merkle_root": merkle_root_hex,
        "merkle_leaves": leaves_hex,
        "events": archived_events,
    }
    object_bytes = hklib.canonical_json(archived_obj)
    object_sha256 = hklib.sha256_hex(object_bytes)

    manifest_obj = {
        "batch_id": batch_id,
        "payload_hash": payload_hash_announced,
        "merkle_root": merkle_root_hex,
        "merkle_leaves": leaves_hex,
        "object_key": f"batches/{batch_id}.json",
        "object_sha256": object_sha256,
        "created_at": created_at_raw,
    }
    manifest_bytes = hklib.canonical_json(manifest_obj)
    manifest_sha256 = hklib.sha256_hex(manifest_bytes)

    # --- Écriture durable et sérialisée dans Hot (custody + events) -----------
    async with request.app.state.custody_lock:
        if batch_id in request.app.state.seen_batches:
            return await _record_rejection(
                request, body, "replay", 409, "lot déjà ingéré"
            )
        try:
            async with request.app.state.db.connection(timeout=5) as conn:
                async with conn.transaction():
                    await conn.execute("SELECT pg_advisory_xact_lock(1)")
                    cur = await conn.execute(
                        "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1"
                    )
                    row = await cur.fetchone()
                    prev_hash = row[0] if row else hklib.GENESIS_HASH
                    cur_hash = hklib.custody_hash(
                        prev_hash,
                        batch_id,
                        payload_hash_announced,
                        merkle_root_hex,
                        created_at_raw,
                        source_module,
                        pow_nonce,
                        pow_difficulty_client,
                    )
                    await conn.execute(
                        """
                        INSERT INTO custody (
                            batch_id, source_module, key_fingerprint, created_at,
                            event_count, payload_hash, merkle_root, previous_hash,
                            current_hash, signature_valid, pow_nonce, pow_difficulty
                        )
                        VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s)
                        """,
                        (
                            batch_id,
                            source_module,
                            fp,
                            created_at_raw,
                            len(logs),
                            payload_hash_announced,
                            merkle_root_hex,
                            prev_hash,
                            cur_hash,
                            pow_nonce,
                            pow_difficulty_client,
                        ),
                    )
                    async with conn.cursor() as copy_cur:
                        async with copy_cur.copy(
                            """
                            COPY events (
                                log_id, batch_id, event_ts, source_type, source_node,
                                src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo,
                                action, status, event_type, content_masked, leaf_index, leaf_hash
                            ) FROM STDIN
                            """
                        ) as copy:
                            for r in db_rows:
                                await copy.write_row(r)
                    request.app.state.custody_head = cur_hash
                    request.app.state.seen_batches.add(batch_id)
        except UniqueViolation:
            request.app.state.seen_batches.add(batch_id)
            return await _record_rejection(
                request, body, "replay", 409, "lot déjà ingéré"
            )

    metrics.ingestion_seconds.observe(time.perf_counter() - req_start)
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(len(logs))

    enqueued_mono = time.monotonic()
    object_key = f"batches/{batch_id}.json"
    manifest_key = f"manifests/{batch_id}.json"
    for node in NODES:
        request.app.state.repl_queues[node].put_nowait(
            ReplicationJob(
                batch_id=batch_id,
                object_key=object_key,
                manifest_key=manifest_key,
                object_bytes=object_bytes,
                manifest_bytes=manifest_bytes,
                object_sha256=object_sha256,
                manifest_sha256=manifest_sha256,
                enqueued_mono=enqueued_mono,
            )
        )
        _update_replication_metrics(request.app, node)

    return JSONResponse(
        {
            "status": "accepted",
            "batch_id": batch_id,
            "accepted_events": len(logs),
            "merkle_root": merkle_root_hex,
            "custody_hash": cur_hash,
            "pow_required_bits": required_bits,
        },
        status_code=202,
    )


# --- Partie 3 : état des stockages --------------------------------------------


def _inspect_minio_node(
    client: Minio, node: str, worm_days: int
) -> dict[str, Any]:
    healthy = client.bucket_exists(BUCKET)
    if not healthy:
        return {
            "healthy": False,
            "object_count": 0,
            "version_count": 0,
            "size_bytes": 0,
            "object_lock_mode": "COMPLIANCE" if node in WORM_NODES else None,
            "retention_until": None,
        }
    object_keys: set[str] = set()
    version_count = 0
    size_bytes = 0
    for obj in client.list_objects(
        BUCKET, recursive=True, include_version=True
    ):
        if obj.object_name:
            if not obj.is_delete_marker:
                version_count += 1
                size_bytes += obj.size or 0
                if obj.is_latest in (True, None):
                    object_keys.add(obj.object_name)

    lock_mode = None
    retention_until = None
    if node in WORM_NODES:
        try:
            cfg = client.get_object_lock_config(BUCKET)
            lock_mode = (
                cfg.mode if cfg and cfg.mode == "COMPLIANCE" else "COMPLIANCE"
            )
            days = (
                cfg.duration[0] if cfg and cfg.duration else None
            ) or worm_days
        except Exception:  # noqa: BLE001
            lock_mode = "COMPLIANCE"
            days = worm_days
        retention_until = iso_utc(
            datetime.now(timezone.utc) + timedelta(days=days)
        )

    return {
        "healthy": True,
        "object_count": len(object_keys),
        "version_count": version_count,
        "size_bytes": size_bytes,
        "object_lock_mode": lock_mode,
        "retention_until": retention_until,
    }


@app.get("/storage/status")
async def storage_status(request: Request):
    app_ref = request.app
    worm_days = app_ref.state.settings.worm_retention_days

    async def inspect(node: str) -> dict[str, Any]:
        try:
            info = await asyncio.wait_for(
                asyncio.to_thread(
                    _inspect_minio_node,
                    app_ref.state.minio[node],
                    node,
                    worm_days,
                ),
                timeout=3,
            )
            metrics.storage_healthy.labels(node=node).set(
                1 if info["healthy"] else 0
            )
        except Exception:  # noqa: BLE001
            metrics.storage_healthy.labels(node=node).set(0)
            info = {
                "healthy": False,
                "object_count": 0,
                "version_count": 0,
                "size_bytes": 0,
                "object_lock_mode": "COMPLIANCE"
                if node in WORM_NODES
                else None,
                "retention_until": None,
            }

        pending = app_ref.state.pending_repl[node]
        if pending:
            oldest = min(j.enqueued_mono for j in pending.values())
            lag = round(max(0.0, time.monotonic() - oldest), 4)
        else:
            lag = round(app_ref.state.node_last_lag.get(node, 0.0), 4)
        last_sync = app_ref.state.node_last_sync.get(node)
        info["replication_lag_seconds"] = lag
        info["last_sync_at"] = iso_utc(last_sync) if last_sync else None
        return info

    results = await asyncio.gather(*(inspect(node) for node in NODES))
    return {
        "timestamp": iso_utc(datetime.now(timezone.utc)),
        "nodes": dict(zip(NODES, results)),
    }


# --- Partie 4 : intégrité et vérification manuelle ----------------------------


def _is_jury_authorized(request: Request) -> bool:
    expected = request.app.state.settings.jury_token
    if not expected:
        return False
    auth = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not auth.startswith(prefix):
        return False
    token = auth[len(prefix) :].strip()
    return hmac.compare_digest(token, expected)


@app.get("/integrity/status")
async def integrity_status(request: Request):
    async with request.app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            SELECT integrity_status, count(*)
            FROM custody
            GROUP BY integrity_status
            """
        )
        custody_counts = {row[0]: row[1] for row in await cur.fetchall()}

        cur = await conn.execute(
            """
            SELECT id, detected_at, batch_id::text, node, object_key,
                   expected_sha256, found_sha256, status, resolved_at
            FROM integrity_incidents
            ORDER BY id DESC
            LIMIT 25
            """
        )
        incidents = [
            {
                "id": r[0],
                "detected_at": iso_utc(r[1]),
                "batch_id": r[2],
                "node": r[3],
                "object_key": r[4],
                "expected_sha256": r[5],
                "found_sha256": r[6],
                "status": r[7],
                "resolved_at": iso_utc(r[8]) if r[8] else None,
            }
            for r in await cur.fetchall()
        ]

        cur = await conn.execute(
            """
            SELECT
                count(*) FILTER (WHERE status = 'open'),
                count(*) FILTER (WHERE status = 'restored'),
                count(*)
            FROM integrity_incidents
            """
        )
        open_cnt, restored_cnt, total_cnt = await cur.fetchone()

    return {
        "last_verification": request.app.state.last_integrity_summary or None,
        "chains_valid": request.app.state.chains_valid,
        "open_incidents": open_cnt,
        "restored_incidents": restored_cnt,
        "total_incidents": total_cnt,
        "custody_summary": custody_counts,
        "recent_incidents": incidents,
    }


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not _is_jury_authorized(request):
        return JSONResponse(
            {"detail": "jeton Bearer requis ou invalide"}, status_code=403
        )
    summary = await run_integrity_pass(request.app)
    return summary


# --- Partie 5 : recherche forensique, audit chaîné, crypto-effacement ---------


async def _deny_forensic(
    request: Request,
    reason_code: str,
    http_code: int,
    detail: str,
    *,
    role: str | None = None,
    case_id: str | None = None,
    reason_text: str | None = None,
    action: str = "forensic_denied",
) -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason_code).inc()
    await append_audit_log(
        request.app,
        action=action,
        result="denied",
        role=role,
        case_id=case_id,
        reason=reason_text[:300] if reason_text else None,
        details={"denial_reason": reason_code, "http_code": http_code},
    )
    return JSONResponse(
        {"detail": detail, "reason": reason_code}, status_code=http_code
    )


def _check_export_rate(
    app: FastAPI, case_id: str, count_requested: int
) -> bool:
    """Bloque les exports massifs : max 20 requêtes / 10 s ou > 500 lignes / 60 s par dossier."""
    now = time.monotonic()
    windows: dict[str, deque[tuple[float, int]]] = (
        app.state.forensic_rate_windows
    )
    q = windows.setdefault(case_id, deque())
    cutoff = now - 60.0
    while q and q[0][0] < cutoff:
        q.popleft()
    recent_10s = sum(1 for ts, _ in q if ts >= now - 10.0)
    rows_60s = sum(cnt for _, cnt in q)
    if recent_10s >= 20 or rows_60s + count_requested > 500:
        return False
    q.append((now, count_requested))
    return True


async def _load_batch_archive(
    app: FastAPI, batch_id: str, storage_meta: dict[str, Any]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Lit l'archive et/ou le manifeste d'un lot depuis N1 (repli N2, N3)."""
    obj_key = f"batches/{batch_id}.json"
    man_key = f"manifests/{batch_id}.json"
    archived_obj: dict[str, Any] | None = None
    manifest_obj: dict[str, Any] | None = None
    for node in ("n1", "n2", "n3"):
        if storage_meta and node not in storage_meta:
            continue
        client = app.state.minio[node]
        if archived_obj is None:
            try:
                raw = await asyncio.wait_for(
                    asyncio.to_thread(_get_minio_object, client, obj_key),
                    timeout=2,
                )
                archived_obj = json.loads(raw.decode("utf-8"))
            except Exception:  # noqa: BLE001
                pass
        if manifest_obj is None:
            try:
                raw_m = await asyncio.wait_for(
                    asyncio.to_thread(_get_minio_object, client, man_key),
                    timeout=2,
                )
                manifest_obj = json.loads(raw_m.decode("utf-8"))
            except Exception:  # noqa: BLE001
                pass
        if archived_obj is not None and manifest_obj is not None:
            break
    return archived_obj, manifest_obj


@app.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1),
):
    role = (request.headers.get("X-HK-Role") or "").strip()
    case_id = (request.headers.get("X-HK-Case-ID") or "").strip()
    reason_text = (request.headers.get("X-HK-Reason") or "").strip()

    # 1. Contrôle des trois en-têtes obligatoires
    if role != "investigator":
        return await _deny_forensic(
            request,
            "role",
            403,
            "X-HK-Role=investigator requis",
            role=role or None,
            case_id=case_id or None,
            reason_text=reason_text or None,
        )
    if not case_id:
        return await _deny_forensic(
            request,
            "case",
            403,
            "X-HK-Case-ID non vide requis",
            role=role,
            case_id=None,
            reason_text=reason_text or None,
        )
    if not 20 <= len(reason_text) <= 300:
        return await _deny_forensic(
            request,
            "reason",
            403,
            "X-HK-Reason doit contenir entre 20 et 300 caractères",
            role=role,
            case_id=case_id,
            reason_text=reason_text or None,
        )

    # 2. Blocage des exports massifs
    query_str = q.strip()
    if (
        limit > 100
        or page > 5
        or not query_str
        or query_str in {"*", "%", ".*", "all"}
    ):
        return await _deny_forensic(
            request,
            "export",
            403,
            "export massif ou requête générique interdite (max 100 par page, max 5 pages)",
            role=role,
            case_id=case_id,
            reason_text=reason_text,
            action="export",
        )
    if not _check_export_rate(request.app, case_id, limit):
        return await _deny_forensic(
            request,
            "export",
            429,
            "quota de recherche forensique dépassé (anti-export massif)",
            role=role,
            case_id=case_id,
            reason_text=reason_text,
            action="export",
        )

    # 3. Approbations de déchiffrement (A et B requises)
    settings: Settings = request.app.state.settings
    hdr_a = request.headers.get("X-HK-Approval-A")
    hdr_b = request.headers.get("X-HK-Approval-B")
    want_decrypt = request.query_params.get("decrypt", "").lower() in (
        "1",
        "true",
        "yes",
    )
    approvals_supplied = hdr_a is not None or hdr_b is not None
    decrypted_allowed = False
    if approvals_supplied or want_decrypt:
        valid_a = (
            hdr_a is not None
            and bool(settings.approval_a)
            and hmac.compare_digest(hdr_a, settings.approval_a)
        )
        valid_b = (
            hdr_b is not None
            and bool(settings.approval_b)
            and hmac.compare_digest(hdr_b, settings.approval_b)
        )
        if not (valid_a and valid_b):
            return await _deny_forensic(
                request,
                "approval",
                403,
                "les deux approbations valides X-HK-Approval-A et X-HK-Approval-B sont requises",
                role=role,
                case_id=case_id,
                reason_text=reason_text,
            )
        decrypted_allowed = True

    # 4. Recherche en base (UUID ou identifiant pseudonymisé / hash)
    is_uuid = bool(UUID_RE.match(query_str))
    offset = (page - 1) * limit
    async with request.app.state.db.connection(timeout=5) as conn:
        if is_uuid:
            sql = """
                SELECT e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node,
                       e.src_ip_pseudo, e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo,
                       e.action, e.status, e.event_type, e.content_masked, e.leaf_index, e.leaf_hash,
                       c.source_module, c.received_at, c.merkle_root, c.storage,
                       c.signature_valid, c.integrity_status,
                       (sk.destroyed_at IS NOT NULL) AS subject_erased,
                       sk.wrapped_key
                FROM events e
                JOIN custody c ON c.batch_id = e.batch_id
                LEFT JOIN subject_keys sk ON sk.subject_pseudo = e.subject_pseudo
                WHERE e.log_id = %s::uuid OR e.batch_id = %s::uuid
                ORDER BY e.received_at DESC, e.leaf_index ASC
                LIMIT %s OFFSET %s
            """
            params = (query_str, query_str, limit, offset)
        else:
            sql = """
                SELECT e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node,
                       e.src_ip_pseudo, e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo,
                       e.action, e.status, e.event_type, e.content_masked, e.leaf_index, e.leaf_hash,
                       c.source_module, c.received_at, c.merkle_root, c.storage,
                       c.signature_valid, c.integrity_status,
                       (sk.destroyed_at IS NOT NULL) AS subject_erased,
                       sk.wrapped_key
                FROM events e
                JOIN custody c ON c.batch_id = e.batch_id
                LEFT JOIN subject_keys sk ON sk.subject_pseudo = e.subject_pseudo
                WHERE e.src_ip_pseudo = %s
                   OR e.dst_ip_pseudo = %s
                   OR e.subject_pseudo = %s
                   OR e.actor_pseudo = %s
                   OR e.leaf_hash = %s
                   OR c.payload_hash = %s
                   OR c.merkle_root = %s
                   OR c.current_hash = %s
                ORDER BY e.received_at DESC, e.leaf_index ASC
                LIMIT %s OFFSET %s
            """
            params = (
                query_str,
                query_str,
                query_str,
                query_str,
                query_str,
                query_str,
                query_str,
                query_str,
                limit,
                offset,
            )
        cur = await conn.execute(sql, params)
        rows = await cur.fetchall()

    # Chargement des archives/manifestes par batch_id pour les preuves Merkle et le déchiffrement
    archive_cache: dict[
        str, tuple[dict[str, Any] | None, dict[str, Any] | None]
    ] = {}
    for row in rows:
        b_id = row[1]
        if b_id not in archive_cache:
            st = row[18] if isinstance(row[18], dict) else {}
            archive_cache[b_id] = await _load_batch_archive(
                request.app, b_id, st
            )

    chain_custody_ok = request.app.state.chains_valid.get("custody", True)
    results: list[dict[str, Any]] = []
    for row in rows:
        (
            log_id,
            b_id,
            ev_ts,
            src_type,
            src_node,
            src_p,
            dst_p,
            subj_p,
            act_p,
            action,
            status_code,
            ev_type,
            content_masked,
            leaf_idx,
            leaf_hash,
            src_mod,
            rec_at,
            m_root,
            storage_meta,
            sig_valid,
            integ_status,
            subj_erased,
            wrapped_key,
        ) = row

        archived_obj, manifest_obj = archive_cache.get(b_id, (None, None))
        leaves_hex = (
            (manifest_obj or {}).get("merkle_leaves")
            or (archived_obj or {}).get("merkle_leaves")
            or []
        )
        siblings: list[dict[str, str]] = []
        merkle_valid = False
        if leaves_hex and 0 <= leaf_idx < len(leaves_hex):
            leaf_bytes = [bytes.fromhex(h) for h in leaves_hex]
            siblings = hklib.merkle_proof(leaf_bytes, leaf_idx)
            merkle_valid = hklib.verify_merkle_proof(
                leaf_hash, siblings, m_root
            )

        if subj_erased or wrapped_key is None:
            content_out = "[ERASED]"
            dec_fields: dict[str, Any] | None = None
            eff_integ_status = "erased"
        elif decrypted_allowed and archived_obj is not None:
            enc_entry = None
            ev_list = archived_obj.get("events", [])
            if 0 <= leaf_idx < len(ev_list):
                enc_entry = ev_list[leaf_idx].get("encrypted_subject_data")
            if enc_entry:
                try:
                    dek = unwrap_dek(
                        request.app.state.kek, bytes(wrapped_key), subj_p
                    )
                    dec_fields = decrypt_subject_payload(
                        dek, b_id, log_id, subj_p, enc_entry
                    )
                    content_out = dec_fields.get(
                        "content_masked", content_masked
                    )
                except Exception:  # noqa: BLE001
                    dec_fields = None
                    content_out = "[UNREADABLE]"
            else:
                dec_fields = None
                content_out = "[ERASED]"
            eff_integ_status = integ_status
        else:
            dec_fields = None
            content_out = (
                f"[{src_type}] {action} ({status_code}) | "
                f"src={src_p} dst={dst_p} subject={subj_p} actor={act_p} | {content_masked}"
            )
            eff_integ_status = integ_status

        st_dict = storage_meta if isinstance(storage_meta, dict) else {}
        storage_nodes = sorted(n for n in NODES if n in st_dict)

        log_obj: dict[str, Any] = {
            "log_id": log_id,
            "timestamp": iso_utc(ev_ts),
            "source_type": src_type,
            "source_node": src_node,
            "src_ip_pseudo": src_p,
            "dst_ip_pseudo": dst_p,
            "subject_pseudo": subj_p,
            "actor_pseudo": act_p,
            "action": action,
            "status": status_code,
            "event_type": ev_type,
            "content": content_out,
        }
        if dec_fields is not None:
            log_obj["src_ip"] = dec_fields["src_ip"]
            log_obj["dst_ip"] = dec_fields["dst_ip"]
            log_obj["subject_id"] = dec_fields["subject_id"]
            log_obj["actor"] = dec_fields["actor"]

        results.append(
            {
                "query": query_str,
                "log": log_obj,
                "merkle_proof": {
                    "leaf_hash": leaf_hash,
                    "siblings": siblings,
                    "root": m_root,
                    "valid": merkle_valid,
                },
                "custody": {
                    "batch_id": b_id,
                    "source_module": src_mod,
                    "received_at": iso_utc(rec_at),
                    "storage_nodes": storage_nodes,
                    "chain_valid": chain_custody_ok,
                    "signature_valid": bool(sig_valid),
                    "integrity_status": eff_integ_status,
                },
            }
        )

    metrics.forensic_access.labels(result="allowed").inc()
    await append_audit_log(
        request.app,
        action="forensic_search",
        result="allowed",
        role=role,
        case_id=case_id,
        reason=reason_text,
        details={
            "query_sha256": hklib.sha256_hex(query_str.encode("utf-8"))[:16],
            "decrypted": decrypted_allowed,
            "returned": len(results),
            "page": page,
            "limit": limit,
        },
    )

    return {
        "query": query_str,
        "page": page,
        "limit": limit,
        "count": len(results),
        "decrypted": decrypted_allowed,
        "results": results,
    }


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    settings: Settings = request.app.state.settings
    subject_pseudo = pseudo_cached(request.app, subject_id)

    if not _is_jury_authorized(request):
        metrics.privacy_erasure.labels(result="failed").inc()
        await append_audit_log(
            request.app,
            action="erase",
            result="denied",
            details={"subject_pseudo": subject_pseudo, "reason": "bearer"},
        )
        return JSONResponse(
            {"detail": "jeton Bearer requis ou invalide"}, status_code=403
        )

    hdr_a = request.headers.get("X-HK-Approval-A", "")
    hdr_b = request.headers.get("X-HK-Approval-B", "")
    if not (
        settings.approval_a
        and settings.approval_b
        and hmac.compare_digest(hdr_a, settings.approval_a)
        and hmac.compare_digest(hdr_b, settings.approval_b)
    ):
        metrics.privacy_erasure.labels(result="failed").inc()
        metrics.forensic_denials.labels(reason="approval").inc()
        await append_audit_log(
            request.app,
            action="erase",
            result="denied",
            details={"subject_pseudo": subject_pseudo, "reason": "approval"},
        )
        return JSONResponse(
            {"detail": "les deux approbations A et B sont requises"},
            status_code=403,
        )

    try:
        async with request.app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    """
                    INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at)
                    VALUES (%s, NULL, now())
                    ON CONFLICT (subject_pseudo) DO UPDATE
                    SET wrapped_key = NULL,
                        destroyed_at = COALESCE(subject_keys.destroyed_at, now())
                    RETURNING destroyed_at
                    """,
                    (subject_pseudo,),
                )
                destroyed_at = (await cur.fetchone())[0]
                await conn.execute(
                    "UPDATE events SET content_masked = '[ERASED]' WHERE subject_pseudo = %s",
                    (subject_pseudo,),
                )
        request.app.state.subject_dek_cache[subject_pseudo] = None
        metrics.privacy_erasure.labels(result="success").inc()
        key_ref = f"subject_keys:{subject_pseudo}"
        destroyed_iso = iso_utc(destroyed_at)
        audit_hash = await append_audit_log(
            request.app,
            action="erase",
            result="success",
            details={
                "subject_pseudo": subject_pseudo,
                "key_ref": key_ref,
                "destroyed_at": destroyed_iso,
            },
        )
        return {
            "status": "erased",
            "subject_pseudo": subject_pseudo,
            "key_ref": key_ref,
            "destroyed_at": destroyed_iso,
            "audit_hash": audit_hash,
        }
    except Exception:  # noqa: BLE001
        metrics.privacy_erasure.labels(result="failed").inc()
        await append_audit_log(
            request.app,
            action="erase",
            result="failed",
            details={"subject_pseudo": subject_pseudo},
        )
        return JSONResponse(
            {"detail": "échec du crypto-effacement"}, status_code=500
        )


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    subject_pseudo = pseudo_cached(request.app, subject_id)
    async with request.app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT destroyed_at, (wrapped_key IS NULL) FROM subject_keys WHERE subject_pseudo = %s",
            (subject_pseudo,),
        )
        row = await cur.fetchone()
    if row is None:
        return {
            "subject_pseudo": subject_pseudo,
            "status": "unknown",
            "erased": False,
            "destroyed_at": None,
        }
    destroyed_at, key_null = row
    erased = destroyed_at is not None or bool(key_null)
    return {
        "subject_pseudo": subject_pseudo,
        "status": "erased" if erased else "active",
        "erased": erased,
        "destroyed_at": iso_utc(destroyed_at) if destroyed_at else None,
    }


@app.get("/audit/access")
async def audit_access(
    request: Request,
    action: str | None = Query(default=None),
    result: str | None = Query(default=None),
    case_id: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1),
):
    role = (request.headers.get("X-HK-Role") or "").strip()
    if role != "investigator":
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        await append_audit_log(
            request.app,
            action="audit_access_denied",
            result="denied",
            role=role or None,
            details={"denial_reason": "role"},
        )
        return JSONResponse(
            {"detail": "X-HK-Role=investigator requis"}, status_code=403
        )

    if limit > 100:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="export").inc()
        await append_audit_log(
            request.app,
            action="export",
            result="denied",
            role=role,
            details={"denial_reason": "export", "limit": limit},
        )
        return JSONResponse(
            {"detail": "limite maximale de 100 entrées par page"},
            status_code=403,
        )

    clauses: list[str] = []
    params: list[Any] = []
    if action:
        clauses.append("action = %s")
        params.append(action)
    if result:
        clauses.append("result = %s")
        params.append(result)
    if case_id:
        clauses.append("case_id = %s")
        params.append(case_id)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    offset = (page - 1) * limit

    async with request.app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            f"""
            SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash
            FROM audit_log
            {where_sql}
            ORDER BY seq DESC
            LIMIT %s OFFSET %s
            """,
            (*params, limit, offset),
        )
        entries = [
            {
                "seq": r[0],
                "at": iso_utc(r[1]),
                "action": r[2],
                "role": r[3],
                "case_id": r[4],
                "reason": r[5],
                "result": r[6],
                "details": r[7],
                "previous_hash": r[8],
                "current_hash": r[9],
            }
            for r in await cur.fetchall()
        ]

    return {
        "page": page,
        "limit": limit,
        "count": len(entries),
        "chain_valid": request.app.state.chains_valid.get("audit", True),
        "entries": entries,
    }
