# HK 2026 — Chronicle of Trust — team hbibna

Logs as tamper-proof evidence (Merkle + custody chain), fault-resistant (N1/N2/N3 + self-repair), people-respecting (pseudonyms, masked secrets, crypto-erasure).

## Start / stop

```bash
docker compose build --pull=false
docker compose up -d --pull never        # 12 services, fully offline
curl http://localhost:${HK_PUBLIC_PORT:-19443}/health      # expect "healthy"
# War Room: http://localhost:${HK_GRAFANA_PORT:-19300}
```

- Stop: `docker compose down`
- Full reset (database + archives): `docker compose down -v && docker compose up -d --pull never`
- Rebuild the API after a change: `docker compose up -d --build api`
- Test batches: `KIT/generator-dev/hk2026_generator.py setup-keys`, then `generate --created-at now --count 25 --output lot.json` and `send --file lot.json`

## Technical choices

- **Async FastAPI** in a single service (`api`); provided stack unchanged, Docker labels kept.
- **7 ingestion checks** in the subject's order (structure 422, PoW 429, hash 422, key 403, signature 403, freshness 422, replay 409); a rejected batch writes only to `rejections`. 1 s sliding window → PoW 6 bits, 8 bits above 20,000 events/s.
- **Replay**: `seen_batches` preloaded from `custody` + `batch_id UNIQUE` in the database (double net).
- **Custody chain** serialized (lock + `previous_hash UNIQUE`, no branching possible); `created_at` stored exactly as in the envelope; formula matches the official test vectors.
- **Merkle** tree over the received batch (leaf = SHA-256 of the canonical JSON), so origin proof survives crypto-erasure.
- **Storage**: Hot 24 h; N1 versioned; N2/N3 WORM COMPLIANCE 365 days (object + manifest). Per-node replication queues (< 5 s), automatic catch-up from a healthy peer.
- **Integrity**: pass every ≤ 5 s over recent N1 objects; expected hash comes from `custody`/N2, never from N1; corruption → incident + repair from N2; unavailability ≠ corruption (no false incident).
- **Forensics**: 3 mandatory headers (role, case ID, 20–300 char justification), masked result by default, Merkle proof + custody history, decryption with both approvals, anti-export quotas (100/page, 5 pages, 20 req/10 s, 500 rows/60 s → 403/429).
- **Chained audit log**: `current_hash = SHA256(previous_hash + ":" + canonical_json({at, action, role, case_id, reason, result, details}))`, `at` = ISO-8601 UTC µs. Independently recomputable with `hklib.canonical_json`.
- **Crypto-erasure**: per-subject AES-GCM data key, wrapped by a key derived from `HK_MASTER_KEY`; erasure destroys only the wrapped key (WORM objects, hashes and chains stay intact).

## Privacy choices

- **Pseudonymization**: `src_ip`, `dst_ip`, `subject_id`, `actor` replaced by HMAC-SHA256(`HK_HMAC_KEY`) truncated — never stored in clear in any index.
- **Secrets masked** before any storage (`[REDACTED:kind]`): passwords, tokens, cookies, keys, PEM blocks, AKIA, JWT — including word-boundary-free forms, via a rule aligned on the platform's own detector.
- **Minimization**: free text kept masked only; personal data in archives encrypted per subject.
- **Audit without PII**: no IP or identifier in clear; forensic searches logged with case ID and justification.
- Competition data is synthetic; no real personal data.

## Known limits

- RAM replication buffer is bounded (256 batches/node with bytes; re-fetched from a peer beyond that): a simultaneous outage of all 3 nodes would delay archiving (the custody chain stays correct).
- Forensic search capped at 500 results per request (anti-export by construction).

## Assistance tools used (rules, art. 6)

- **AI agent (Arena.ai)**: code review, testing (`preuves/kit_test.py`), documentation. The team remains responsible for every line.
- Libraries: kit-only (`vendor/wheels/`, offline, open-source licences).

