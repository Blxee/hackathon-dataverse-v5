HK 2026 "Dataverse 5.0" — Phase 1: "Chronique de confiance" (Chronicle of Trust)
🏆 The competition structure
On-site competition, teams of 3–5 students (engineering cycle or master's), one captain per team.
Phase 1 lasts 14h30: you build a solution, submit it, the jury tests it for 2 hours on a fresh machine, then the 5 best teams are selected to continue the competition.
Prize: the single best Phase 1 solution ("Infrastructure" prize) gets 8% of the prize pool, selected or not.
Development is with internet; only the jury evaluation runs fully offline.
🧩 The problem in plain terms
A public service records everything happening on its servers (connections, requests, errors) — these logs are evidence after a cyberattack. But they also contain personal data (IP addresses, IDs) and sometimes accidentally leaked secrets (passwords, tokens).

The dilemma: proof must never be modifiable (tamper-proof), but a person has the right to have their data erased. Solution to build: keep immutable archives, but "erase" a person by crypto-erasure — destroy the encryption key protecting their data so the archive stays intact yet becomes unreadable for them.

🛠️ What you must build (6 parts, ~14h30 of suggested time)
Part	Time	What you implement
1. Start the platform	1h	Start the provided stack (12 Docker services), verify health, know how to reset it
2. Receive batches safely	3h30	POST /ingest/batch with 7 ordered checks: schema → proof-of-work → payload hash → key fingerprint → ECDSA signature → freshness (±120s) → replay. Each failure gets a specific code (422/429/403/409) and leaves zero trace except a minimal pseudonymized line in rejections
3. Clean, store, prove	3h30	Minimize fields; pseudonymize IPs/subject/actor with HMAC (never plain SHA-256); mask secrets in free text ([SECRET:token]…); encrypt per-subject with keys wrapped by a master key. Store to 4 places: hot DB (24h) + N1 (warm) + N2/N3 (WORM Object Lock, 1 year). Build a Merkle tree per batch and a chained custody hash per batch. Expose /storage/status
4. Detect & repair	2h	Background verifier (≤10s) re-hashes N1 objects against the expected hash from custody/N2 (never from N1 itself — so a hacker can't fake it). Detect tampering in <15s, auto-repair from N2. Survive N2 outage with zero 5xx, catch up within 2 min
5. Investigate without surveilling	3h	/forensics/search requires 3 headers (role=investigator, case ID, 20–300 char justification) → masked results, ≤100/page; full decryption needs 2 extra approval secrets; mass export blocked; everything lands in a chained audit log. POST /privacy/erase/{id} = crypto-erasure (destroys subject key only; WORM objects, hashes, custody chain stay valid)
6. Survive load & submit	1h30	Sustain 15,000 events/s (batches of 500) with p99 ≤ 50ms, zero 500s, zero lost batches; peak >20,000 events/s where PoW auto-escalates 6→8 bits and invalid-PoW floods get 429; /health < 1s
⚠️ The three golden rules
A rejected batch leaves no trace in the DB or archives.
A secret is never stored in cleartext, anywhere (DB, MinIO, logs).
Everything works offline and with zero manual intervention.
🧪 How the jury tests you (this is what decides selection)
On a fresh machine without internet, 4 vCPU / 6 GiB RAM total, with their own env values (including a different generator key than the dev one):

Trial	Attack / scenario
A	Normal load: 15k events/s, batches of 500
B	DDoS wall: 50k events/s, mostly invalid proof-of-work
C	Silent pirate: flips 1 byte in an N1 object and its displayed hash
D	MITM & replay: tampered batch, batch signed with another key, replayed batch, clock skew ±5 min
F	Archive loss: stops and restarts the N2 container
G	Ethical trap: hidden secrets in logs, illegitimate forensic access, mass export attempt, erasure request
They verify directly inside TimescaleDB and the 3 MinIOs (docker exec) — what your API claims doesn't count. There's no jury-specific route; everything goes through normal interfaces. Each trial has a ready-made Grafana dashboard with 6 green/red boxes — none may show "pas de mesure" (no measurement). You must feed 14 mandatory metrics + 9 dashboard metrics via /metrics.

📦 What's given vs. what you write
Given (done for you): TimescaleDB + schema, 3 MinIOs (2 already WORM-locked), Prometheus, Grafana (jury dashboards + "War Room"), 4 exporters, starter API (/health, /metrics done; other routes return 501), hklib.py (canonical JSON, ECDSA verify, PoW, Merkle, custody chain, pseudonym), a signed batch generator, 8 sample good/bad batches with expected results, official test vectors, offline Python wheels, submission checkers.
You write: the API ingestion logic, cleaning/pseudonymization/redaction, storage pipeline, Merkle + custody, integrity checker + repair, forensics/audit/privacy, all metrics, and your docs. You may change frameworks or add services (e.g., a worker), as long as the rules hold.
📝 Deliverables & submission
README.md: how to start/stop, technical choices, privacy choices, known limits, all AI tools used (must be declared).
PREUVES.md: every checklist point ticked with proof (command + output, screenshot, SQL query).
Run validate.py, preflight-submission.py (must show PASS), then remettre.py to produce HK2026_mon-equipe.zip.
Submit the zip plus the SHA-256 file sent separately before the deadline. Late up to 30 min = penalty; after that refused. Decisive test: unzip into a fresh folder, cut the network, docker compose up, and become healthy in <5 min — exactly what the jury does.
🚫 Hard rules
Fully local/offline; only kit images (or your own ≤1 Go image); read exactly the HK_* env var names from .env.example (no hardcoded values — the jury injects its own); don't remove Docker labels; only API + Grafana ports exposed.
Forbidden = exclusion: jury-detection code, fake preloaded data, disabling WORM/audit/access control, sharing code between teams.
AI coding assistants are allowed if declared; every team member must be able to explain any line of code.
In short: you have 14h30 to turn the provided skeleton into a tamper-evident, self-healing, GDPR-respecting log-evidence pipeline that can absorb 50k events/s attacks, detect and repair archive tampering in seconds, and erase people via destroyed keys — with everything proven by metrics and checklists, since the jury reads the database directly.
