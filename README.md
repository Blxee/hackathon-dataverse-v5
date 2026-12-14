For a one-day build that stands out to judges, combine **two crisp components** where one grounds or constrains the other—so the demo has deterministic reliability rather than raw LLM guesswork.

### 1. Gaming: **Visual Board/Screen-State RAG + Constrained Action Decoder**

* **Components:** Lightweight vision detector (YOLO or VLM/OCR) + local rule/strategy RAG + grammar-constrained action emitter.
* **How it works in a day:** Capture live game frames (a strategy/puzzle board or terminal/2D arena), detect entity states/positions, retrieve relevant mechanics or counter-plays from a small local strategy doc index, and use **constrained decoding** (JSON/DSL schema mask) so the model only outputs legal move/command structs (`{"action": "move", "target": ...}`) that your game engine can execute directly.

### 2. Cybersecurity: **Log/Packet Classifier + Grammar-Constrained Remediation Policy**

* **Components:** Fast anomaly/intent filter + security playbook RAG + constrained rule/command generator.
* **How it works in a day:** Feed synthetic or live auth/network/syscall events into a fast classifier to flag suspicious sequences, retrieve matching runbook snippets (mitigation steps, firewall/quarantine rules), and use **constrained decoding** to emit strict, parseable policy/rule objects (validated by a parser/linter before any dry-run or action) with zero hallucinated syntax.

### 3. Industry & Energy: **Inspection Vision + Manual/Spec RAG + Constrained Work-Order Generator**

* **Components:** Object/defect detection model + equipment manual/spec RAG + constrained JSON/ticket output.
* **How it works in a day:** Run a vision model on equipment, meter, or crop/industrial photos to detect defects or anomalies, pull the exact troubleshooting/safety excerpt from a small technical manual via RAG, and use **constrained decoding** to produce a structured maintenance/dispatch ticket (`severity`, `part_id`, `check_steps`, `safe_to_run`) ready for a dashboard or field queue.

### 4. Data Governance: **Multimodal/Document Scanner + Policy RAG + Constrained Redaction Plan**

* **Components:** Vision/OCR + sensitive-entity detector + regulatory/internal policy RAG + constrained redaction schema.
* **How it works in a day:** Scan sample documents, screenshots, or logs (including image text/tables), retrieve applicable data-handling rules from a policy corpus, and use **constrained decoding** to output a deterministic redaction/masking plan (`field/region`, `sensitivity_tag`, `action: "mask" | "drop" | "allow"`, `policy_ref`) that a downstream sanitizer applies automatically.

---

### Fast 1-Day Build Tip

* **Keep the RAG corpus tiny and curated** (10–30 focused markdown/PDF chunks with known answers) and **use a small local model or fast API** with strict schema/grammar constraints so your live demo never stalls on slow inference or malformed JSON.
* **Build the end-to-end loop in the first 3 hours** with dummy/fixture inputs first, then swap in real vision detections and retrieval.

Which of these four concepts feels closest to what your team wants to build today, and what hardware or models are you planning to run?
