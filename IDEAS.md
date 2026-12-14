1. Cybersecurity: Log/Packet Classifier + Grammar-Constrained Remediation Policy
  Components: Fast anomaly/intent filter + security playbook RAG + constrained rule/command generator.

  How it works in a day: Feed synthetic or live auth/network/syscall events into a fast classifier to flag suspicious sequences, retrieve matching runbook snippets (mitigation steps, firewall/quarantine rules), and use constrained decoding to emit strict, parseable policy/rule objects (validated by a parser/linter before any dry-run or action) with zero hallucinated syntax.

2. Visual Screen-Share / Screenshot Privacy Shield (Vision/OCR + Policy RAG + Constrained Bounding-Box Masker)

  Pipeline: Before a developer shares their screen or sends a screenshot to a cloud LLM/support ticket, a fast local detector + OCR locates .env keys, tokens, internal IPs, and PII → checks sharing rules via RAG → constrained decoding outputs exact redaction coordinates and replacement tokens ({"box": [x,y,w,h], "label": "API_KEY", "action": "blur"}) applied live to the image.

3. git repo history rag and agent that answer questions about a repo no matter how big

4. interactive novel using rag and 3d model in godot

4. sql database english to sql inspector.
