1. Cybersecurity: Log/Packet Classifier + Grammar-Constrained Remediation Policy
  Components: Fast anomaly/intent filter + security playbook RAG + constrained rule/command generator.

  How it works in a day: Feed synthetic or live auth/network/syscall events into a fast classifier to flag suspicious sequences, retrieve matching runbook snippets (mitigation steps, firewall/quarantine rules), and use constrained decoding to emit strict, parseable policy/rule objects (validated by a parser/linter before any dry-run or action) with zero hallucinated syntax.
