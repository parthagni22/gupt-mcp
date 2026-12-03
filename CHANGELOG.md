# Changelog

## 0.1.0 (unreleased)

First release.

- MCP server (MCP SDK 2.x) with 11 tools: redact, restore, scan, redact_json,
  restore_json, redact_file, restore_file, scan_files, forget_session,
  list_entities, gupt_status; 2 resources; 2 prompts.
- Server-side session vault: original values never returned to the model.
- 125+ entity types, 138 rules, 37 check-digit validators; India-first coverage.
- Five replacement modes: placeholder, synthetic, hash, mask, label.
- Policy packs: all, pii, hipaa, phi, gdpr, dpdp, pci, financial, secrets, india,
  government_ids, contact.
- JSON / JSONL / CSV structure-aware redaction with field-name hints.
- `gupt` CLI with CI / pre-commit leak scanning.
- Optional spaCy NER engine (`gupt-mcp[ner]`).
