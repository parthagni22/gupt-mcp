# Gupt architecture

```
            ┌──────────── MCP client (Claude, Cursor, an agent) ────────────┐
            │      sees: redacted text, session_id, counts, masked samples   │
            └───────────────────────────────┬────────────────────────────────┘
                                            │ stdio / streamable HTTP
┌───────────────────────────────────────────▼──────────────────────────────────────────┐
│ server.py   MCP tools, resources, prompts. GuptError → tool error (isError)          │
│ cli.py      `gupt` command (redact / restore / scan / serve / entities / policies)   │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ app.py      Gupt service: wires everything, returns JSON-ready dicts                  │
│   ├─ vault.py       sessions: TokenBook per session, TTL + LRU, memory only          │
│   ├─ files.py       FileSandbox: allowed roots, symlink-safe resolve, no overwrite    │
│   └─ structured.py  JSON / CSV walker + field-name hints                              │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ redactor.py THE CORE: policy filter → allow-list → trust gate → union merge →         │
│             replace by offset. Pure Python, no MCP imports.                           │
│ operators.py  modes (placeholder / synthetic / hash / mask / label) + TokenBook       │
│ policies.py   policy packs → entity sets (with wildcard for "all")                    │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ engine.py   Engine protocol: PatternEngine | SpacyNerEngine | StackedEngine           │
│ recognizers/  Rule tables: core, healthcare, india, international, secrets            │
│ checksums.py  37 check-digit validators (Verhoeff, Luhn, mod-97, mod-11, mod-36 …)    │
│ entities.py   the catalog: name, category, region, description                        │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

## Detection pipeline

1. **Rules.** Each `Rule` is a regex, a base score, optional context words, optional
   *exclusion* words, an optional check-digit validator and an optional capture
   group (so `PAN: ABCPE1234F` redacts the number but keeps the label).
2. **Scoring.** A context word within 40 characters before or 20 after lifts the
   score to `max(score + 0.3, 0.7)`. A rule marked `needs_context` without one is
   dropped. An exclusion word ("order id", "invoice", "imei") vetoes the match.
3. **Validation.** Check digits discard look-alikes before they are ever scored.
4. **Policy filter.** Only entity types in the requested policy survive. `all` is
   a wildcard that also admits types outside the catalog, so a custom engine's
   findings are never silently dropped.
5. **Allow-list.** Exact values and full-match patterns you trust are skipped.
6. **Trust gate.** Findings under `noise_floor` are ignored. Findings between
   `noise_floor` and `trust_threshold` are *uncertain*: redacted anyway by
   default, or the whole call is refused with `on_uncertain=block`.
7. **Union merge.** Overlapping findings collapse into one span covering their
   union, labelled by the strongest member (score, length, name). No byte any
   rule flagged can survive.
8. **Replacement by offset.** Spans are cut by index, never search-and-replace.

## Reversibility

A `TokenBook` maps `(mode, type, value) → token` and `token → value`. A new token
is accepted only if it is absent from the input (or the whole document, for
structured data) and from the book, so restore is an exact inverse. Restore is a
single regex pass (longest token first), so a restored value is never re-scanned.

## Why a vault

With MCP, tool results flow into the model's context. Returning a token map would
disclose exactly what was redacted. The vault keeps maps server-side, keyed by a
128-bit random `session_id`, expiring after inactivity. Clients that are not
LLMs can opt in to receiving the map (`GUPT_EXPOSE_TOKEN_MAP=true`).
