# Contributing to Gupt

```bash
pip install -e ".[dev]"
pytest && ruff check src tests
```

## Adding an identifier

1. Add a catalog entry in `src/gupt_mcp/entities.py` (name, category, region, description).
2. Add a `Rule(...)` in the right module under `src/gupt_mcp/recognizers/`.
   - Has a check digit? Implement it in `checksums.py` and register it in `VALIDATORS`.
   - Shape is ambiguous (a bare run of digits)? Set `needs_context=True` with good context words.
   - Known false-positive neighbours? Add `exclude=(...)` words.
3. Add a positive row to `POSITIVE` and, if relevant, a look-alike to `NEGATIVE` in
   `tests/test_detection.py`.

**Never commit real personal data.** Generate synthetic values with valid check digits.
