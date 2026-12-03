# Security policy

## Reporting a vulnerability

Please report security issues privately via GitHub's **"Report a vulnerability"**
(Security → Advisories) on this repository. Do not open a public issue, and never
include real personal data in a report: use synthetic examples.

We aim to acknowledge reports within 3 working days.

## Scope

In scope: detection bypasses with realistic input, leaks of original values through
tool results / errors / logs, sandbox escapes in the file tools, vault session
leakage, and ReDoS in built-in rules.

## Guarantees and non-guarantees

Gupt reduces exposure of sensitive data at one boundary. It does not guarantee
100% detection and is not, by itself, compliance with HIPAA, GDPR, DPDP or PCI-DSS.
Evaluate it on representative synthetic data before relying on it.
