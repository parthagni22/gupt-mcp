"""Healthcare identifiers: the identifier-shaped HIPAA categories, plus NHS,
Australian Medicare and India's ABHA."""

from __future__ import annotations

from gupt_mcp import checksums as cs
from gupt_mcp.recognizers.base import ID_TOKEN, Rule

# MBI alphabet: letters excluding S, L, O, I, B, Z.
_A = "[AC-HJKMNP-RT-Y]"
_AN = "[AC-HJKMNP-RT-Y0-9]"

RULES: tuple[Rule, ...] = (
    Rule(
        "NPI",
        r"\b[12]\d{9}\b",
        0.8,
        context=("npi", "provider", "national provider", "prescriber"),
        check=cs.npi_is_valid,
        name="npi",
    ),
    Rule(
        "DEA_NUMBER",
        r"\b[A-HJ-NP-UX][A-Z9]\d{7}\b",
        0.8,
        context=("dea", "prescriber", "controlled substance"),
        check=cs.dea_is_valid,
        name="dea",
    ),
    Rule(
        "MEDICARE_BENEFICIARY_ID",
        rf"\b[1-9]{_A}{_AN}\d-?{_A}{_AN}\d-?{_A}{{2}}\d{{2}}\b",
        0.65,
        context=("mbi", "medicare", "beneficiary"),
        name="mbi",
    ),
    Rule(
        "MEDICARE_HICN",
        r"\b\d{3}-?\d{2}-?\d{4}[A-Z]\d?\b",
        0.4,
        context=("hicn", "medicare", "claim number", "health insurance claim"),
        needs_context=True,
        name="hicn",
    ),
    Rule("CLIA_NUMBER", r"\b\d{2}D\d{7}\b", 0.65, context=("clia", "lab", "laboratory"), name="clia"),
    Rule(
        "MEDICAL_RECORD_NUMBER",
        r"\b(?:MRN|MR\s?#|UHID|IPD?\s?No|OPD?\s?No|CR\s?No|reg(?:istration)?\s?no"
        r"|medical\s+record(?:\s+(?:no|number|#))?|patient\s+(?:id|no|number)"
        r"|hospital\s+(?:id|no|number)|chart\s+(?:no|number|#)|case\s+(?:no|number))"
        r"\.?\s*[:#\-]?\s*" + ID_TOKEN,
        0.75,
        capture=1,
        name="mrn",
    ),
    Rule(
        "HEALTH_PLAN_ID",
        r"\b(?:member|subscriber|policy|group|insurance|insurer|beneficiary|plan|claim|tpa|mediclaim)"
        r"\s*(?:id|no|number|#)\.?\s*[:#\-]?\s*" + ID_TOKEN,
        0.75,
        capture=1,
        name="health_plan_id",
    ),
    Rule(
        "MEDICAL_LICENSE",
        r"\b(?:medical|nursing|state|physician|pharmacist|mci|nmc|smc|dmc)\s+"
        r"(?:licen[cs]e|registration|reg\.?)\s*(?:no|number|#)?\.?\s*[:#\-]?\s*" + ID_TOKEN,
        0.75,
        capture=1,
        name="medical_license",
    ),
    Rule(
        "ICD10_CODE",
        r"\b[A-TV-Z]\d[0-9AB](?:\.[0-9A-TV-Z]{1,4})?\b",
        0.4,
        context=("icd", "icd-10", "icd10", "diagnosis", "dx", "diagnosed"),
        needs_context=True,
        flags=0,
        name="icd10",
    ),
    Rule(
        "UK_NHS_NUMBER",
        r"\b\d{3}[ \-]?\d{3}[ \-]?\d{4}\b",
        0.4,
        context=("nhs", "national health service", "nhs number"),
        needs_context=True,
        check=cs.uk_nhs_is_valid,
        name="uk_nhs",
    ),
    Rule(
        "AUSTRALIA_MEDICARE",
        r"\b[2-6]\d{3}[ ]?\d{5}[ ]?\d(?:[ /\-]?\d)?\b",
        0.4,
        context=("medicare",),
        needs_context=True,
        check=cs.australia_medicare_is_valid,
        name="au_medicare",
    ),
    Rule(
        "IN_ABHA_NUMBER",
        r"\b\d{2}-\d{4}-\d{4}-\d{4}\b",
        0.7,
        context=("abha", "health id", "healthid", "ayushman", "ndhm", "abdm"),
        name="abha_number",
    ),
    Rule(
        "IN_ABHA_NUMBER",
        r"\b\d{14}\b",
        0.4,
        context=("abha", "health id", "healthid", "ayushman"),
        needs_context=True,
        name="abha_number_plain",
    ),
    Rule(
        "IN_ABHA_ADDRESS",
        r"\b[a-z0-9][a-z0-9._]{2,31}@(?:abdm|sbx)(?![\w@]|\.[A-Za-z0-9])",
        0.9,
        name="abha_address",
    ),
)
