"""Region-independent rules: people, contact, network, financial, crypto, devices."""

from __future__ import annotations

import ipaddress

from gupt_mcp import checksums as cs
from gupt_mcp.recognizers.base import ID_TOKEN, Rule

_MONTHS = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
#: A date in the common written forms (numeric, ISO, "12 Mar 1985", "March 12, 1985").
DATE = (
    r"(?:\d{1,2}[/.\- ]\d{1,2}[/.\- ](?:19|20)?\d{2}"
    r"|(?:19|20)\d{2}[/.\-]\d{1,2}[/.\-]\d{1,2}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?[ \-]{_MONTHS},?[ \-](?:19|20)?\d{{2}}"
    rf"|{_MONTHS} \d{{1,2}}(?:st|nd|rd|th)?,? (?:19|20)\d{{2}})"
)

_HONORIFIC = (
    r"(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Shri|Shrimati|Smt|Sri|Kumari|Km|Sir|Dame|Mme|Mlle"
    r"|Herr|Frau|Sr|Sra|Srta|Sheikh|Ustad|Pandit|Pt)"
)
_NAME_WORD = r"(?:[A-Z][a-z'’\-]{1,30}|[A-Z]\.)"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


RULES: tuple[Rule, ...] = (
    # --- people --------------------------------------------------------------
    Rule(
        "PERSON",
        rf"\b{_HONORIFIC}\.?\s+({_NAME_WORD}(?:\s+{_NAME_WORD}){{0,3}})",
        0.75,
        capture=1,
        flags=0,
        name="person_honorific",
    ),
    Rule(
        "PERSON",
        r"(?i:\b(?:patient|pt|name|full name|patient name|guardian|father'?s name"
        r"|mother'?s name|husband'?s name|s/o|d/o|w/o|c/o))\s*[:\-]\s*"
        r"([A-Z][a-z'’\-]{1,30}(?:\s+[A-Z][a-z'’\-]{1,30}){0,3})",
        0.75,
        capture=1,
        flags=0,
        name="person_labelled",
    ),
    Rule(
        "DATE_OF_BIRTH",
        r"(?:\bdob\b|\bd\.o\.b\.?|date\s+of\s+birth|birth\s*date|\bborn(?:\s+on)?|जन्म\s*तिथि)"
        rf"[\s:\-]*({DATE})",
        0.85,
        capture=1,
        name="dob",
    ),
    Rule(
        "MEDICAL_DATE",
        r"(?:admi(?:tted|ssion)|discharg(?:ed|e)|date\s+of\s+(?:service|visit|death|admission)"
        r"|\bdos\b|visit(?:ed)?|died|deceased|expired|surgery|operated|procedure)"
        rf"(?:\s+(?:date|on))?[\s:\-]*({DATE})",
        0.7,
        capture=1,
        name="medical_date",
    ),
    Rule(
        "AGE_OVER_89",
        r"\b(?:aged?\s*:?\s*)(9\d|1[0-1]\d)\b|\b(9\d|1[0-1]\d)[\s\-]*(?:years?|yrs?|y/o|yo)\b",
        0.75,
        name="age_over_89",
    ),
    Rule(
        "GEO_COORDINATES",
        r"(?<![\d.])[-+]?(?:[1-8]?\d\.\d{4,}|90\.0{4,})\s*,\s*[-+]?"
        r"(?:1[0-7]\d\.\d{4,}|[1-9]?\d\.\d{4,}|180\.0{4,})(?![\d.])",
        0.75,
        name="lat_long",
    ),
    Rule(
        "USERNAME",
        r"\b(?:user\s?name|user\s?id|login|handle|screen\s?name)\s*[:=]\s*@?([\w.\-]{3,64})",
        0.75,
        capture=1,
        name="username",
    ),
    Rule(
        "STREET_ADDRESS",
        r"\b\d{1,6}[A-Z]?\s+(?:[A-Z0-9][\w.'\-]*\s+){1,4}"
        r"(?i:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|way"
        r"|place|pl|terrace|circle|cir|highway|hwy|parkway|pkwy|square|sq|close|crescent)\b\.?"
        r"(?:,?\s+(?i:apt|apartment|suite|ste|unit|flat|#)\.?\s*[A-Z0-9\-]{1,8})?",
        0.75,
        flags=0,
        name="address_street",
    ),
    Rule(
        "STREET_ADDRESS",
        r"\b(?:flat|house|h\.?\s?no|plot|door|shop|bungalow|room)\.?\s*(?:no\.?)?\s*[:#\-]?\s*"
        r"[A-Z0-9/\-]{1,10},?\s+(?:[\w.'\-]+,?\s+){0,6}"
        r"(?:road|rd|marg|nagar|colony|street|lane|sector|layout|apartments?|society|chowk"
        r"|gali|enclave|vihar|puram|bagh|block|phase|cross|main)\b",
        0.75,
        name="address_india",
    ),
    Rule(
        "POSTAL_CODE",
        r"\b\d{5}(?:-\d{4})?\b",
        0.4,
        context=("zip", "zipcode", "zip code", "postal code"),
        needs_context=True,
        name="us_zip",
    ),
    Rule(
        "POSTAL_CODE",
        r"\b[1-9]\d{2}\s?\d{3}\b",
        0.4,
        context=("pin", "pincode", "pin code", "postal code", "पिन"),
        needs_context=True,
        name="india_pin",
    ),
    Rule(
        "POSTAL_CODE",
        r"\b(?:[A-PR-UWYZ][A-HK-Y]?\d[A-Z\d]?)\s?\d[ABD-HJLNP-UW-Z]{2}\b",
        0.55,
        context=("postcode", "post code"),
        flags=0,
        name="uk_postcode",
    ),
    # --- contact -------------------------------------------------------------
    Rule(
        "EMAIL_ADDRESS",
        r"\b[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}\b",
        0.9,
        name="email",
    ),
    Rule(
        "PHONE_NUMBER",
        r"(?<![\d+])(?:\+?1[\s.\-]?)?\(?[2-9]\d{2}\)?[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)",
        0.6,
        context=("phone", "tel", "call", "cell", "mobile", "fax", "contact", "ph"),
        name="phone_nanp",
    ),
    Rule(
        "PHONE_NUMBER",
        r"(?<![\w+])\+(?!91)[1-9](?:[\s.()\-]{0,2}\d){7,14}(?!\d)",
        0.6,
        context=("phone", "tel", "call", "mobile", "whatsapp", "contact", "fax"),
        name="phone_international",
    ),
    Rule("URL", r"\bhttps?://[^\s<>\"'`)\]]{1,2048}", 0.6, name="url"),
    # --- network -------------------------------------------------------------
    Rule(
        "IP_ADDRESS",
        r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)",
        0.6,
        context=("ip", "host", "server", "address"),
        name="ipv4",
    ),
    Rule(
        "IP_ADDRESS",
        r"(?<![\w:])(?:[0-9A-F]{0,4}:){2,7}[0-9A-F]{0,4}(?![\w:])",
        0.65,
        check=_is_ip,
        name="ipv6",
    ),
    Rule(
        "MAC_ADDRESS",
        r"\b[0-9A-F]{2}(?:([:\-])[0-9A-F]{2})(?:\1[0-9A-F]{2}){4}\b|\b[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}\b",
        0.7,
        name="mac",
    ),
    # --- financial -----------------------------------------------------------
    Rule(
        "CREDIT_CARD",
        r"(?<![\d\-])[2-68]\d{3}(?:[ \-]?\d){8,15}(?![\d\-])",
        0.8,
        context=("card", "credit", "debit", "visa", "mastercard", "amex", "rupay", "cc", "payment"),
        exclude=("imei", "imsi", "iccid", "aadhaar", "aadhar", "uid", "abha"),
        check=cs.credit_card_is_valid,
        name="credit_card",
    ),
    Rule(
        "IBAN_CODE",
        r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b",
        0.9,
        check=cs.iban_is_valid,
        name="iban",
    ),
    Rule(
        "SWIFT_BIC",
        r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b",
        0.4,
        context=("swift", "bic", "swift code", "bic code"),
        needs_context=True,
        flags=0,
        name="swift_bic",
    ),
    Rule(
        "BANK_ACCOUNT",
        r"\b(?:bank\s+)?(?:account|acct|a/c|khata)\s*(?:no\.?|number|num|#)?\s*[:#\-]?\s*"
        r"(\d(?:[\d \-]{4,18})\d)\b",
        0.75,
        capture=1,
        name="bank_account",
    ),
    Rule(
        "US_BANK_ROUTING",
        r"\b\d{9}\b",
        0.4,
        context=("routing", "aba", "rtn", "routing number"),
        needs_context=True,
        check=cs.aba_routing_is_valid,
        name="aba_routing",
    ),
    # --- crypto --------------------------------------------------------------
    Rule(
        "BITCOIN_ADDRESS",
        r"\b(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[02-9ac-hj-np-z]{11,87})\b",
        0.9,
        check=cs.bitcoin_address_is_valid,
        flags=0,
        name="bitcoin",
    ),
    Rule("ETHEREUM_ADDRESS", r"\b0x[0-9a-fA-F]{40}\b", 0.85, flags=0, name="ethereum"),
    # --- device / vehicle ------------------------------------------------------
    Rule("VIN", r"\b[A-HJ-NPR-Z0-9]{17}\b", 0.85, check=cs.vin_is_valid, flags=0, name="vin"),
    Rule(
        "VIN",
        r"\b[A-HJ-NPR-Z0-9]{17}\b",
        0.4,
        context=("vin", "chassis", "vehicle identification"),
        needs_context=True,
        flags=0,
        name="vin_unchecked",
    ),
    Rule(
        "IMEI",
        r"\b\d{2}[ \-]?\d{6}[ \-]?\d{6}[ \-]?\d\b",
        0.4,
        context=("imei", "device", "handset"),
        needs_context=True,
        check=cs.imei_is_valid,
        name="imei",
    ),
    Rule(
        "DEVICE_SERIAL",
        r"\b(?:serial(?:\s*(?:no|number|#))?|s/n|device\s+id|udi|implant\s+id)\.?\s*[:#\-]?\s*"
        + ID_TOKEN,
        0.75,
        capture=1,
        name="device_serial",
    ),
    Rule(
        "PASSPORT_NUMBER",
        r"\bpassport(?:\s*(?:no\.?|number|#))?\s*[:#\-]?\s*((?=[A-Z0-9]*\d)[A-Z0-9]{6,9})\b",
        0.8,
        capture=1,
        name="passport_labelled",
    ),
)
