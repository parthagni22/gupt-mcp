"""India: Aadhaar, PAN, GSTIN, UPI, mobile, passport, voter ID, driving licence,
vehicle registration, UAN, ration card, IFSC. Context words include Hindi."""

from __future__ import annotations

from gupt_mcp import checksums as cs
from gupt_mcp.recognizers.base import ID_TOKEN, Rule

#: Popular UPI handles (PSP suffixes). Anything else needs a UPI context word.
UPI_HANDLES = (
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "apl", "yapl",
    "paytm", "pthdfc", "ptsbi", "ptyes", "ptaxis", "upi", "axisbank", "axisb", "icici",
    "hdfcbank", "sbi", "kotak", "kmbl", "yesbank", "yesbankltd", "idfcbank", "idfcfirst",
    "indus", "federal", "fbl", "barodampay", "rbl", "aubank", "jupiteraxis", "fam",
    "freecharge", "airtel", "jio", "waicici", "wahdfcbank", "wasbi", "waaxis", "ikwik",
    "abfspay", "dbs", "citi", "hsbc", "unionbank", "pnb", "boi", "cnrb", "centralbank",
    "kbl", "kvb", "equitas", "idbi", "indianbank", "iob", "mahb", "psb", "sib", "uco",
    "naviaxis", "superyes", "slice", "tapicici", "niyoicici", "pingpay", "postbank",
    "sliceaxis", "cred", "okbizaxis", "timecosmos", "dlb", "bandhan", "ujjivan",
)

_PHONE_CONTEXT = (
    "mobile", "mob", "phone", "ph", "contact", "call", "whatsapp", "cell", "tel",
    "मोबाइल", "फ़ोन", "फोन", "संपर्क",
)
_NOT_PHONE = (
    "order", "invoice", "txn", "transaction", "utr", "ref", "reference", "awb",
    "tracking", "account", "a/c", "acct", "policy", "pnr", "ticket", "booking",
)
_STATES = (
    "AN|AP|AR|AS|BR|CG|CH|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL"
    "|OD|OR|PB|PY|RJ|SK|TN|TR|TS|UK|UP|WB"
)

RULES: tuple[Rule, ...] = (
    Rule(
        "IN_AADHAAR",
        r"(?<![\d\-])[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?![\d\-])",
        0.6,
        context=("aadhaar", "aadhar", "adhaar", "adhar", "uid", "uidai", "आधार"),
        check=cs.aadhaar_is_valid,
        name="aadhaar",
    ),
    Rule(
        "IN_AADHAAR_VID",
        r"\b\d{4}[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}\b",
        0.4,
        context=("vid", "virtual id", "aadhaar vid"),
        needs_context=True,
        check=cs.verhoeff_is_valid,
        name="aadhaar_vid",
    ),
    Rule(
        "IN_PAN",
        r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b",
        0.85,
        context=("pan", "income tax", "permanent account", "पैन"),
        flags=0,
        name="pan",
    ),
    Rule(
        "IN_GSTIN",
        r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
        0.95,
        check=cs.gstin_is_valid,
        flags=0,
        name="gstin",
    ),
    Rule(
        "IN_UPI_ID",
        rf"\b[a-z0-9][a-z0-9._\-]{{1,63}}@(?:{'|'.join(UPI_HANDLES)})(?![\w@]|\.[A-Za-z0-9])",
        0.9,
        name="upi_known_handle",
    ),
    Rule(
        "IN_UPI_ID",
        r"\b[a-z0-9][a-z0-9._\-]{1,63}@[a-z]{2,24}(?![\w@]|\.[A-Za-z0-9])",
        0.4,
        context=("upi", "vpa", "gpay", "google pay", "phonepe", "paytm", "bhim", "upi id"),
        needs_context=True,
        name="upi_generic",
    ),
    Rule(
        "IN_PHONE",
        r"(?<![\w+])(?:\+|00)91[\s\-]?[6-9]\d{4}[\s\-]?\d{5}(?!\d)",
        0.9,
        context=_PHONE_CONTEXT,
        name="in_phone_intl",
    ),
    Rule(
        "IN_PHONE",
        r"(?<![\d+\-])0?[6-9]\d{4}[\s\-]?\d{5}(?![\d\-])",
        0.55,
        context=_PHONE_CONTEXT,
        exclude=_NOT_PHONE,
        name="in_phone_local",
    ),
    Rule(
        "IN_PASSPORT",
        r"\b[A-PR-WY][1-9]\d ?\d{4}[1-9]\b",
        0.6,
        context=("passport", "पासपोर्ट"),
        needs_context=True,
        flags=0,
        name="in_passport",
    ),
    Rule(
        "IN_VOTER_ID",
        r"\b[A-Z]{3}\d{7}\b",
        0.4,
        context=("voter", "epic", "election", "electoral", "मतदाता"),
        needs_context=True,
        flags=0,
        name="voter_id",
    ),
    Rule(
        "IN_DRIVING_LICENSE",
        rf"\b(?:{_STATES})[ \-]?\d{{2}}[ \-]?(?:19|20)\d{{2}}[ \-]?\d{{7}}\b",
        0.7,
        context=("dl", "driving", "licence", "license"),
        flags=0,
        name="in_driving_licence",
    ),
    Rule(
        "IN_VEHICLE_REG",
        rf"\b(?:{_STATES})[ \-]?\d{{1,2}}[ \-]?[A-Z]{{1,3}}[ \-]?\d{{4}}\b",
        0.7,
        context=("vehicle", "registration", "reg no", "car", "bike", "number plate", "rc"),
        flags=0,
        name="in_vehicle",
    ),
    Rule(
        "IN_VEHICLE_REG",
        r"\b\d{2}[ \-]?BH[ \-]?\d{4}[ \-]?[A-Z]{1,2}\b",
        0.8,
        flags=0,
        name="in_vehicle_bharat",
    ),
    Rule(
        "IN_UAN",
        r"\b\d{12}\b",
        0.4,
        context=("uan", "epf", "epfo", "pf account", "universal account"),
        needs_context=True,
        name="uan",
    ),
    Rule(
        "IN_RATION_CARD",
        r"\bration\s+card\s*(?:no\.?|number)?\s*[:#\-]?\s*" + ID_TOKEN,
        0.75,
        capture=1,
        name="ration_card",
    ),
    Rule(
        "IN_IFSC",
        r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
        0.55,
        context=("ifsc", "branch", "bank"),
        flags=0,
        name="ifsc",
    ),
)
