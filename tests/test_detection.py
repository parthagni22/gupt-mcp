"""Detection quality: each entity type fires on a realistic sample, and common
look-alikes do not. Synthetic data only: never put real identifiers here."""

import pytest

from gupt_mcp.engine import PatternEngine
from gupt_mcp.entities import CATALOG
from gupt_mcp.recognizers import BUILTIN_RULES, CompiledRule
from gupt_mcp.redactor import Redactor, merge_spans

R = Redactor(PatternEngine())


def _fake(prefix: str, body: str) -> str:
    """Assemble a FAKE credential at runtime. Keeping prefix and body apart means
    no complete key-shaped string sits in the source, so repository secret
    scanners (GitHub, gitleaks) do not raise false alarms on our test data."""
    return prefix + body


# All values below are invented; none is a real credential.
FAKE_KEYS = [
    ("GITHUB_TOKEN", _fake("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789")),
    ("ANTHROPIC_API_KEY", _fake("sk-ant-", "api03-abcdefghijklmnopqrstuvwxyz012345")),
    ("OPENAI_API_KEY", _fake("sk-proj-", "abcdefghijklmnopqrstuvwx1234")),
    ("GOOGLE_API_KEY", _fake("AI" + "za", "SyA1234567890abcdefghijklmnopqrstuv")),
    ("STRIPE_KEY", _fake("sk_" + "live_", "51HxYzAbCdEfGhIjKlMn")),
    ("RAZORPAY_KEY", _fake("rzp_" + "live_", "AbCdEfGhIjKlMn")),
    ("SLACK_TOKEN", _fake("xo" + "xb-", "1234567890-abcdefghij")),
    ("JWT", _fake("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")),
]
FAKE_PEM = _fake("-----BEGIN RSA PRIVATE ", "KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n-----END RSA PRIVATE KEY-----")

POSITIVE = [
    # personal / contact / network
    ("PERSON", "Referred by Dr. Priya Nair today", "Priya Nair"),
    ("PERSON", "Patient Name: Rahul Verma", "Rahul Verma"),
    ("DATE_OF_BIRTH", "DOB: 12/03/1985", "12/03/1985"),
    ("DATE_OF_BIRTH", "born on 3 March 1990", "3 March 1990"),
    ("MEDICAL_DATE", "admitted on 2024-01-15 with fever", "2024-01-15"),
    ("STREET_ADDRESS", "Ship to 221B Baker Street, London", "221B Baker Street"),
    ("POSTAL_CODE", "PIN code 411001", "411001"),
    ("GEO_COORDINATES", "at 18.520430, 73.856743 last night", "18.520430, 73.856743"),
    ("USERNAME", "username: rahul_dev42", "rahul_dev42"),
    ("EMAIL_ADDRESS", "write to jane.doe@example.org now", "jane.doe@example.org"),
    ("PHONE_NUMBER", "call (415) 555-0132 today", "(415) 555-0132"),
    ("PHONE_NUMBER", "UK office +44 20 7946 0958", "+44 20 7946 0958"),
    ("IP_ADDRESS", "from 10.24.8.199.", "10.24.8.199"),
    ("IP_ADDRESS", "v6 2001:db8:85a3::8a2e:370:7334 seen", "2001:db8:85a3::8a2e:370:7334"),
    ("MAC_ADDRESS", "mac 00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5E"),
    # financial / crypto
    ("CREDIT_CARD", "card 4111 1111 1111 1111 exp", "4111 1111 1111 1111"),
    ("IBAN_CODE", "IBAN GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 32"),
    ("BANK_ACCOUNT", "A/C No: 001234567890", "001234567890"),
    ("US_BANK_ROUTING", "routing number 011000015", "011000015"),
    ("BITCOIN_ADDRESS", "send to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("ETHEREUM_ADDRESS", "wallet 0x52908400098527886E0F7030069857D2E4169EE7", "0x52908400098527886E0F7030069857D2E4169EE7"),
    # healthcare
    ("NPI", "NPI 1234567893", "1234567893"),
    ("DEA_NUMBER", "DEA AB1234563", "AB1234563"),
    ("MEDICAL_RECORD_NUMBER", "MRN: 00482913", "00482913"),
    ("MEDICAL_RECORD_NUMBER", "UHID 2023-778812", "2023-778812"),
    ("HEALTH_PLAN_ID", "Member ID: XYZ12345678", "XYZ12345678"),
    ("MEDICARE_BENEFICIARY_ID", "MBI 1EG4-TE5-MK73", "1EG4-TE5-MK73"),
    ("ICD10_CODE", "diagnosis E11.9 confirmed", "E11.9"),
    ("UK_NHS_NUMBER", "NHS number 943 476 5919", "943 476 5919"),
    ("IN_ABHA_NUMBER", "ABHA 91-1234-5678-9012", "91-1234-5678-9012"),
    ("IN_ABHA_ADDRESS", "ABHA address rahul.v@abdm", "rahul.v@abdm"),
    # India
    ("IN_AADHAAR", "Aadhaar no 2341 2341 2346", "2341 2341 2346"),
    ("IN_AADHAAR", "आधार 234123412346", "234123412346"),
    ("IN_PAN", "PAN: ABCPE1234F", "ABCPE1234F"),
    ("IN_GSTIN", "GSTIN 27AAPFU0939F1ZV", "27AAPFU0939F1ZV"),
    ("IN_UPI_ID", "pay rahul.v@okaxis.", "rahul.v@okaxis"),
    ("IN_UPI_ID", "UPI id: meera@mybank", "meera@mybank"),
    ("IN_PHONE", "+91 98765 43210", "+91 98765 43210"),
    ("IN_PHONE", "mobile 9876543210", "9876543210"),
    ("IN_PASSPORT", "passport J8369854", "J8369854"),
    ("IN_VOTER_ID", "voter id ABC1234567", "ABC1234567"),
    ("IN_DRIVING_LICENSE", "DL MH14 20110062821", "MH14 20110062821"),
    ("IN_VEHICLE_REG", "car MH 12 AB 1234", "MH 12 AB 1234"),
    ("IN_VEHICLE_REG", "new 22 BH 1234 AA", "22 BH 1234 AA"),
    ("IN_IFSC", "IFSC SBIN0001234", "SBIN0001234"),
    # Americas
    ("US_SSN", "SSN 078-05-1120", "078-05-1120"),
    ("US_ITIN", "ITIN 912-70-1234", "912-70-1234"),
    ("US_EIN", "EIN 12-3456789", "12-3456789"),
    ("BRAZIL_CPF", "CPF 111.444.777-35", "111.444.777-35"),
    ("BRAZIL_CNPJ", "CNPJ 11.222.333/0001-81", "11.222.333/0001-81"),
    ("MEXICO_CURP", "CURP GODE561231HDFRRN09", "GODE561231HDFRRN09"),
    ("CANADA_SIN", "SIN 046 454 286", "046 454 286"),
    # Europe
    ("UK_NINO", "NI number AB123456C", "AB123456C"),
    ("SPAIN_DNI", "DNI 12345678Z", "12345678Z"),
    ("ITALY_FISCAL_CODE", "CF RSSMRA85T10A562S", "RSSMRA85T10A562S"),
    ("NETHERLANDS_BSN", "BSN 111222333", "111222333"),
    ("POLAND_PESEL", "PESEL 44051401359", "44051401359"),
    ("FINLAND_HETU", "hetu 131052-308T", "131052-308T"),
    ("GERMANY_TAX_ID", "Steuer-ID 86095742719", "86095742719"),
    # APAC / MEA
    ("AUSTRALIA_TFN", "TFN 123 456 782", "123 456 782"),
    ("SINGAPORE_NRIC", "NRIC S1234567D", "S1234567D"),
    ("HONG_KONG_ID", "HKID A123456(3)", "A123456(3)"),
    ("CHINA_RESIDENT_ID", "ID 11010519491231002X", "11010519491231002X"),
    ("PAKISTAN_CNIC", "CNIC 12345-1234567-1", "12345-1234567-1"),
    ("SRI_LANKA_NIC", "NIC 853400937V", "853400937V"),
    ("SOUTH_AFRICA_ID", "ID number 8001015009087", "8001015009087"),
    ("UAE_EMIRATES_ID", "Emirates ID 784-1987-1234567-1", "784-1987-1234567-1"),
    # devices
    ("VIN", "VIN 1HGCM82633A004352", "1HGCM82633A004352"),
    ("IMEI", "IMEI 490154203237518", "490154203237518"),
    ("DEVICE_SERIAL", "Serial No: SN-88A7Z9X21", "SN-88A7Z9X21"),
    # secrets
    ("AWS_ACCESS_KEY", "key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    *[(entity, key, key) for entity, key in FAKE_KEYS],
    ("URL_CREDENTIALS", "postgres://admin:S3cretPass@db:5432/app", "S3cretPass"),
    ("GENERIC_SECRET", 'password = "Tr0ub4dor&3"', "Tr0ub4dor&3"),
    ("PRIVATE_KEY", FAKE_PEM, FAKE_PEM),
]


@pytest.mark.parametrize(("entity", "text", "value"), POSITIVE, ids=[p[0] + ":" + p[2][:12] for p in POSITIVE])
def test_detects(entity: str, text: str, value: str) -> None:
    spans = merge_spans(R.scan(text), text)
    hits = {(s.entity_type, s.text) for s in spans}
    assert (entity, value) in hits, f"expected {entity}={value!r}, got {hits}"


NEGATIVE = [
    "Order id 9876543210 was shipped",
    "Invoice #4111111111111112 is overdue",
    "Version 2.14.0 released on the 3rd",
    "The meeting is at 10:30:45 in room 204",
    "Call me maybe",
    "We sold 1234567890 units",  # fails NPI check digit
    "password = ${DB_PASSWORD}",
    "api_key: <your-api-key-here>",
    "token = os.environ['TOKEN']",
    "commit 3f9a1c2be41d and uuid 123e4567-e89b-12d3-a456-426614174000",
    "Total: 2341 2341 2345 rupees",  # fails Verhoeff
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_no_false_positive(text: str) -> None:
    assert R.scan(text) == [], [(e.entity_type, e.text) for e in R.scan(text)]


def test_every_rule_compiles_and_maps_to_catalog() -> None:
    for rule in BUILTIN_RULES:
        CompiledRule.build(rule)
        assert rule.entity in CATALOG, rule.entity


def test_catalog_is_broad() -> None:
    assert len(CATALOG) >= 120
    assert len({e.region for e in CATALOG.values()}) >= 30
