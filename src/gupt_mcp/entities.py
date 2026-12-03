"""The entity catalog: every sensitive-data type Gupt knows, grouped by category.

One registry drives the detection rules, the policy packs, the ``list_entities``
tool and the docs, so the taxonomy can never drift between them.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EntityInfo:
    name: str
    category: str
    description: str
    region: str = "global"


CATEGORIES = (
    "personal",
    "contact",
    "network",
    "financial",
    "crypto",
    "government_id",
    "healthcare",
    "device_vehicle",
    "secret",
)

_RAW: tuple[tuple[str, str, str, str], ...] = (
    # name, category, region, description
    # --- personal ---------------------------------------------------------
    ("PERSON", "personal", "global", "Person name (honorific rule, field-name hints, or NER engine)"),
    ("LOCATION", "personal", "global", "Place / address (field-name hints or NER engine)"),
    ("STREET_ADDRESS", "personal", "global", "Street address (US / UK / India style)"),
    ("POSTAL_CODE", "personal", "global", "ZIP / PIN / postcode (context-anchored, or UK postcode)"),
    ("DATE_OF_BIRTH", "personal", "global", "Date of birth (DOB, born on, जन्म तिथि …)"),
    ("MEDICAL_DATE", "healthcare", "global", "Admission / discharge / visit / death date"),
    ("DATE_TIME", "personal", "global", "Other date or time (NER engine)"),
    ("AGE_OVER_89", "personal", "global", "Age above 89 (a HIPAA identifier)"),
    ("NRP", "personal", "global", "Nationality / religious / political group (NER engine)"),
    ("GEO_COORDINATES", "personal", "global", "Latitude / longitude pair"),
    ("USERNAME", "personal", "global", "Username / login / handle (context-anchored)"),
    ("CUSTOM_TERM", "personal", "global", "A term from your configured deny-list"),
    # --- contact -------------------------------------------------------------
    ("EMAIL_ADDRESS", "contact", "global", "Email address"),
    ("PHONE_NUMBER", "contact", "global", "Phone / fax number (NANP and international +CC)"),
    ("URL", "contact", "global", "http(s) URL"),
    # --- network -------------------------------------------------------------
    ("IP_ADDRESS", "network", "global", "IPv4 or IPv6 address"),
    ("MAC_ADDRESS", "network", "global", "Hardware MAC address"),
    # --- financial -----------------------------------------------------------
    ("CREDIT_CARD", "financial", "global", "Payment card number (Luhn-validated)"),
    ("IBAN_CODE", "financial", "global", "International bank account number (mod-97)"),
    ("SWIFT_BIC", "financial", "global", "SWIFT / BIC bank code (context-anchored)"),
    ("BANK_ACCOUNT", "financial", "global", "Bank account number (context-anchored)"),
    ("US_BANK_ROUTING", "financial", "US", "ABA routing number (checksum, context-anchored)"),
    ("IN_UPI_ID", "financial", "IN", "UPI payment address, e.g. name@okaxis"),
    ("IN_IFSC", "financial", "IN", "IFSC bank-branch code"),
    # --- crypto --------------------------------------------------------------
    ("BITCOIN_ADDRESS", "crypto", "global", "Bitcoin address (Base58Check / bech32 validated)"),
    ("ETHEREUM_ADDRESS", "crypto", "global", "Ethereum / EVM address"),
    # --- healthcare ----------------------------------------------------------
    ("NPI", "healthcare", "US", "National Provider Identifier (Luhn + 80840)"),
    ("DEA_NUMBER", "healthcare", "US", "DEA registration number (check digit)"),
    ("MEDICAL_RECORD_NUMBER", "healthcare", "global", "Medical record / UHID / patient ID"),
    ("MEDICARE_BENEFICIARY_ID", "healthcare", "US", "Medicare Beneficiary Identifier (MBI)"),
    ("MEDICARE_HICN", "healthcare", "US", "Legacy Medicare claim number (HICN)"),
    ("CLIA_NUMBER", "healthcare", "US", "CLIA laboratory number"),
    ("HEALTH_PLAN_ID", "healthcare", "global", "Health-insurance member / policy / group number"),
    ("MEDICAL_LICENSE", "healthcare", "global", "Medical / nursing licence or registration number"),
    ("ICD10_CODE", "healthcare", "global", "ICD-10 diagnosis code (context-anchored)"),
    ("UK_NHS_NUMBER", "healthcare", "UK", "NHS number (mod-11)"),
    ("AUSTRALIA_MEDICARE", "healthcare", "AU", "Australian Medicare card number (checksum)"),
    ("IN_ABHA_NUMBER", "healthcare", "IN", "Ayushman Bharat Health Account number (14 digits)"),
    ("IN_ABHA_ADDRESS", "healthcare", "IN", "ABHA address, e.g. name@abdm"),
    # --- device / vehicle ----------------------------------------------------
    ("VIN", "device_vehicle", "global", "Vehicle Identification Number (check digit)"),
    ("IMEI", "device_vehicle", "global", "Mobile device IMEI (Luhn)"),
    ("DEVICE_SERIAL", "device_vehicle", "global", "Device / implant serial number (context-anchored)"),
    ("IN_VEHICLE_REG", "device_vehicle", "IN", "Indian vehicle registration plate"),
    # --- government IDs: generic --------------------------------------------
    ("PASSPORT_NUMBER", "government_id", "global", "Passport number, any country (context-anchored)"),
    # --- India ---------------------------------------------------------------
    ("IN_AADHAAR", "government_id", "IN", "Aadhaar number (Verhoeff checksum)"),
    ("IN_AADHAAR_VID", "government_id", "IN", "Aadhaar Virtual ID (16 digits)"),
    ("IN_PAN", "government_id", "IN", "Permanent Account Number (income tax)"),
    ("IN_GSTIN", "government_id", "IN", "GST identification number (mod-36 checksum)"),
    ("IN_PASSPORT", "government_id", "IN", "Indian passport number"),
    ("IN_VOTER_ID", "government_id", "IN", "Voter ID / EPIC number"),
    ("IN_DRIVING_LICENSE", "government_id", "IN", "Driving licence number"),
    ("IN_UAN", "government_id", "IN", "EPFO Universal Account Number"),
    ("IN_RATION_CARD", "government_id", "IN", "Ration card number"),
    ("IN_PHONE", "contact", "IN", "Indian mobile number (+91 / 10-digit, 6-9 prefix)"),
    # --- Americas ------------------------------------------------------------
    ("US_SSN", "government_id", "US", "Social Security number"),
    ("US_ITIN", "government_id", "US", "Individual Taxpayer Identification Number"),
    ("US_EIN", "government_id", "US", "Employer Identification Number"),
    ("US_PASSPORT", "government_id", "US", "US passport number"),
    ("US_DRIVERS_LICENSE", "government_id", "US", "Driver's licence number"),
    ("CANADA_SIN", "government_id", "CA", "Social Insurance Number (Luhn)"),
    ("BRAZIL_CPF", "government_id", "BR", "CPF individual taxpayer number (checksum)"),
    ("BRAZIL_CNPJ", "government_id", "BR", "CNPJ company number (checksum)"),
    ("MEXICO_CURP", "government_id", "MX", "CURP population registry code"),
    ("MEXICO_RFC", "government_id", "MX", "RFC taxpayer code"),
    # --- Europe --------------------------------------------------------------
    ("UK_NINO", "government_id", "UK", "National Insurance number"),
    ("SPAIN_DNI", "government_id", "ES", "DNI / NIE (mod-23 letter)"),
    ("ITALY_FISCAL_CODE", "government_id", "IT", "Codice fiscale (checksum)"),
    ("FRANCE_NIR", "government_id", "FR", "NIR / INSEE social security number (mod-97)"),
    ("GERMANY_TAX_ID", "government_id", "DE", "Steuer-ID (ISO 7064 mod 11,10)"),
    ("NETHERLANDS_BSN", "government_id", "NL", "Burgerservicenummer (11-proof)"),
    ("POLAND_PESEL", "government_id", "PL", "PESEL (checksum)"),
    ("SWEDEN_PERSONNUMMER", "government_id", "SE", "Personnummer (Luhn)"),
    ("FINLAND_HETU", "government_id", "FI", "Henkilötunnus (mod-31)"),
    ("PORTUGAL_NIF", "government_id", "PT", "NIF taxpayer number (mod-11)"),
    ("BELGIUM_NRN", "government_id", "BE", "National register number (mod-97)"),
    ("IRELAND_PPSN", "government_id", "IE", "Personal Public Service Number"),
    ("TURKEY_TCKN", "government_id", "TR", "T.C. Kimlik No (checksum)"),
    # --- Asia-Pacific --------------------------------------------------------
    ("AUSTRALIA_TFN", "government_id", "AU", "Tax File Number (mod-11)"),
    ("AUSTRALIA_ABN", "government_id", "AU", "Australian Business Number (mod-89)"),
    ("NZ_IRD", "government_id", "NZ", "IRD number (mod-11)"),
    ("SINGAPORE_NRIC", "government_id", "SG", "NRIC / FIN (check letter)"),
    ("HONG_KONG_ID", "government_id", "HK", "HKID (check digit)"),
    ("CHINA_RESIDENT_ID", "government_id", "CN", "Resident identity card (ISO 7064 mod 11-2)"),
    ("JAPAN_MY_NUMBER", "government_id", "JP", "Individual Number (check digit)"),
    ("KOREA_RRN", "government_id", "KR", "Resident registration number"),
    ("THAILAND_ID", "government_id", "TH", "Thai national ID (mod-11)"),
    ("MALAYSIA_MYKAD", "government_id", "MY", "MyKad NRIC number"),
    ("INDONESIA_NIK", "government_id", "ID", "NIK population number"),
    ("PHILIPPINES_PHILSYS", "government_id", "PH", "PhilSys national ID number"),
    ("PAKISTAN_CNIC", "government_id", "PK", "CNIC number"),
    ("BANGLADESH_NID", "government_id", "BD", "National ID number"),
    ("SRI_LANKA_NIC", "government_id", "LK", "National identity card number"),
    ("NEPAL_CITIZENSHIP", "government_id", "NP", "Citizenship certificate number"),
    # --- Middle East & Africa ---------------------------------------------------
    ("ISRAEL_ID", "government_id", "IL", "Teudat Zehut (check digit)"),
    ("UAE_EMIRATES_ID", "government_id", "AE", "Emirates ID (784-…, Luhn)"),
    ("SAUDI_NATIONAL_ID", "government_id", "SA", "Saudi national / iqama ID (Luhn)"),
    ("SOUTH_AFRICA_ID", "government_id", "ZA", "South African ID number (Luhn)"),
    ("NIGERIA_NIN", "government_id", "NG", "National Identification Number"),
    ("NIGERIA_BVN", "financial", "NG", "Bank Verification Number"),
    ("KENYA_ID", "government_id", "KE", "Kenyan national ID number"),
    # --- secrets -------------------------------------------------------------
    ("AWS_ACCESS_KEY", "secret", "global", "AWS access key id"),
    ("AWS_SECRET_KEY", "secret", "global", "AWS secret access key"),
    ("GITHUB_TOKEN", "secret", "global", "GitHub token"),
    ("GITLAB_TOKEN", "secret", "global", "GitLab token"),
    ("OPENAI_API_KEY", "secret", "global", "OpenAI API key"),
    ("ANTHROPIC_API_KEY", "secret", "global", "Anthropic API key"),
    ("GOOGLE_API_KEY", "secret", "global", "Google API key / OAuth client secret"),
    ("HUGGINGFACE_TOKEN", "secret", "global", "Hugging Face token"),
    ("AI_PROVIDER_KEY", "secret", "global", "Other AI provider key (Groq, Replicate, Perplexity …)"),
    ("STRIPE_KEY", "secret", "global", "Stripe key"),
    ("RAZORPAY_KEY", "secret", "global", "Razorpay key id"),
    ("SLACK_TOKEN", "secret", "global", "Slack token or webhook"),
    ("DISCORD_WEBHOOK", "secret", "global", "Discord webhook URL"),
    ("TELEGRAM_BOT_TOKEN", "secret", "global", "Telegram bot token"),
    ("TWILIO_KEY", "secret", "global", "Twilio API key / account SID"),
    ("SENDGRID_KEY", "secret", "global", "SendGrid API key"),
    ("NPM_TOKEN", "secret", "global", "npm access token"),
    ("PYPI_TOKEN", "secret", "global", "PyPI upload token"),
    ("SHOPIFY_TOKEN", "secret", "global", "Shopify access token"),
    ("DIGITALOCEAN_TOKEN", "secret", "global", "DigitalOcean token"),
    ("AZURE_STORAGE_KEY", "secret", "global", "Azure storage account key / connection string"),
    ("JWT", "secret", "global", "JSON Web Token"),
    ("PRIVATE_KEY", "secret", "global", "PEM private key block"),
    ("URL_CREDENTIALS", "secret", "global", "Password inside a URL / connection string"),
    ("GENERIC_SECRET", "secret", "global", "Value assigned to password / secret / api_key / token"),
)

CATALOG: dict[str, EntityInfo] = {
    name: EntityInfo(name=name, category=cat, description=desc, region=region)
    for name, cat, region, desc in _RAW
}


def by_category(*categories: str) -> frozenset[str]:
    return frozenset(e.name for e in CATALOG.values() if e.category in categories)


def by_region(*regions: str) -> frozenset[str]:
    return frozenset(e.name for e in CATALOG.values() if e.region in regions)
