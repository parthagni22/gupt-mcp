import pytest

from gupt_mcp import checksums as cs

VALID = [
    ("credit_card", "4111 1111 1111 1111"),
    ("credit_card", "5500-0000-0000-0004"),
    ("iban", "GB82 WEST 1234 5698 7654 32"),
    ("iban", "DE89370400440532013000"),
    ("aba_routing", "011000015"),
    ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ("bitcoin", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("npi", "1234567893"),
    ("dea", "AB1234563"),
    ("aadhaar", "2341 2341 2346"),
    ("gstin", "27AAPFU0939F1ZV"),
    ("cpf", "111.444.777-35"),
    ("cnpj", "11.222.333/0001-81"),
    ("vin", "1HGCM82633A004352"),
    ("imei", "490154203237518"),
    ("nhs", "943 476 5919"),
    ("dni", "12345678Z"),
    ("dni", "X1234567L"),
    ("codice_fiscale", "RSSMRA85T10A562S"),
    ("steuer_id", "86095742719"),
    ("bsn", "111222333"),
    ("pesel", "44051401359"),
    ("personnummer", "811218-9876"),
    ("hetu", "131052-308T"),
    ("nif", "123456789"),
    ("tckn", "10000000146"),
    ("tfn", "123 456 782"),
    ("au_medicare", "2123 45670 1"),
    ("abn", "51 824 753 556"),
    ("ird", "49-091-850"),
    ("nric", "S1234567D"),
    ("hkid", "A123456(3)"),
    ("china_id", "11010519491231002X"),
    ("israel_id", "000000018"),
    ("za_id", "8001015009087"),
    ("verhoeff", "2363"),
]

INVALID = [
    ("credit_card", "4111 1111 1111 1112"),
    ("credit_card", "0000 0000 0000 0000"),
    ("aadhaar", "2341 2341 2345"),
    ("aadhaar", "1341 2341 2346"),  # cannot start with 0/1
    ("aadhaar", "2222 2222 2222"),
    ("gstin", "27AAPFU0939F1ZX"),
    ("npi", "1234567890"),
    ("cpf", "111.444.777-36"),
    ("cpf", "111.111.111-11"),
    ("iban", "GB82 WEST 1234 5698 7654 33"),
    ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
    ("dni", "12345678A"),
    ("vin", "1HGCM82633A004353"),
]


@pytest.mark.parametrize(("name", "value"), VALID)
def test_valid_identifiers_pass(name: str, value: str) -> None:
    assert cs.VALIDATORS[name](value), f"{name} should accept {value}"


@pytest.mark.parametrize(("name", "value"), INVALID)
def test_invalid_identifiers_fail(name: str, value: str) -> None:
    assert not cs.VALIDATORS[name](value), f"{name} should reject {value}"


def test_check_digit_generators_produce_valid_numbers() -> None:
    body = [2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4]
    assert cs.aadhaar_is_valid("".join(map(str, [*body, cs.verhoeff_check_digit(body)])))
    card = [4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    assert cs.luhn_is_valid("".join(map(str, [*card, cs.luhn_check_digit(card)])))
    assert cs.gstin_check_char("27AAPFU0939F1Z") == "V"
