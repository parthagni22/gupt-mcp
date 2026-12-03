"""Check-digit validators for national, financial, healthcare and device identifiers.

Every validator takes the raw matched string (separators allowed), extracts what
it needs, and returns ``True`` only for a structurally valid identifier. The
regex finds candidates; the validator throws away look-alikes. A few
``*_check_*`` helpers are also used by synthetic mode to mint fake-but-valid
values.

All algorithms are implemented from their public specifications.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence

_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")


def _clean(value: str) -> str:
    return _NON_ALNUM.sub("", value).upper()


def _nums(value: str) -> list[int]:
    return [int(ch) for ch in value if ch.isdigit()]


def _weighted(digits: Sequence[int], weights: Sequence[int]) -> int:
    return sum(d * w for d, w in zip(digits, weights, strict=False))


# ---------------------------------------------------------------------------
# Generic algorithms
# ---------------------------------------------------------------------------


def luhn_sum(digits: Sequence[int]) -> int:
    """Luhn mod-10 sum: double every second digit from the right."""
    acc = 0
    for pos, digit in enumerate(reversed(digits)):
        if pos & 1:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        acc += digit
    return acc % 10


def luhn_is_valid(value: str) -> bool:
    digits = _nums(value)
    return len(digits) >= 2 and luhn_sum(digits) == 0


def luhn_check_digit(body: Sequence[int]) -> int:
    return (10 - luhn_sum([*body, 0])) % 10


_VD = (
    "0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
    "5987604321", "6598710432", "7659821043", "8765932104", "9876543210",
)
_VP = (
    "0123456789", "1576283094", "5803796142", "8916043527",
    "9453126870", "4286573901", "2793806415", "7046913258",
)
_VINV = "0432156789"


def _verhoeff(digits: Sequence[int], shift: int) -> int:
    state = 0
    for pos, digit in enumerate(reversed(digits)):
        state = int(_VD[state][int(_VP[(pos + shift) % 8][digit])])
    return state


def verhoeff_is_valid(value: str) -> bool:
    digits = _nums(value)
    return len(digits) >= 2 and _verhoeff(digits, 0) == 0


def verhoeff_check_digit(body: Sequence[int]) -> int:
    return int(_VINV[_verhoeff(body, 1)])


def mod97_is_valid(numeric: str) -> bool:
    return numeric.isdigit() and int(numeric) % 97 == 1


# ---------------------------------------------------------------------------
# Financial
# ---------------------------------------------------------------------------


def credit_card_is_valid(value: str) -> bool:
    digits = _nums(value)
    if not 12 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    return luhn_sum(digits) == 0


def iban_is_valid(value: str) -> bool:
    iban = _clean(value)
    if not 15 <= len(iban) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", iban):
        return False
    moved = iban[4:] + iban[:4]
    return mod97_is_valid("".join(str(int(ch, 36)) for ch in moved))


def aba_routing_is_valid(value: str) -> bool:
    """US ABA routing number: 9 digits, weights 3-7-1 sum to a multiple of 10."""
    digits = _nums(value)
    if len(digits) != 9 or (digits[0] > 3 and digits[0] not in (6, 7, 8)):
        return False
    return _weighted(digits, (3, 7, 1) * 3) % 10 == 0


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def bitcoin_address_is_valid(value: str) -> bool:
    """Base58Check (P2PKH / P2SH) or bech32/bech32m (SegWit / Taproot)."""
    if value[:3].lower() == "bc1":
        addr = value.lower()
        if addr != value and value.upper() != value:
            return False
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        data = addr[3:]
        if not 6 < len(data) <= 87 or any(c not in charset for c in data):
            return False
        expanded = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"]
        return _bech32_polymod(expanded + [charset.index(c) for c in data]) in (1, 0x2BC830A3)
    if value[0] not in "13" or any(c not in _B58 for c in value):
        return False
    num = 0
    for ch in value:
        num = num * 58 + _B58.index(ch)
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    body, check = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == check


# ---------------------------------------------------------------------------
# Healthcare (US)
# ---------------------------------------------------------------------------


def npi_is_valid(value: str) -> bool:
    """National Provider Identifier: Luhn over the 80840 prefix + 10 digits."""
    digits = _nums(value)
    if len(digits) != 10 or digits[0] not in (1, 2):
        return False
    return luhn_sum([8, 0, 8, 4, 0, *digits]) == 0


def dea_is_valid(value: str) -> bool:
    dea = _clean(value)
    if not re.fullmatch(r"[A-HJ-NP-UX][A-Z9]\d{7}", dea):
        return False
    d = [int(c) for c in dea[2:]]
    return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 == d[6]


# ---------------------------------------------------------------------------
# India
# ---------------------------------------------------------------------------


def aadhaar_is_valid(value: str) -> bool:
    """12 digits, leading 2-9, Verhoeff check digit, not a single repeated digit."""
    digits = _nums(value)
    if len(digits) != 12 or digits[0] < 2 or len(set(digits)) == 1:
        return False
    return _verhoeff(digits, 0) == 0


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    acc = 0
    for pos, ch in enumerate(first14.upper()):
        prod = _B36.index(ch) * (2 if pos & 1 else 1)
        acc += prod // 36 + prod % 36
    return _B36[-acc % 36]


def gstin_is_valid(value: str) -> bool:
    gstin = _clean(value)
    if not re.fullmatch(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", gstin):
        return False
    if not (1 <= int(gstin[:2]) <= 38 or gstin[:2] in ("97", "99")):
        return False
    return gstin_check_char(gstin[:14]) == gstin[14]


# ---------------------------------------------------------------------------
# Americas
# ---------------------------------------------------------------------------


def brazil_cpf_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        check = _weighted(d[:n], range(n + 1, 1, -1)) * 10 % 11 % 10
        if check != d[n]:
            return False
    return True


def brazil_cnpj_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 14 or len(set(d)) == 1:
        return False
    w1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    for n, weights in ((12, w1), (13, (6, *w1))):
        rem = _weighted(d[:n], weights) % 11
        if (0 if rem < 2 else 11 - rem) != d[n]:
            return False
    return True


def vin_is_valid(value: str) -> bool:
    """17-char Vehicle Identification Number with the North-American check digit
    (position 9). Non-NA VINs often omit it, so callers should context-gate."""
    vin = _clean(value)
    if len(vin) != 17 or re.search(r"[IOQ]", vin):
        return False
    translit = {c: v for v, letters in enumerate(
        ("", "AJ", "BKS", "CLT", "DMU", "ENV", "FW", "GPX", "HY", "RZ")) for c in letters}
    weights = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
    total = sum((int(c) if c.isdigit() else translit[c]) * w for c, w in zip(vin, weights, strict=True))
    check = total % 11
    return vin[8] == ("X" if check == 10 else str(check))


def imei_is_valid(value: str) -> bool:
    digits = _nums(value)
    return len(digits) == 15 and len(set(digits)) > 1 and luhn_sum(digits) == 0


# ---------------------------------------------------------------------------
# Europe
# ---------------------------------------------------------------------------


def uk_nhs_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 10 or len(set(d)) == 1:
        return False
    check = 11 - _weighted(d, range(10, 1, -1)) % 11
    return check != 10 and check % 11 == d[9]


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def spain_dni_is_valid(value: str) -> bool:
    v = _clean(value)
    if re.fullmatch(r"[XYZ]\d{7}[A-Z]", v):
        v = str("XYZ".index(v[0])) + v[1:]
    if not re.fullmatch(r"\d{8}[A-Z]", v):
        return False
    return _DNI_LETTERS[int(v[:8]) % 23] == v[8]


_CF_ODD = (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)


def italy_fiscal_code_is_valid(value: str) -> bool:
    v = _clean(value)
    if not re.fullmatch(r"[A-Z]{6}[0-9LMNPQRSTUV]{2}[A-EHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]", v):
        return False
    total = 0
    for pos, ch in enumerate(v[:15]):
        idx = int(ch) if ch.isdigit() else ord(ch) - 65
        total += _CF_ODD[idx] if pos % 2 == 0 else idx
    return chr(65 + total % 26) == v[15]


def france_nir_is_valid(value: str) -> bool:
    v = _clean(value)
    if len(v) != 15:
        return False
    body = v[:13].replace("2A", "19").replace("2B", "18")
    if not body.isdigit() or not v[13:].isdigit() or v[0] not in "1278":
        return False
    return 97 - int(body) % 97 == int(v[13:])


def germany_tax_id_is_valid(value: str) -> bool:
    """Steuerliche Identifikationsnummer: 11 digits, ISO 7064 mod 11,10."""
    d = _nums(value)
    if len(d) != 11 or d[0] == 0:
        return False
    product = 10
    for digit in d[:10]:
        s = (digit + product) % 10 or 10
        product = s * 2 % 11
    return (11 - product) % 10 == d[10]


def netherlands_bsn_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 9 or len(set(d)) == 1:
        return False
    return (_weighted(d[:8], range(9, 1, -1)) - d[8]) % 11 == 0


def poland_pesel_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    return (10 - _weighted(d[:10], (1, 3, 7, 9) * 3) % 10) % 10 == d[10]


def sweden_personnummer_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) == 12:
        d = d[2:]
    return len(d) == 10 and luhn_sum(d) == 0


_HETU_CHARS = "0123456789ABCDEFHJKLMNPRSTUVWXY"


def finland_hetu_is_valid(value: str) -> bool:
    v = value.strip().upper()
    m = re.fullmatch(r"(\d{6})[-+A-FU-Y](\d{3})([0-9A-Y])", v)
    return bool(m) and _HETU_CHARS[int(m.group(1) + m.group(2)) % 31] == m.group(3)


def portugal_nif_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 9 or d[0] == 0:
        return False
    rem = _weighted(d[:8], range(9, 1, -1)) % 11
    return (0 if rem < 2 else 11 - rem) == d[8]


def belgium_nrn_is_valid(value: str) -> bool:
    d = "".join(str(x) for x in _nums(value))
    if len(d) != 11:
        return False
    check = int(d[9:])
    return 97 - int(d[:9]) % 97 == check or 97 - int("2" + d[:9]) % 97 == check


def turkey_tckn_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 11 or d[0] == 0:
        return False
    odd, even = sum(d[0:9:2]), sum(d[1:8:2])
    return (odd * 7 - even) % 10 == d[9] and sum(d[:10]) % 10 == d[10]


# ---------------------------------------------------------------------------
# Asia-Pacific, Middle East, Africa
# ---------------------------------------------------------------------------


def australia_tfn_is_valid(value: str) -> bool:
    d = _nums(value)
    return len(d) == 9 and _weighted(d, (1, 4, 3, 7, 5, 8, 6, 9, 10)) % 11 == 0


def australia_medicare_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) not in (10, 11) or not 2 <= d[0] <= 6:
        return False
    return _weighted(d[:8], (1, 3, 7, 9) * 2) % 10 == d[8]


def australia_abn_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 11 or d[0] == 0:
        return False
    d[0] -= 1
    return _weighted(d, (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)) % 89 == 0


def nz_ird_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) == 8:
        d = [0, *d]
    if len(d) != 9:
        return False
    body, check = d[:8], d[8]
    for weights in ((3, 2, 7, 6, 5, 4, 3, 2), (7, 4, 3, 2, 5, 2, 7, 6)):
        rem = _weighted(body, weights) % 11
        calc = 0 if rem == 0 else 11 - rem
        if calc != 10:
            return calc == check
    return False


def singapore_nric_is_valid(value: str) -> bool:
    v = _clean(value)
    m = re.fullmatch(r"([STFGM])(\d{7})([A-Z])", v)
    if not m:
        return False
    prefix, digits = m.group(1), [int(c) for c in m.group(2)]
    total = _weighted(digits, (2, 7, 6, 5, 4, 3, 2))
    if prefix in "TG":
        total += 4
    elif prefix == "M":
        total += 3
    table = {"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "F": "XWUTRQPNMLK",
             "G": "XWUTRQPNMLK", "M": "KLJNPQRTUWX"}[prefix]
    idx = total % 11
    if prefix == "M":
        idx = 10 - idx
    return table[idx] == m.group(3)


def hong_kong_id_is_valid(value: str) -> bool:
    v = _clean(value)
    m = re.fullmatch(r"([A-Z]{1,2})(\d{6})([0-9A])", v)
    if not m:
        return False
    letters = m.group(1).rjust(2, " ")
    total = sum((36 if ch == " " else ord(ch) - 55) * w for ch, w in zip(letters, (9, 8), strict=True))
    total += _weighted([int(c) for c in m.group(2)], range(7, 1, -1))
    check = (11 - total % 11) % 11
    return ("A" if check == 10 else str(check)) == m.group(3)


def china_resident_id_is_valid(value: str) -> bool:
    v = _clean(value)
    if not re.fullmatch(r"\d{17}[0-9X]", v):
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    return "10X98765432"[_weighted([int(c) for c in v[:17]], weights) % 11] == v[17]


def japan_my_number_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 12:
        return False
    weights = (6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    rem = _weighted(d[:11], weights) % 11
    return (0 if rem <= 1 else 11 - rem) == d[11]


def thailand_id_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 13 or d[0] == 0:
        return False
    return (11 - _weighted(d[:12], range(13, 1, -1)) % 11) % 10 == d[12]


def israel_id_is_valid(value: str) -> bool:
    d = _nums(value)
    if not 5 <= len(d) <= 9 or len(set(d)) == 1:
        return False
    d = [0] * (9 - len(d)) + d
    total = 0
    for pos, digit in enumerate(d):
        x = digit * (1 + pos % 2)
        total += x - 9 if x > 9 else x
    return total % 10 == 0


def south_africa_id_is_valid(value: str) -> bool:
    d = _nums(value)
    if len(d) != 13 or d[10] not in (0, 1):
        return False
    month, day = d[2] * 10 + d[3], d[4] * 10 + d[5]
    return 1 <= month <= 12 and 1 <= day <= 31 and luhn_sum(d) == 0


def uae_emirates_id_is_valid(value: str) -> bool:
    d = _nums(value)
    return len(d) == 15 and d[:3] == [7, 8, 4] and luhn_sum(d) == 0


def saudi_id_is_valid(value: str) -> bool:
    d = _nums(value)
    return len(d) == 10 and d[0] in (1, 2) and luhn_sum(d) == 0


#: Validators addressable *by name* from the config file. Config supplies data,
#: never code, so a custom rule can borrow a check digit but cannot run code.
VALIDATORS: dict[str, Callable[[str], bool]] = {
    "luhn": luhn_is_valid,
    "verhoeff": verhoeff_is_valid,
    "credit_card": credit_card_is_valid,
    "iban": iban_is_valid,
    "aba_routing": aba_routing_is_valid,
    "bitcoin": bitcoin_address_is_valid,
    "npi": npi_is_valid,
    "dea": dea_is_valid,
    "aadhaar": aadhaar_is_valid,
    "gstin": gstin_is_valid,
    "cpf": brazil_cpf_is_valid,
    "cnpj": brazil_cnpj_is_valid,
    "vin": vin_is_valid,
    "imei": imei_is_valid,
    "nhs": uk_nhs_is_valid,
    "dni": spain_dni_is_valid,
    "codice_fiscale": italy_fiscal_code_is_valid,
    "nir": france_nir_is_valid,
    "steuer_id": germany_tax_id_is_valid,
    "bsn": netherlands_bsn_is_valid,
    "pesel": poland_pesel_is_valid,
    "personnummer": sweden_personnummer_is_valid,
    "hetu": finland_hetu_is_valid,
    "nif": portugal_nif_is_valid,
    "nrn": belgium_nrn_is_valid,
    "tckn": turkey_tckn_is_valid,
    "tfn": australia_tfn_is_valid,
    "au_medicare": australia_medicare_is_valid,
    "abn": australia_abn_is_valid,
    "ird": nz_ird_is_valid,
    "nric": singapore_nric_is_valid,
    "hkid": hong_kong_id_is_valid,
    "china_id": china_resident_id_is_valid,
    "my_number": japan_my_number_is_valid,
    "thai_id": thailand_id_is_valid,
    "israel_id": israel_id_is_valid,
    "za_id": south_africa_id_is_valid,
    "emirates_id": uae_emirates_id_is_valid,
    "saudi_id": saudi_id_is_valid,
}
