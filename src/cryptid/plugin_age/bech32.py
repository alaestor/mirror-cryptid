"""A stdlib-only Bech32 encoder (BIP-0173's original variant, not Bech32m) -- the format
`age-plugin-yubikey`'s own `Stub`/`Recipient` (`nixpkgs#age-plugin-yubikey.src`, `key.rs`/
`p256.rs`, `bech32::Variant::Bech32`) and `age` itself both encode with. No `bech32`
package is available (ADR-0020), so this is the reference algorithm from BIP-0173's own
"Bech32" section, transcribed rather than approximated -- verified against that
specification's own test vectors in `tests/test_plugin_age.py`.

Only encoding is implemented: this plugin derives a stub from a public key, it never
parses one back off an operator's paste.
"""

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: list[int]) -> int:
    check = 1
    for value in values:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            check ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return check


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _hrp_expand(hrp) + data
    polymod = _polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    """Regroups `data`'s bits from `frombits`-wide groups into `tobits`-wide ones -- the
    8-to-5 conversion Bech32 payloads always need before encoding. Raises `ValueError` on
    a non-zero-padding remainder or an out-of-range value, the same cases BIP-0173's own
    reference implementation refuses."""
    acc = 0
    bits = 0
    result = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1

    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError(f"value {value} does not fit in {frombits} bits")

        acc = ((acc << frombits) | value) & max_acc
        bits += frombits

        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & maxv)

    if pad:
        if bits:
            result.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("non-zero padding in convertbits")

    return result


def encode(hrp: str, payload: bytes) -> str:
    """Bech32-encode `payload` (arbitrary bytes, regrouped into 5-bit words here) under
    `hrp`, lowercase -- callers that want `age-plugin-yubikey`'s all-uppercase identity
    stub apply `.upper()` themselves, since the recipient encoding (`age1yubikey1...`) is
    not uppercased and both go through this one function."""
    data = convertbits(payload, 8, 5)
    combined = data + _create_checksum(hrp, data)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)
