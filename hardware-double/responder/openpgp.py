"""An OpenPGP card 3.4 applet double: the subset `oct pin set-user`/`set-admin`,
`oct system factory-reset`, and key generation actually drive, and nothing else.

APDU shapes verified against the OpenPGP Smart Card Application V3.4.1 specification
(gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf), section 7.2, not against
`oct`'s source:

- VERIFY (INS '20'), section 7.2.2 -- P2 '81'/'82' select PW1, '83' selects PW3; P1 '00'
  with data checks the password, P1 'FF' resets its verified status.
- CHANGE REFERENCE DATA (INS '24'), section 7.2.3 -- P2 '81' (PW1) or '83' (PW3); data is
  the current password immediately followed by the new one, undelimited, with the current
  password's length known to the card (here, tracked per-PIN) rather than sent explicitly.
- TERMINATE DF (INS 'E6') then ACTIVATE FILE (INS '44'), section 7.2.16-7.2.17 -- the
  reset sequence. TERMINATE DF requires PW3 verified (or PW3 already blocked, since a
  blocked admin PIN must not be able to brick the card); ACTIVATE FILE is a dummy command
  unless the applet is in the terminated state TERMINATE DF put it in.
- GENERATE ASYMMETRIC KEY PAIR (INS '47'), P1 '80', CRT tags 'B6'/'B8'/'A4' for the
  signature/decryption/authentication slots -- section 7.2.10 (verified against the spec's
  worked example, not `oct`'s invocation of it).
- Status words: '90 00' success, '63 CX' wrong password with X retries left, '69 83'
  password blocked, '69 82' security status not satisfied, all from section 7.3.

Retry counters default to 3 per section on PW error-counter handling, and reach 0 (blocked)
rather than going negative, matching "After correctly verifying the PW... error counter
with an initial value of 3."
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .apdu import (
    SW_AUTH_METHOD_BLOCKED,
    SW_INCORRECT_PARAMETERS,
    SW_INS_NOT_SUPPORTED,
    SW_OK,
    SW_SECURITY_NOT_SATISFIED,
    SW_WRONG_P1P2,
    CommandAPDU,
    response,
    sw_retries_remaining,
)

_DEFAULT_PW1 = "123456"
_DEFAULT_PW3 = "12345678"
_DEFAULT_RETRIES = 3

_P2_TO_PW = {0x81: "PW1", 0x82: "PW1", 0x83: "PW3"}
_CRT_TO_SLOT = {0xB6: "sig", 0xB8: "dec", 0xA4: "aut"}


@dataclass
class _Password:
    value: str
    retries_left: int = _DEFAULT_RETRIES
    verified: bool = False

    def blocked(self) -> bool:
        return self.retries_left == 0

    def check(self, candidate: str) -> bool:
        if self.blocked():
            return False
        if candidate == self.value:
            self.retries_left = _DEFAULT_RETRIES
            self.verified = True
            return True
        self.retries_left -= 1
        self.verified = False
        return False


@dataclass
class OpenPGPApplet:
    """One card's OpenPGP applet state. Reset to factory values by `reset()`, which is
    what `factory-reset` and TERMINATE DF/ACTIVATE FILE both ultimately call."""

    pw1: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW1))
    pw3: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW3))
    subkeys: dict[str, bool] = field(default_factory=dict)
    _terminated: bool = False

    def reset(self) -> None:
        self.pw1 = _Password(_DEFAULT_PW1)
        self.pw3 = _Password(_DEFAULT_PW3)
        self.subkeys = {}
        self._terminated = False

    def handle(self, apdu: CommandAPDU) -> bytes:
        if apdu.ins == 0x20:
            return self._verify(apdu)
        if apdu.ins == 0x24:
            return self._change_reference_data(apdu)
        if apdu.ins == 0xE6:
            return self._terminate_df(apdu)
        if apdu.ins == 0x44:
            return self._activate_file(apdu)
        if apdu.ins == 0x47:
            return self._generate_asymmetric_key_pair(apdu)
        return response(b"", SW_INS_NOT_SUPPORTED)

    def _pw_for(self, p2: int) -> _Password | None:
        name = _P2_TO_PW.get(p2)
        if name is None:
            return None
        return self.pw1 if name == "PW1" else self.pw3

    def _verify(self, apdu: CommandAPDU) -> bytes:
        pw = self._pw_for(apdu.p2)
        if pw is None:
            return response(b"", SW_WRONG_P1P2)
        if apdu.p1 == 0xFF:
            pw.verified = False
            return response(b"", SW_OK)
        if apdu.p1 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            if pw.verified:
                return response(b"", SW_OK)
            return response(b"", sw_retries_remaining(pw.retries_left))
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        candidate = apdu.data.decode("utf-8", errors="replace")
        if pw.check(candidate):
            return response(b"", SW_OK)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        return response(b"", sw_retries_remaining(pw.retries_left))

    def _change_reference_data(self, apdu: CommandAPDU) -> bytes:
        pw = self._pw_for(apdu.p2)
        if pw is None or apdu.p2 == 0x82:
            return response(b"", SW_WRONG_P1P2)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        old_len = len(pw.value)
        if len(apdu.data) <= old_len:
            return response(b"", SW_INCORRECT_PARAMETERS)
        old = apdu.data[:old_len].decode("utf-8", errors="replace")
        new = apdu.data[old_len:].decode("utf-8", errors="replace")
        if old != pw.value:
            pw.retries_left -= 1
            pw.verified = False
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(pw.retries_left))
        pw.value = new
        pw.retries_left = _DEFAULT_RETRIES
        pw.verified = True
        return response(b"", SW_OK)

    def _terminate_df(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.16: allowed after PW3 verification, or unconditionally once PW3 is
        # blocked -- "this prevents the card from any status that makes it unusable."
        if not (self.pw3.verified or self.pw3.blocked()):
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self._terminated = True
        return response(b"", SW_OK)

    def _activate_file(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.17: a dummy command outside the terminated state, resets everything
        # to factory defaults inside it.
        if self._terminated:
            self.reset()
        return response(b"", SW_OK)

    def _generate_asymmetric_key_pair(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x80 or len(apdu.data) < 1:
            return response(b"", SW_INCORRECT_PARAMETERS)
        slot = _CRT_TO_SLOT.get(apdu.data[0])
        if slot is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if not self.pw3.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self.subkeys[slot] = True
        # A real card returns DO 7F49 with the generated public key; the responder's
        # tests only assert on applet state (`subkeys`), so a minimal well-formed
        # placeholder is enough to keep the response shape plausible.
        return response(bytes([0x7F, 0x49, 0x00]), SW_OK)
