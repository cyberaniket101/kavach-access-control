"""SIWE-style challenge–response (EIP-4361 subset).

Message format per ERC-4361 (Final). Verification enforces:
  - signature recovers to the claimed address (EIP-191 personal_sign)
  - domain matches the relying party
  - nonce is single-use and unexpired (consumed via NonceStore)
  - expiration-time (if present) not passed
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

from eth_account import Account
from eth_account.messages import encode_defunct


@dataclass
class SiweFields:
    domain: str
    address: str
    statement: str
    uri: str
    version: str
    chain_id: int
    nonce: str
    issued_at: str
    expiration_time: str | None = None


def build_message(f: SiweFields) -> str:
    lines = [
        f"{f.domain} wants you to sign in with your Ethereum account:",
        f.address,
        "",
        f.statement,
        "",
        f"URI: {f.uri}",
        f"Version: {f.version}",
        f"Chain ID: {f.chain_id}",
        f"Nonce: {f.nonce}",
        f"Issued At: {f.issued_at}",
    ]
    if f.expiration_time:
        lines.append(f"Expiration Time: {f.expiration_time}")
    return "\n".join(lines)


_FIELD_RE = {
    "domain": re.compile(r"^(.+) wants you to sign in with your Ethereum account:$"),
    "address": re.compile(r"^0x[0-9a-fA-F]{40}$"),
    "uri": re.compile(r"^URI: (.+)$"),
    "version": re.compile(r"^Version: (.+)$"),
    "chain_id": re.compile(r"^Chain ID: (\d+)$"),
    "nonce": re.compile(r"^Nonce: (.+)$"),
    "issued_at": re.compile(r"^Issued At: (.+)$"),
    "expiration": re.compile(r"^Expiration Time: (.+)$"),
}


def parse_message(message: str) -> SiweFields | None:
    """Strict parse of the KAVACH SIWE subset; None on any deviation."""
    lines = message.split("\n")
    if len(lines) < 10:
        return None
    m = _FIELD_RE["domain"].match(lines[0])
    if not m:
        return None
    domain = m.group(1)
    address = lines[1]
    if not _FIELD_RE["address"].match(address):
        return None
    # lines[2] blank, lines[3] statement, lines[4] blank
    if lines[2] != "" or lines[4] != "":
        return None
    statement = lines[3]

    out: dict = {"domain": domain, "address": address, "statement": statement}
    for line in lines[5:]:
        matched = False
        for key, rex in _FIELD_RE.items():
            if key in ("domain", "address"):
                continue
            m = rex.match(line)
            if m:
                out[key] = m.group(1)
                matched = True
                break
        if not matched and line != "":
            return None
    for req in ("uri", "version", "chain_id", "nonce", "issued_at"):
        if req not in out:
            return None
    if out["version"] != "1":
        return None
    return SiweFields(
        domain=out["domain"],
        address=out["address"],
        statement=statement,
        uri=out["uri"],
        version=out["version"],
        chain_id=int(out["chain_id"]),
        nonce=out["nonce"],
        issued_at=out["issued_at"],
        expiration_time=out.get("expiration"),
    )


def recover_signer(message: str, signature: str) -> str:
    """EIP-191 personal_sign recovery."""
    signable = encode_defunct(text=message)
    return Account.recover_message(signable, signature=signature)


class VerificationError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def verify(
    message: str,
    signature: str,
    *,
    expected_domain: str,
    expected_chain_id: int,
    nonce_consume_fn=None,
    now: float | None = None,
) -> SiweFields:
    """Full verification; raises VerificationError with a reason code."""
    now = now if now is not None else time.time()
    fields = parse_message(message)
    if fields is None:
        raise VerificationError("malformed_message")

    if fields.domain != expected_domain:
        raise VerificationError("domain_mismatch")
    if fields.chain_id != expected_chain_id:
        raise VerificationError("chain_id_mismatch")

    # expiration (RFC 3339 subset — epoch seconds also accepted by our issuer)
    if fields.expiration_time:
        try:
            exp = float(fields.expiration_time)
        except ValueError:
            from datetime import datetime, timezone

            try:
                dt = datetime.fromisoformat(fields.expiration_time.replace("Z", "+00:00"))
                exp = dt.timestamp()
            except Exception:
                raise VerificationError("bad_expiration_format")
        if now > exp:
            raise VerificationError("message_expired")

    signer = recover_signer(message, signature)
    if signer.lower() != fields.address.lower():
        raise VerificationError("signature_mismatch")

    if nonce_consume_fn is not None:
        if not nonce_consume_fn(fields.nonce, fields.address):
            raise VerificationError("nonce_invalid_or_replayed")

    return fields
