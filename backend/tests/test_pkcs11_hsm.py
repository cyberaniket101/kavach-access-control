"""Test suite for PKCS#11 Hardware Security Module and YubiKey PIV Key Management."""
import hashlib
import pytest
from app.chain.pkcs11 import PKCS11HardwareEngine


def test_pkcs11_pin_authentication():
    hsm = PKCS11HardwareEngine(pin="998877")
    
    # Wrong PIN fails
    with pytest.raises(ValueError, match="CKR_PIN_INCORRECT"):
        hsm.login(slot_id=0, pin="000000")

    # Correct PIN succeeds
    assert hsm.login(slot_id=0, pin="998877") is True


def test_pkcs11_non_extractable_invariant():
    """Verify that hardware keys cannot be exported (CKA_EXTRACTABLE=False)."""
    hsm = PKCS11HardwareEngine(pin="123456")
    hsm.login(slot_id=0, pin="123456")

    key_desc = hsm.generate_hardware_key(
        slot_id=0,
        key_id="custodian-piv-key-01",
        key_label="KAVACH Custodian Key",
        tier="custodian"
    )
    assert key_desc.extractable is False

    # Attempting to export private key must fail
    with pytest.raises(PermissionError, match="CKA_EXTRACTABLE=FALSE"):
        hsm.export_private_key("custodian-piv-key-01")


def test_pkcs11_hardware_signing_and_verification():
    """Verify that signing occurs inside the HSM and verifies with public key."""
    hsm = PKCS11HardwareEngine(pin="123456")
    hsm.login(slot_id=0, pin="123456")

    key_id = "recovery-hardware-key-01"
    hsm.generate_hardware_key(
        slot_id=0,
        key_id=key_id,
        key_label="MWS Recovery Key",
        tier="recovery"
    )

    # Compute digest of defense asset authorization
    msg = b"AUTHORIZE:MWS_RECOVERY_NONCE_42:SLOT_0"
    digest = hashlib.sha256(msg).digest()

    # Hardware signs digest
    sig = hsm.sign_digest(slot_id=0, key_id=key_id, digest=digest)
    assert len(sig) > 0

    # Verify signature
    valid = hsm.verify_hardware_signature(key_id=key_id, digest=digest, signature=sig)
    assert valid is True

    # Tampered digest fails verification
    tampered_digest = hashlib.sha256(b"AUTHORIZE:TAMPERED_OPERATION").digest()
    assert hsm.verify_hardware_signature(key_id=key_id, digest=tampered_digest, signature=sig) is False


def test_pkcs11_attestation_verification():
    """Verify that hardware token attestation returns verified status and genuine serial."""
    hsm = PKCS11HardwareEngine(pin="123456")
    hsm.login(slot_id=0, pin="123456")
    hsm.generate_hardware_key(slot_id=0, key_id="key-attest", key_label="Test Key")

    attestation = hsm.verify_attestation("key-attest")
    assert attestation["attestation_status"] == "VERIFIED_GENUINE_HARDWARE"
    assert attestation["non_extractable"] is True
    assert "YubiKey" in attestation["token_model"]
    assert attestation["fips_certified"] is True
