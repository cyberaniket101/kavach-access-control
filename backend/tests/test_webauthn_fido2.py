"""Test suite for W3C WebAuthn Level 3 and FIDO2 physical token security."""
import base64
import hashlib
import json
import struct
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.authn.fido2 import Fido2Service, fido2_service


def test_fido2_registration_and_assertion_lifecycle():
    service = Fido2Service(rp_id="defense.kavach.local")
    user_id = "did:kavach:0x1234567890abcdef"

    # Step 1: Request registration options
    reg_opts = service.generate_registration_options(user_id)
    challenge_b64 = reg_opts["challenge"]
    assert len(challenge_b64) > 0

    # Step 2: Generate client keypair (simulating YubiKey hardware)
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    cred_id = "yubikey-cred-001"

    # Step 3: Build clientDataJSON and authenticatorData for registration
    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    rp_hash = hashlib.sha256("defense.kavach.local".encode("utf-8")).digest()
    flags = bytes([0x01 | 0x04])  # UP=1 (User Present), UV=1 (User Verified)
    sign_count = struct.pack(">I", 1)
    auth_data = rp_hash + flags + sign_count

    # Register credential
    cred = service.verify_registration(
        challenge_b64=challenge_b64,
        credential_id_b64=cred_id,
        client_data_json=client_data,
        auth_data=auth_data,
        public_key_pem=pub_pem,
    )
    assert cred.credential_id == cred_id
    assert cred.sign_count == 1

    # Step 4: Authentication assertion challenge
    assert_opts = service.generate_assertion_options(user_id)
    assert_challenge = assert_opts["challenge"]

    # Step 5: Simulate YubiKey signing assertion
    assert_client_data = json.dumps({
        "type": "webauthn.get",
        "challenge": assert_challenge,
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    assert_sign_count = struct.pack(">I", 2)  # Monotonic increase
    assert_auth_data = rp_hash + flags + assert_sign_count

    signed_payload = assert_auth_data + hashlib.sha256(assert_client_data).digest()
    signature = priv_key.sign(signed_payload, ec.ECDSA(hashes.SHA256()))

    # Verify assertion
    verified = service.verify_assertion(
        credential_id_b64=cred_id,
        challenge_b64=assert_challenge,
        client_data_json=assert_client_data,
        auth_data=assert_auth_data,
        signature=signature,
    )
    assert verified is True


def test_fido2_sign_count_clone_detection():
    """Verify that cloned tokens with rollback sign_count are rejected."""
    service = Fido2Service(rp_id="defense.kavach.local")
    user_id = "did:kavach:operator1"

    reg_opts = service.generate_registration_options(user_id)
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    cred_id = "cred-clone-test"
    rp_hash = hashlib.sha256("defense.kavach.local".encode("utf-8")).digest()
    flags = bytes([0x01 | 0x04])
    auth_data = rp_hash + flags + struct.pack(">I", 10)  # Initial sign_count = 10

    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": reg_opts["challenge"],
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    service.verify_registration(
        challenge_b64=reg_opts["challenge"],
        credential_id_b64=cred_id,
        client_data_json=client_data,
        auth_data=auth_data,
        public_key_pem=pub_pem,
    )

    # Cloned token attempts assertion with LOWER or EQUAL sign_count (rollback attack)
    assert_opts = service.generate_assertion_options(user_id)
    cloned_auth_data = rp_hash + flags + struct.pack(">I", 9)  # 9 <= 10 -> CLONE!

    assert_client_data = json.dumps({
        "type": "webauthn.get",
        "challenge": assert_opts["challenge"],
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    signed_payload = cloned_auth_data + hashlib.sha256(assert_client_data).digest()
    signature = priv_key.sign(signed_payload, ec.ECDSA(hashes.SHA256()))

    with pytest.raises(ValueError, match="FIDO2 clone detected"):
        service.verify_assertion(
            credential_id_b64=cred_id,
            challenge_b64=assert_opts["challenge"],
            client_data_json=assert_client_data,
            auth_data=cloned_auth_data,
            signature=signature,
        )


def test_fido2_user_present_flag_enforcement():
    """Verify that assertion without physical touch (UP=0) is rejected."""
    service = Fido2Service(rp_id="defense.kavach.local")
    user_id = "did:kavach:operator2"

    reg_opts = service.generate_registration_options(user_id)
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    cred_id = "cred-up-test"
    rp_hash = hashlib.sha256("defense.kavach.local".encode("utf-8")).digest()
    auth_data = rp_hash + bytes([0x01]) + struct.pack(">I", 1)

    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": reg_opts["challenge"],
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    service.verify_registration(
        challenge_b64=reg_opts["challenge"],
        credential_id_b64=cred_id,
        client_data_json=client_data,
        auth_data=auth_data,
        public_key_pem=pub_pem,
    )

    # Assertion without UP flag (0x00)
    assert_opts = service.generate_assertion_options(user_id)
    no_up_auth_data = rp_hash + bytes([0x00]) + struct.pack(">I", 2)

    assert_client_data = json.dumps({
        "type": "webauthn.get",
        "challenge": assert_opts["challenge"],
        "origin": "https://defense.kavach.local"
    }).encode("utf-8")

    signed_payload = no_up_auth_data + hashlib.sha256(assert_client_data).digest()
    signature = priv_key.sign(signed_payload, ec.ECDSA(hashes.SHA256()))

    with pytest.raises(ValueError, match="User presence"):
        service.verify_assertion(
            credential_id_b64=cred_id,
            challenge_b64=assert_opts["challenge"],
            client_data_json=assert_client_data,
            auth_data=no_up_auth_data,
            signature=signature,
        )
