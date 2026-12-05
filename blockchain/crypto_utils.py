"""
Hashing and digital-signature helpers shared by the CredChain node and client.

* SHA-256 for credential fingerprints, block hashes and proof of work.
* RSA-2048 key pairs (hex-encoded DER, like the class wallet code).
* RSA PKCS#1 v1.5 signatures over SHA-256. The class code signed with SHA-1
  (Crypto.Hash.SHA), which is no longer considered secure; this upgrades it.
* Records are signed over a canonical JSON form (sorted keys, no spaces) so the
  signer and the verifier always hash exactly the same bytes.
"""

import binascii
import hashlib
import json
import uuid

import Crypto.Random
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

KEY_SIZE_BITS = 2048


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def generate_keypair():
    private_key = RSA.generate(KEY_SIZE_BITS, Crypto.Random.new().read)
    public_key = private_key.publickey()
    return (
        binascii.hexlify(private_key.export_key(format="DER")).decode("ascii"),
        binascii.hexlify(public_key.export_key(format="DER")).decode("ascii"),
    )


def import_key(hex_key):
    try:
        return RSA.import_key(binascii.unhexlify(hex_key.strip()))
    except (ValueError, IndexError, TypeError, binascii.Error) as exc:
        raise ValueError("Invalid RSA key") from exc


def public_key_from_private(private_hex):
    key = import_key(private_hex)
    return binascii.hexlify(key.publickey().export_key(format="DER")).decode("ascii")


def signing_payload(record):
    """Everything in the record except the signature itself."""
    return canonical_json({k: v for k, v in record.items() if k != "signature"})


def sign_record(private_hex, record):
    key = import_key(private_hex)
    digest = SHA256.new(signing_payload(record).encode("utf-8"))
    return binascii.hexlify(pkcs1_15.new(key).sign(digest)).decode("ascii")


def verify_record(public_hex, record):
    try:
        key = import_key(public_hex)
        signature = binascii.unhexlify(record["signature"])
        digest = SHA256.new(signing_payload(record).encode("utf-8"))
        pkcs1_15.new(key).verify(digest, signature)
        return True
    except (ValueError, TypeError, KeyError, binascii.Error):
        return False


CREDENTIAL_FIELDS = ("credential_id", "issuer_name", "student_name", "student_id",
                     "program", "degree", "graduation_date")


def credential_document(issuer_name, student_name, student_id, program, degree, graduation_date,
                        credential_id=None):
    """The graduate's copy of the credential. Only its SHA-256 fingerprint goes on-chain.
    The random credential_id acts as a salt, so nobody can guess a fingerprint from a
    student's name and program and look them up on the public chain."""
    return {
        "credential_id": credential_id or uuid.uuid4().hex,
        "issuer_name": issuer_name.strip(),
        "student_name": student_name.strip(),
        "student_id": student_id.strip(),
        "program": program.strip(),
        "degree": degree.strip(),
        "graduation_date": graduation_date.strip(),
    }


def credential_hash(document):
    # Normalise to the defined fields so extra keys (e.g. a "credential_hash" label in
    # a downloaded file) don't change the fingerprint.
    core = {field: document.get(field, "") for field in CREDENTIAL_FIELDS}
    return sha256_hex(canonical_json(core))
