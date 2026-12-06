"""SHA-256 hashing and RSA-2048 signature helpers shared by the node and the client."""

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
    # Only the fingerprint goes on-chain; the random credential_id acts as a salt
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
    # Hash only the defined fields, so extra keys in a downloaded file are ignored
    core = {field: document.get(field, "") for field in CREDENTIAL_FIELDS}
    return sha256_hex(canonical_json(core))
