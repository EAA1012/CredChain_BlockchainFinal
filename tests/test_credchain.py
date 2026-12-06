"""
Automated tests for CredChain.

Run from the CredChain folder:
    python -m unittest discover -s tests -v
"""

import copy
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "blockchain_client"))
sys.path.insert(0, os.path.join(ROOT, "blockchain"))

import blockchain as node_module  # noqa: E402
import blockchain_client as client_module  # noqa: E402
import crypto_utils as cu  # noqa: E402
from blockchain import Blockchain, create_app  # noqa: E402

TEST_DIFFICULTY = 3


def make_issue_record(private_key, public_key, degree="BIT", date="2026-06-10", student="Jane Doe"):
    doc = cu.credential_document("Ontario Tech University", student, "100123456",
                                 "Networking and IT Security", degree, date)
    record = {
        "type": "ISSUE",
        "credential_hash": cu.credential_hash(doc),
        "issuer_public_key": public_key,
        "degree": degree,
        "issued_on": date,
        "timestamp": 1.0,
    }
    record["signature"] = cu.sign_record(private_key, record)
    return doc, record


def make_revoke_record(private_key, public_key, fingerprint, reason="Issued in error"):
    record = {"type": "REVOKE", "credential_hash": fingerprint, "issuer_public_key": public_key,
              "reason": reason, "timestamp": 2.0}
    record["signature"] = cu.sign_record(private_key, record)
    return record


class CredChainTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # RSA-2048 key generation is slow, so create the keys once for all tests.
        cls.authority_priv, cls.authority_pub = cu.generate_keypair()
        cls.uni_priv, cls.uni_pub = cu.generate_keypair()
        cls.other_priv, cls.other_pub = cu.generate_keypair()

    def new_chain(self, register=True):
        bc = Blockchain(self.authority_priv, self.authority_pub, difficulty=TEST_DIFFICULTY)
        if register:
            ok, msg = bc.register_issuer("Ontario Tech University", self.uni_pub)
            self.assertTrue(ok, msg)
            bc.mine()
        return bc


class TestHashingAndSignatures(CredChainTestBase):
    def test_sha256_matches_known_test_vector(self):
        self.assertEqual(
            cu.sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_signature_verifies_and_detects_tampering(self):
        record = {"type": "ISSUE", "credential_hash": "ab" * 32, "degree": "BIT"}
        record["signature"] = cu.sign_record(self.uni_priv, record)
        self.assertTrue(cu.verify_record(self.uni_pub, record))
        tampered = dict(record, degree="PhD")
        self.assertFalse(cu.verify_record(self.uni_pub, tampered))
        self.assertFalse(cu.verify_record(self.other_pub, record), "wrong public key must fail")

    def test_fingerprint_changes_when_credential_is_edited(self):
        doc, _ = make_issue_record(self.uni_priv, self.uni_pub)
        original = cu.credential_hash(doc)
        self.assertEqual(original, cu.credential_hash(dict(doc)))
        self.assertNotEqual(original, cu.credential_hash(dict(doc, degree="Master of Science")))
        # A label added to the downloaded file must not change the fingerprint.
        self.assertEqual(original, cu.credential_hash(dict(doc, credential_hash=original)))

    def test_same_details_get_different_fingerprints(self):
        # The random credential_id salts the fingerprint so it can't be guessed from public details.
        a, _ = make_issue_record(self.uni_priv, self.uni_pub)
        b, _ = make_issue_record(self.uni_priv, self.uni_pub)
        self.assertNotEqual(cu.credential_hash(a), cu.credential_hash(b))


class TestIssuerRegistry(CredChainTestBase):
    def test_unregistered_issuer_is_rejected(self):
        bc = self.new_chain(register=False)
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        ok, msg = bc.submit_record(record)
        self.assertFalse(ok)
        self.assertIn("registry", msg)

    def test_registration_must_be_signed_by_the_authority(self):
        bc = self.new_chain(register=False)
        fake = {"type": "REGISTER_ISSUER", "issuer_name": "Diploma Mill U",
                "issuer_public_key": self.other_pub, "timestamp": 1.0}
        fake["signature"] = cu.sign_record(self.other_priv, fake)  # not the authority key
        ok, msg = bc.submit_record(fake)
        self.assertFalse(ok)
        self.assertIn("Accreditation Authority", msg)

    def test_registered_issuer_can_issue(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        ok, msg = bc.submit_record(record)
        self.assertTrue(ok, msg)


class TestMiningAndVerification(CredChainTestBase):
    def test_issue_mine_and_verify(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        bc.submit_record(record)
        self.assertEqual(bc.verify_credential(record["credential_hash"])["status"], "PENDING")
        block = bc.mine()
        result = bc.verify_credential(record["credential_hash"])
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["issuer_name"], "Ontario Tech University")
        self.assertEqual(result["block_number"], block["block_number"])

    def test_mined_block_satisfies_proof_of_work_and_links_to_previous(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        bc.submit_record(record)
        block = bc.mine()
        proof = cu.sha256_hex(Blockchain.proof_input(block["records"], block["previous_hash"], block["nonce"]))
        self.assertTrue(proof.startswith("0" * TEST_DIFFICULTY))
        self.assertEqual(block["previous_hash"], Blockchain.hash(bc.chain[-2]))

    def test_unknown_credential_is_not_found(self):
        bc = self.new_chain()
        self.assertEqual(bc.verify_credential("00" * 32)["status"], "NOT_FOUND")

    def test_duplicate_credential_is_rejected(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        self.assertTrue(bc.submit_record(record)[0])
        ok, msg = bc.submit_record(copy.deepcopy(record))
        self.assertFalse(ok)
        self.assertIn("already been issued", msg)

    def test_forged_signature_is_rejected(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        record["degree"] = "Doctor of Medicine"  # changed after signing
        ok, msg = bc.submit_record(record)
        self.assertFalse(ok)
        self.assertIn("signature", msg)


class TestRevocation(CredChainTestBase):
    def test_issuer_can_revoke(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        bc.submit_record(record)
        bc.mine()
        ok, msg = bc.submit_record(make_revoke_record(self.uni_priv, self.uni_pub, record["credential_hash"]))
        self.assertTrue(ok, msg)
        bc.mine()
        result = bc.verify_credential(record["credential_hash"])
        self.assertEqual(result["status"], "REVOKED")
        self.assertEqual(result["revocation_reason"], "Issued in error")

    def test_other_institution_cannot_revoke(self):
        bc = self.new_chain()
        ok, _ = bc.register_issuer("Another College", self.other_pub)
        self.assertTrue(ok)
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        bc.submit_record(record)
        bc.mine()
        ok, msg = bc.submit_record(make_revoke_record(self.other_priv, self.other_pub, record["credential_hash"]))
        self.assertFalse(ok)
        self.assertIn("Only the institution", msg)


class TestChainIntegrityAndConsensus(CredChainTestBase):
    def build_chain_with_credential(self):
        bc = self.new_chain()
        _, record = make_issue_record(self.uni_priv, self.uni_pub)
        bc.submit_record(record)
        bc.mine()
        return bc

    def test_untouched_chain_is_valid(self):
        bc = self.build_chain_with_credential()
        self.assertTrue(bc.valid_chain(bc.chain))

    def test_editing_a_mined_record_is_detected(self):
        bc = self.build_chain_with_credential()
        tampered = copy.deepcopy(bc.chain)
        tampered[2]["records"][0]["degree"] = "PhD"
        self.assertFalse(bc.valid_chain(tampered))

    def test_breaking_the_hash_link_is_detected(self):
        bc = self.build_chain_with_credential()
        tampered = copy.deepcopy(bc.chain)
        tampered[1]["timestamp"] = 12345  # changes block 2's hash, so block 3's previous_hash no longer matches
        self.assertFalse(bc.valid_chain(tampered))

    def test_consensus_adopts_longer_valid_chain(self):
        node_a = self.build_chain_with_credential()
        node_b = Blockchain(self.authority_priv, self.authority_pub, difficulty=TEST_DIFFICULTY)
        node_b.chain = copy.deepcopy(node_a.chain)
        _, record = make_issue_record(self.uni_priv, self.uni_pub, student="John Roe")
        node_b.submit_record(record)
        node_b.mine()

        node_a.register_node("http://127.0.0.1:5002")
        fake_response = mock.Mock(status_code=200)
        fake_response.json.return_value = {"chain": node_b.chain, "length": len(node_b.chain)}
        with mock.patch.object(node_module.requests, "get", return_value=fake_response):
            self.assertTrue(node_a.resolve_conflicts())
        self.assertEqual(len(node_a.chain), len(node_b.chain))
        self.assertEqual(node_a.verify_credential(record["credential_hash"])["status"], "VALID")

    def test_consensus_rejects_longer_invalid_chain(self):
        node_a = self.build_chain_with_credential()
        forged = copy.deepcopy(node_a.chain)
        forged.append(dict(forged[-1], block_number=len(forged) + 1, nonce=0))  # no valid proof of work
        node_a.register_node("http://127.0.0.1:5002")
        fake_response = mock.Mock(status_code=200)
        fake_response.json.return_value = {"chain": forged, "length": len(forged)}
        with mock.patch.object(node_module.requests, "get", return_value=fake_response):
            self.assertFalse(node_a.resolve_conflicts())


class TestWebInterfaces(CredChainTestBase):
    def setUp(self):
        self.bc = self.new_chain()
        self.node = create_app(self.bc).test_client()
        self.client = client_module.app.test_client()

    def issue_form(self, **overrides):
        form = {"issuer_name": "Ontario Tech University", "student_name": "Jane Doe",
                "student_id": "100123456", "program": "Networking and IT Security",
                "degree": "Bachelor of Information Technology", "graduation_date": "2026-06-10",
                "issuer_public_key": self.uni_pub, "issuer_private_key": self.uni_priv}
        form.update(overrides)
        return form

    def test_end_to_end_issue_mine_verify_over_http(self):
        signed = self.client.post("/generate/credential", data=self.issue_form())
        self.assertEqual(signed.status_code, 200)
        data = signed.get_json()
        self.assertTrue(cu.verify_record(self.uni_pub, data["record"]))

        submitted = self.node.post("/records/new", json=data["record"])
        self.assertEqual(submitted.status_code, 201)
        self.assertEqual(self.node.get("/mine").status_code, 200)

        result = self.node.get("/verify/" + data["credential_hash"]).get_json()
        self.assertEqual(result["status"], "VALID")

    def test_client_rejects_mismatched_key_pair(self):
        response = self.client.post("/generate/credential", data=self.issue_form(issuer_public_key=self.other_pub))
        self.assertEqual(response.status_code, 400)

    def test_node_rejects_unsigned_record(self):
        response = self.node.post("/records/new", json={"type": "ISSUE", "credential_hash": "ab" * 32})
        self.assertEqual(response.status_code, 406)

    def test_pages_render(self):
        for path in ("/", "/configure"):
            self.assertEqual(self.node.get(path).status_code, 200, path)
        for path in ("/", "/issue", "/revoke", "/verify", "/view"):
            self.assertEqual(self.client.get(path).status_code, 200, path)


if __name__ == "__main__":
    unittest.main()
