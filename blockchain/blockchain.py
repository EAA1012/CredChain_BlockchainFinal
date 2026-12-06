"""CredChain node: a permissioned blockchain for academic credentials."""

import json
import os
from time import time
from urllib.parse import urlparse
from uuid import uuid4

import requests
from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

import crypto_utils as cu

MINING_DIFFICULTY = 4  # leading zero hex digits needed in the proof hash
GENESIS_PREVIOUS_HASH = "0" * 64
AUTHORITY_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authority_key.json")

RECORD_TYPES = ("REGISTER_ISSUER", "ISSUE", "REVOKE")


class Blockchain:
    def __init__(self, authority_private_key=None, authority_public_key=None, difficulty=MINING_DIFFICULTY):
        self.chain = []
        self.pending_records = []
        self.nodes = set()
        self.node_id = uuid4().hex
        self.difficulty = difficulty
        self.authority_private_key = authority_private_key
        self.authority_public_key = authority_public_key
        self.chain.append(self.genesis_block())

    @staticmethod
    def genesis_block():
        # Identical on every node
        return {
            "block_number": 1,
            "timestamp": 0,
            "records": [],
            "nonce": 0,
            "previous_hash": GENESIS_PREVIOUS_HASH,
            "miner": "genesis",
        }

    @staticmethod
    def hash(block):
        return cu.sha256_hex(cu.canonical_json(block))

    def last_block(self):
        return self.chain[-1]

    @staticmethod
    def proof_input(records, previous_hash, nonce):
        return cu.canonical_json(records) + previous_hash + str(nonce)

    @staticmethod
    def valid_proof(records, previous_hash, nonce, difficulty=MINING_DIFFICULTY):
        guess_hash = cu.sha256_hex(Blockchain.proof_input(records, previous_hash, nonce))
        return guess_hash[:difficulty] == "0" * difficulty

    def proof_of_work(self, records, previous_hash):
        nonce = 0
        while not self.valid_proof(records, previous_hash, nonce, self.difficulty):
            nonce += 1
        return nonce

    def mine(self):
        if not self.pending_records:
            return None
        records = list(self.pending_records)
        previous_hash = self.hash(self.last_block())
        nonce = self.proof_of_work(records, previous_hash)
        block = {
            "block_number": len(self.chain) + 1,
            "timestamp": time(),
            "records": records,
            "nonce": nonce,
            "previous_hash": previous_hash,
            "miner": self.node_id,
        }
        self.chain.append(block)
        self.pending_records = []
        return block

    @staticmethod
    def empty_state():
        # issuers: public key -> name; credentials: hash -> info
        return {"issuers": {}, "credentials": {}}

    def check_record(self, record, state):
        if not isinstance(record, dict):
            return "Record must be a JSON object"
        rtype = record.get("type")
        if rtype not in RECORD_TYPES:
            return "Unknown record type"
        if not record.get("signature"):
            return "Missing signature"

        if rtype == "REGISTER_ISSUER":
            for field in ("issuer_name", "issuer_public_key"):
                if not record.get(field):
                    return "Missing " + field
            if not self.authority_public_key:
                return "This node has no Accreditation Authority key configured"
            if not cu.verify_record(self.authority_public_key, record):
                return "Invalid Accreditation Authority signature"
            if record["issuer_public_key"] in state["issuers"]:
                return "Issuer is already registered"
            return None

        if rtype == "ISSUE":
            for field in ("credential_hash", "issuer_public_key", "degree", "issued_on"):
                if not record.get(field):
                    return "Missing " + field
            if record["issuer_public_key"] not in state["issuers"]:
                return "Issuer is not on the registry of accredited institutions"
            if not cu.verify_record(record["issuer_public_key"], record):
                return "Invalid issuer signature"
            if record["credential_hash"] in state["credentials"]:
                return "This credential has already been issued"
            return None

        # REVOKE
        for field in ("credential_hash", "issuer_public_key", "reason"):
            if not record.get(field):
                return "Missing " + field
        cred = state["credentials"].get(record["credential_hash"])
        if cred is None:
            return "Credential not found"
        if cred["issuer_public_key"] != record["issuer_public_key"]:
            return "Only the institution that issued a credential can revoke it"
        if cred["revoked"]:
            return "Credential is already revoked"
        if not cu.verify_record(record["issuer_public_key"], record):
            return "Invalid issuer signature"
        return None

    @staticmethod
    def apply_record(record, state, block_number=None):
        rtype = record["type"]
        if rtype == "REGISTER_ISSUER":
            state["issuers"][record["issuer_public_key"]] = record["issuer_name"]
        elif rtype == "ISSUE":
            state["credentials"][record["credential_hash"]] = {
                "issuer_public_key": record["issuer_public_key"],
                "issuer_name": state["issuers"].get(record["issuer_public_key"], "Unknown"),
                "degree": record["degree"],
                "issued_on": record["issued_on"],
                "block_number": block_number,
                "revoked": False,
                "revocation_reason": None,
                "revoked_in_block": None,
            }
        elif rtype == "REVOKE":
            cred = state["credentials"][record["credential_hash"]]
            cred["revoked"] = True
            cred["revocation_reason"] = record["reason"]
            cred["revoked_in_block"] = block_number

    def replay(self, chain, extra_records=None):
        state = self.empty_state()
        for block in chain[1:]:
            for record in block["records"]:
                error = self.check_record(record, state)
                if error:
                    return state, "Block %s: %s" % (block["block_number"], error)
                self.apply_record(record, state, block["block_number"])
        for record in extra_records or []:
            error = self.check_record(record, state)
            if error:
                return state, "Pending record: " + error
            self.apply_record(record, state, None)
        return state, None

    def current_state(self, include_pending=True):
        state, _ = self.replay(self.chain, self.pending_records if include_pending else None)
        return state

    def submit_record(self, record):
        state = self.current_state(include_pending=True)
        error = self.check_record(record, state)
        if error:
            return False, error
        self.pending_records.append(record)
        return True, "Record will be added to block %d" % (len(self.chain) + 1)

    def register_issuer(self, issuer_name, issuer_public_key):
        if not self.authority_private_key:
            return False, "This node does not hold the Accreditation Authority key"
        record = {
            "type": "REGISTER_ISSUER",
            "issuer_name": issuer_name.strip(),
            "issuer_public_key": issuer_public_key.strip(),
            "timestamp": time(),
        }
        record["signature"] = cu.sign_record(self.authority_private_key, record)
        return self.submit_record(record)

    def verify_credential(self, credential_hash):
        for record in self.pending_records:
            if record.get("type") == "ISSUE" and record.get("credential_hash") == credential_hash:
                return {"status": "PENDING", "message": "Issued but not yet mined into a block."}
        state = self.current_state(include_pending=False)
        cred = state["credentials"].get(credential_hash)
        if cred is None:
            return {"status": "NOT_FOUND",
                    "message": "No credential with this fingerprint exists on the chain. "
                               "It may be forged or altered."}
        result = dict(cred)
        if cred["revoked"]:
            result["status"] = "REVOKED"
            result["message"] = "This credential was revoked by its issuer."
        else:
            result["status"] = "VALID"
            result["message"] = "Authentic credential issued by a registered institution."
        return result

    def valid_chain(self, chain):
        if not chain or chain[0] != self.genesis_block():
            return False
        for i in range(1, len(chain)):
            block, previous = chain[i], chain[i - 1]
            if block["previous_hash"] != self.hash(previous):
                return False
            if block["block_number"] != i + 1:
                return False
            if not self.valid_proof(block["records"], block["previous_hash"], block["nonce"], self.difficulty):
                return False
        _, error = self.replay(chain)
        return error is None

    def register_node(self, node_url):
        parsed = urlparse(node_url if "//" in node_url else "http://" + node_url)
        if not parsed.netloc:
            raise ValueError("Invalid URL")
        self.nodes.add(parsed.netloc)

    def resolve_conflicts(self):
        # Consensus: adopt the longest valid chain from peers
        new_chain = None
        max_length = len(self.chain)
        for node in self.nodes:
            try:
                response = requests.get("http://%s/chain" % node, timeout=5)
            except requests.RequestException:
                continue
            if response.status_code == 200:
                data = response.json()
                if data["length"] > max_length and self.valid_chain(data["chain"]):
                    max_length = data["length"]
                    new_chain = data["chain"]
        if new_chain:
            self.chain = new_chain
            kept, state = [], self.current_state(include_pending=False)
            for record in self.pending_records:
                if self.check_record(record, state) is None:
                    self.apply_record(record, state)
                    kept.append(record)
            self.pending_records = kept
            return True
        return False


def load_or_create_authority_key(path=AUTHORITY_KEY_FILE):
    # Demo only: a real accreditation body would keep this key in secure hardware
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)
        return data["private_key"], data["public_key"]
    private_key, public_key = cu.generate_keypair()
    with open(path, "w") as f:
        json.dump({"private_key": private_key, "public_key": public_key}, f, indent=2)
    return private_key, public_key


def create_app(blockchain):
    app = Flask(__name__)
    CORS(app)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/configure")
    def configure():
        return render_template("configure.html")

    @app.route("/chain", methods=["GET"])
    def get_chain():
        return jsonify({"chain": blockchain.chain, "length": len(blockchain.chain)}), 200

    @app.route("/records/pending", methods=["GET"])
    def get_pending():
        return jsonify({"records": blockchain.pending_records}), 200

    @app.route("/records/new", methods=["POST"])
    def new_record():
        record = request.get_json(silent=True)
        if record is None:
            return jsonify({"message": "Send the signed record as JSON"}), 400
        ok, message = blockchain.submit_record(record)
        return jsonify({"message": message}), (201 if ok else 406)

    @app.route("/mine", methods=["GET"])
    def mine():
        block = blockchain.mine()
        if block is None:
            return jsonify({"message": "No pending records to mine"}), 400
        return jsonify({
            "message": "New block created",
            "block_number": block["block_number"],
            "records": block["records"],
            "nonce": block["nonce"],
            "previous_hash": block["previous_hash"],
            "block_hash": blockchain.hash(block),
        }), 200

    @app.route("/issuers", methods=["GET"])
    def get_issuers():
        confirmed = blockchain.current_state(include_pending=False)["issuers"]
        with_pending = blockchain.current_state(include_pending=True)["issuers"]
        issuers = [{"name": name, "public_key": key, "confirmed": key in confirmed}
                   for key, name in with_pending.items()]
        return jsonify({"issuers": issuers, "authority_public_key": blockchain.authority_public_key}), 200

    @app.route("/issuers/register", methods=["POST"])
    def register_issuer():
        values = request.get_json(silent=True) or request.form
        name = (values.get("issuer_name") or "").strip()
        key = (values.get("issuer_public_key") or "").strip()
        if not name or not key:
            return jsonify({"message": "Issuer name and public key are required"}), 400
        try:
            cu.import_key(key)
        except ValueError:
            return jsonify({"message": "That is not a valid RSA public key"}), 400
        ok, message = blockchain.register_issuer(name, key)
        return jsonify({"message": message}), (201 if ok else 406)

    @app.route("/verify/<credential_hash>", methods=["GET"])
    def verify(credential_hash):
        return jsonify(blockchain.verify_credential(credential_hash.strip().lower())), 200

    @app.route("/nodes/register", methods=["POST"])
    def register_nodes():
        values = request.get_json(silent=True) or request.form
        nodes = (values.get("nodes") or "").replace(" ", "").split(",")
        nodes = [n for n in nodes if n]
        if not nodes:
            return jsonify({"message": "Please supply a list of nodes"}), 400
        try:
            for node in nodes:
                blockchain.register_node(node)
        except ValueError:
            return jsonify({"message": "Invalid node URL"}), 400
        return jsonify({"message": "Nodes have been added", "total_nodes": sorted(blockchain.nodes)}), 201

    @app.route("/nodes/get", methods=["GET"])
    def get_nodes():
        return jsonify({"nodes": sorted(blockchain.nodes)}), 200

    @app.route("/nodes/resolve", methods=["GET"])
    def consensus():
        replaced = blockchain.resolve_conflicts()
        message = "Our chain was replaced by a longer valid chain" if replaced else "Our chain is authoritative"
        return jsonify({"message": message, "chain": blockchain.chain}), 200

    return app


if __name__ == "__main__":
    from argparse import ArgumentParser

    parser = ArgumentParser()
    parser.add_argument("-p", "--port", default=5001, type=int, help="port to listen on")
    args = parser.parse_args()

    authority_private, authority_public = load_or_create_authority_key()
    node = Blockchain(authority_private, authority_public)
    create_app(node).run(host="127.0.0.1", port=args.port, debug=True)
