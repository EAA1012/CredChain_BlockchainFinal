"""CredChain portal: issue, revoke and verify credentials."""

from time import time

import requests
from flask import Flask, jsonify, render_template, request

import crypto_utils as cu

app = Flask(__name__)


def form_value(name):
    return (request.form.get(name) or "").strip()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/issue")
def issue_page():
    return render_template("issue.html")


@app.route("/revoke")
def revoke_page():
    return render_template("revoke.html")


@app.route("/verify")
def verify_page():
    return render_template("verify.html")


@app.route("/view")
def view_page():
    return render_template("view.html")


@app.route("/wallet/new")
def new_wallet():
    private_key, public_key = cu.generate_keypair()
    return jsonify({"private_key": private_key, "public_key": public_key}), 200


def keys_from_form():
    private_key = form_value("issuer_private_key")
    if not private_key:
        raise ValueError("Issuer private key is required")
    public_key = cu.public_key_from_private(private_key)
    given_public = form_value("issuer_public_key")
    if given_public and given_public != public_key:
        raise ValueError("The public key does not match the private key")
    return private_key, public_key


@app.route("/generate/credential", methods=["POST"])
def generate_credential():
    required = ["issuer_name", "student_name", "student_id", "program", "degree", "graduation_date"]
    missing = [field for field in required if not form_value(field)]
    if missing:
        return jsonify({"message": "Missing: " + ", ".join(missing)}), 400
    try:
        private_key, public_key = keys_from_form()
    except ValueError as exc:
        return jsonify({"message": str(exc)}), 400

    document = cu.credential_document(*(form_value(field) for field in required))
    fingerprint = cu.credential_hash(document)
    record = {
        "type": "ISSUE",
        "credential_hash": fingerprint,
        "issuer_public_key": public_key,
        "degree": document["degree"],
        "issued_on": document["graduation_date"],
        "timestamp": time(),
    }
    record["signature"] = cu.sign_record(private_key, record)
    return jsonify({"credential": document, "credential_hash": fingerprint, "record": record}), 200


@app.route("/generate/revocation", methods=["POST"])
def generate_revocation():
    fingerprint = form_value("credential_hash").lower()
    reason = form_value("reason")
    if not fingerprint or not reason:
        return jsonify({"message": "Credential fingerprint and reason are required"}), 400
    try:
        private_key, public_key = keys_from_form()
    except ValueError as exc:
        return jsonify({"message": str(exc)}), 400
    record = {
        "type": "REVOKE",
        "credential_hash": fingerprint,
        "issuer_public_key": public_key,
        "reason": reason,
        "timestamp": time(),
    }
    record["signature"] = cu.sign_record(private_key, record)
    return jsonify({"record": record}), 200


@app.route("/verify/check", methods=["POST"])
def verify_check():
    # Re-hash the uploaded file, then ask the node about that fingerprint
    data = request.get_json(silent=True) or {}
    node_url = (data.get("node_url") or "http://127.0.0.1:5001").rstrip("/")
    fingerprint = (data.get("credential_hash") or "").strip().lower()
    document = data.get("credential")
    if document:
        if not isinstance(document, dict):
            return jsonify({"message": "The credential file must be a JSON object"}), 400
        fingerprint = cu.credential_hash(document)
    if not fingerprint:
        return jsonify({"message": "Provide a credential file or a fingerprint"}), 400
    try:
        response = requests.get("%s/verify/%s" % (node_url, fingerprint), timeout=10)
        result = response.json()
    except (requests.RequestException, ValueError):
        return jsonify({"message": "Could not reach the node at " + node_url}), 502
    result["credential_hash"] = fingerprint
    return jsonify(result), 200


if __name__ == "__main__":
    from argparse import ArgumentParser

    parser = ArgumentParser()
    parser.add_argument("-p", "--port", default=8000, type=int, help="port to listen on")
    args = parser.parse_args()
    app.run(host="127.0.0.1", port=args.port, debug=True)
