# CredChain

**Check whether a university degree is real in seconds, using a blockchain.**

CredChain lets universities publish the degrees they award on a blockchain, a shared record that nobody can secretly change. Employers, other schools or immigration officers can then upload a graduate's credential file and instantly see one of three answers:

- ✅ **Valid**: a real, registered university issued this credential.
- ❌ **Not found**: no university issued this file. It's fake, or someone edited it.
- ⚠️ **Revoked**: the university issued it, but later cancelled it.

Built by Eric Ali for the Fall 2026 Blockchain Technology final project at Ontario Tech University.

---

## How it works

There are two apps that work together:

- **The Node** (`blockchain` folder) is the blockchain itself. It stores the records, mines new blocks and checks that every record is genuine.
- **The Portal** (`blockchain_client` folder) is the website people use. Universities issue and cancel credentials here, and employers verify them.

A credential goes through five steps:

1. **Register.** An accreditation body (like a ministry of education) adds a university to the list of trusted issuers.
2. **Issue.** When a student graduates, the university creates their credential and signs it with its secret key. The graduate gets the credential as a file.
3. **Mine.** The node checks the signature and adds the record to a new block on the chain.
4. **Verify.** Anyone with the graduate's file uploads it to the portal and gets an answer in seconds.
5. **Revoke (if needed).** If a credential was issued by mistake, the university that issued it can cancel it. Nobody else can.

**Student privacy:** names and student numbers never go on the blockchain. Only a "fingerprint" of the file is stored. The fingerprint is a short code that changes completely if even one letter of the file changes.

---

## What you need

- **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/))
- A web browser

## Install

Open a terminal (PowerShell on Windows) in the `CredChain` folder and run:

```powershell
python -m pip install -r requirements.txt
```

This installs the four libraries CredChain uses: Flask, Flask-CORS, PyCryptodome and Requests.

## Start the apps

You need **two terminals** open at the same time.

**Terminal 1: start the Node**
```powershell
cd blockchain
python blockchain.py
```

**Terminal 2: start the Portal**
```powershell
cd blockchain_client
python blockchain_client.py
```

Then open these two pages in your browser:

| App | Address |
| --- | --- |
| Node | http://127.0.0.1:5001 |
| Portal | http://127.0.0.1:8000 |

To stop either app, click its terminal and press **Ctrl + C**.

> **Note:** the blockchain is kept in memory, so it starts fresh every time you restart the Node.

---

## Try it out

1. **Make the university's keys.** In the Portal, open **Issuer Keys** and click **Generate new key pair**. Click **Copy** next to the public key.
2. **Register the university.** In the Node, open **Issuers & Nodes**, type a university name, paste the public key and click **Register issuer**.
3. **Mine it.** Go to **Mine & Chain** in the Node and click **Mine block**.
4. **Issue a credential.** In the Portal, open **Issue** and fill in a student's details. Click **Generate signed credential**, then **Confirm credential**, then **Download credential file**.
5. **Mine again.** Click **Mine block** in the Node to add the credential to the chain.
6. **Verify it.** In the Portal, open **Verify** and upload the file you downloaded. You should see **Valid**.
7. **Try to fake it.** In the text box, change one word (for example, "Bachelor" to "Master") and click **Verify** again. You should see **Not found**.
8. **Revoke it.** Open **Revoke**, paste the credential's fingerprint (`credential_hash` in the file) and give a reason. Mine a block, then verify the original file again. You should see **Revoked**.

**Bonus, multiple nodes:** start a second node with `python blockchain.py -p 5002`. On its **Issuers & Nodes** page, add `http://127.0.0.1:5001` as a peer, then click **Resolve conflicts** on its main page. It copies the longer, valid chain from the first node. This is how nodes agree on one history (consensus).

---

## Run the tests

From the `CredChain` folder:

```powershell
python -m unittest discover -s tests -v
```

All 23 tests should pass. They check that:

- fingerprints and signatures work, and that any change to signed data is caught
- only registered universities can issue credentials, and fake registrations are rejected
- mining produces valid blocks that are linked together
- duplicate or forged credentials are rejected
- only the university that issued a credential can revoke it
- editing a block that is already on the chain is detected
- nodes accept a longer chain only if it is valid
- both apps' web pages and APIs work

---

## What's in the folder

```
CredChain/
├── blockchain/                 The Node
│   ├── blockchain.py           The blockchain: blocks, mining, rules, consensus
│   ├── crypto_utils.py         Fingerprints (SHA-256) and digital signatures (RSA)
│   ├── templates/              The Node's web pages
│   └── static/                 Styles
├── blockchain_client/          The Portal
│   ├── blockchain_client.py    Creates keys, signs credentials, verifies files
│   ├── crypto_utils.py         Same helper file as the Node's
│   ├── templates/              The Portal's web pages
│   └── static/                 Styles
├── tests/
│   └── test_credchain.py       23 automated tests
└── requirements.txt            Libraries to install
```

---

## How it stays secure

| Feature | What it does |
| --- | --- |
| **SHA-256 fingerprints** | Every credential file and every block gets a unique code. Changing one character changes the code, so tampering is obvious. |
| **Digital signatures (RSA-2048)** | Each university signs its credentials with a secret key. Anyone can check the signature with the university's public key, but nobody can fake it. |
| **Trusted issuer list** | The node only accepts credentials from universities that the accreditation body has registered. |
| **Proof of work** | Each new block requires a puzzle to be solved (its hash must start with `0000`), which makes rewriting history very costly. |
| **Full chain checks** | Before a node accepts a chain from another node, it re-checks every block, every signature and every rule. |
| **Random credential ID** | Each file includes a random ID, so nobody can guess a student's fingerprint from their name. |
| **Private keys stay private** | Credentials are signed inside the Portal. Secret keys are never sent to the Node. |

Compared with the code from class, CredChain upgrades signatures from SHA-1 with 1024-bit keys to **SHA-256 with 2048-bit keys**.

---

## For developers: Node API

| Method | Address | What it does |
| --- | --- | --- |
| GET | `/chain` | Returns the whole chain |
| GET | `/records/pending` | Records waiting to be mined |
| POST | `/records/new` | Submit a signed record (JSON) |
| GET | `/mine` | Mine pending records into a new block |
| GET | `/issuers` | List registered universities |
| POST | `/issuers/register` | Register a university |
| GET | `/verify/<fingerprint>` | Returns VALID, REVOKED, PENDING or NOT_FOUND |
| POST | `/nodes/register` | Add other nodes |
| GET | `/nodes/resolve` | Adopt the longest valid chain |

---

## Limitations

This is a working prototype for a course project, not a production system. A real deployment would:

- use a faster, energy-efficient agreement method between known universities (such as Proof of Authority) instead of proof of work
- keep university keys in secure hardware
- save the chain to disk so it survives restarts

The demo accreditation key is saved as `blockchain/authority_key.json` the first time the Node runs. It is excluded from Git on purpose, because private keys should never be shared.
