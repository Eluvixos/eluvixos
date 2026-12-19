# Age-encrypted credential handoff

Admins can reset a user's password and hand over the new credentials as an
[age](https://age-encryption.org) encrypted file, instead of reading a
plaintext password to the user or sending it over chat/email. The admin
never sees the plaintext: the server generates the password, encrypts a
credential sheet (username, password, login URL) to the user's age public
key, sets the password, and returns the `.age` file as a download. Only
the holder of the matching age private key can decrypt it.

## Setup (per user, once)

The user generates an age keypair on their own machine and gives the admin
the **public** recipient:

```sh
age-keygen -o key.txt   # prints: Public key: age1...
```

The private key (`AGE-SECRET-KEY-1...` in `key.txt`) never leaves the
user's machine. Axonwall rejects a pasted private key outright.

Store the recipient either:

- Admin: **System → Users → key icon** on the user's row → paste `age1...` → Save, or
- Self-service: the WireGuard portal section lets a signed-in user save
  their own recipient.

Recipients are stored in `age-recipients.json` (persist config dir,
mirrored to the etc config dir, mode 0600). They are public keys; the
store holds no secret material.

## Resetting a password

**System → Users → key icon → Reset Password & Download .age**

- A fresh password (≥20 chars, or the directory policy minimum if higher)
  is generated server-side.
- The credential sheet is encrypted to the user's recipient with the
  standard age v1 format (X25519 stanza), audited, and only then is the
  password set. If setting the password fails, no file is issued.
- The downloaded `axonwall-<username>-credentials.txt.age` can be sent
  over any channel. The user decrypts with:

```sh
age -d -i key.txt axonwall-<username>-credentials.txt.age
```

- Existing sessions for the user are revoked, and the directory policy's
  force-reset-on-admin-change setting still applies at first sign-in.
- Root is excluded: root credentials stay on the break-glass flow.

## WireGuard configs

When a user with a stored recipient generates a WireGuard device profile
in the portal, they can opt in to also download `axonwall.conf.age` — the
client config (which contains the client private key) age-encrypted to
their recipient, for safe transport/storage:

```sh
age -d -i key.txt axonwall.conf.age > axonwall.conf
```

## Audit

Every recipient change, credential issuance, failed issuance, and
WireGuard config encryption appends one JSON line to
`age-handoff-audit.jsonl` in the state dir (mode 0600): timestamp, kind,
actor, username, and the recipient fingerprint (first 16 hex chars of
SHA-256 of the recipient). No passwords, configs, or full recipients are
logged, and plaintext exists only in server memory during encryption.

## API

- `GET|PUT|DELETE /api/system/users/<username>/age-recipient` — admin, or
  the user themselves. `PUT` body: `{"recipient": "age1..."}`.
- `POST /api/system/users/<username>/age-credential-handoff` — admin only,
  interactive session. Optional body `{"loginUrl": "https://..."}`.
  Returns the `.age` file (`Cache-Control: no-store`), `409` when no
  recipient is stored.

Implementation: `apps/axonwall/src/server/age-handoff-internal.ts` using
the official TypeScript age implementation (`age-encryption`,
FiloSottile/typage); files are decryptable by the age CLI, rage, and
filippo.io/age.
