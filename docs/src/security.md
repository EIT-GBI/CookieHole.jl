```@meta
CurrentModule = CookieHole
```

# Security and protocol

CookieHole moves live credentials, so it is worth knowing what it protects
against and what it leaves to you.

## What CookieHole relies on

- **The token is shared and secret.** Both sides need the same token, and it
  must reach them by a channel you trust. It never crosses the connection, and
  every key is derived from it (see [Keys](@ref)).
- **The machines are yours.** Anyone who can read your files on A or B can
  read your cookies there anyway, with or without CookieHole.

CookieHole encrypts the transfer itself, so neither the nsm route nor an SSH
tunnel (`--direct`) has to be trusted with the cookies.

## What it adds

- **Encryption end to end.** The payload is encrypted with AES-256-CBC and
  authenticated with HMAC-SHA256, encrypt-then-MAC. The keys come from the
  token and a fresh nonce from each side, so every transfer uses new keys.
  Whoever carries the bytes (a network, a broker, a forwarded port) sees only
  ciphertext.
- **Consumer authentication.** The consumer sends a MAC over its request
  (domain list and persist flag) before the source reads a single cookie.
  Only a holder of the token can produce it, and it also stops a request
  being altered in transit.
- **Source authentication.** The source proves it knows the token by the MAC
  on the payload. The consumer checks it before decrypting and writes nothing
  if it fails, so an impostor on the port or the rendezvous cannot plant
  cookies.
- **Acknowledgement.** The consumer's final message is MAC'd as well. The
  source counts a transfer as done only on a valid, non-dry-run
  acknowledgement.
- **No replay.** Each side contributes a fresh 32-byte nonce to the keys. A
  recorded request or payload does not verify under a later connection's keys.
- **No blanket dumps.** The source refuses unless the source or the consumer
  names at least one domain, and a domain list on the source is an allowlist
  that the consumer cannot widen.
- **Constant-time checks.** MACs are compared without an early exit, so
  timing does not reveal how much of a guess was right.

## The nsm route

On the nsm route, the two sides find each other through a broker. The broker
is a matchmaker, not part of the trust chain:

- **It never carries cookies.** The source publishes its `host:port`, the
  consumer claims it, and the transfer is a direct connection between them.
  The broker sees only that address and the rendezvous key.
- **It never learns the token.** The rendezvous key is
  `"cookiehole-"` and 40 hex characters of
  `HMAC-SHA256(token, "cookiehole rendezvous")` ([`rendezvous_key`](@ref)),
  which cannot be reversed to the token.
- **Anyone who can reach the source's port may connect.** Without the token
  they get nothing: their request MAC fails and `serve` drops them and keeps
  waiting.
- **Anyone who knows the rendezvous key can publish under it** and so can
  lure the consumer to their own service. The consumer then fails the payload
  MAC and writes nothing. They learn the domain list and the persist flag, but
  no cookies. Treat the key like the token and do not share it.
- **A broker started by `serve`** runs only while `serve` runs: it stops with
  `serve`, together with the publisher.

[`probe_broker`](@ref) checks that something speaking nsm answers at the broker
address before anything is published or claimed, so a mistyped address fails
at once.

## Tokens

- **At least 16 characters.** Shorter tokens are refused.
  `cookiehole token` ([`generate_token`](@ref)) prints a 64-hex-character
  token from the operating system's random source. Use one.
- **`--insecure` means an empty secret.** The protocol runs unchanged, but the
  keys derive from nothing: no authentication and no confidentiality. Use it
  for testing only. The nsm route cannot run without a token.

## Limits and advice

- **No forward secrecy.** The keys derive from the token, so anyone who later
  learns the token can decrypt a recorded transfer. Rotate the token (make a
  new one for each transfer) rather than reuse it.
- **Offline guessing.** An attacker who records one exchange can test token
  guesses against its MACs without contacting either side, and the rendezvous
  key, which the broker and its network see, allows the same. A generated
  token makes this infeasible; a chosen one may not. This is why the token
  must be random.
- **Metadata is not hidden from a token holder.** Cookie names, values and
  counts are visible to anyone with the token and the recorded traffic, and
  the domain list and persist flag are authenticated but sent in clear.
- **AES-CBC, not an AEAD mode.** The choice follows the modes that Nettle.jl
  offers. Encrypt-then-MAC with the MAC checked before decryption gives the
  same protection against tampering, and strict padding checks leave no
  padding oracle.
- **Other users on the same machine** can reach the source's port. The token
  is what keeps them from pulling your cookies from A or posing as A on B.
- **Pass the token through `COOKIEHOLE_TOKEN`**, not `--token`: command lines
  are visible to every user in `ps` and are saved in shell history.
- **Use `ssh -o ExitOnForwardFailure=yes`** on the `--direct` route. Without
  it, `ssh` keeps running when the forwarded port is already taken on B, and
  `pull` connects to whichever process holds it. The payload MAC catches that,
  but failing early is clearer.
- **Persisted cookies outlive the browser session.** By default, session
  cookies arrive on B with a one-year expiry (see
  [Session cookies and their expiry](@ref)). Sign out on B, or delete the
  site's cookies there, when you no longer need the login. A shorter
  `--persist-until` limits the exposure.
- **Backups hold cookies too.** `pull` copies the previous cookie database to
  `Cookies.cmbak`; delete it if you do not need it.
- **The macOS keychain prompt** on A grants `cookiehole` the browser's "Safe
  Storage" password, which decrypts *all* of that browser's cookies. Prefer
  **Allow** over **Always Allow** if you do not want to grant that
  permanently.

## Wire protocol

Every message is a **frame**: a 4-byte big-endian unsigned length followed by
that many bytes. Frames over 64 MiB ([`MAX_FRAME`](@ref)) are rejected. All
frames except the ciphertext are JSON objects. The version in `proto` is
[`PROTO`](@ref) (2); a side that sees another version stops with an error
telling you to update both ends. A transfer is five frames, between the
consumer C and the source S:

1. **Challenge**, S to C. `ns` is 32 random bytes:

   ```json
   {"proto": 2, "nonce": "<hex ns>"}
   ```

2. **Request**, C to S. `nc` is 32 random bytes, `domain` the requested
   comma-separated domains, and `persist` whether session cookies should get
   an expiry:

   ```json
   {"proto": 2, "nonce": "<hex nc>", "domain": "tokyo.eit-gbi.science",
    "persist": true, "mac": "<hex>"}
   ```

3. **Header**, S to C. On success `iv` is 16 random bytes:

   ```json
   {"ok": true, "iv": "<hex>", "mac": "<hex>"}
   ```

   On refusal (bad MAC, no domain filter, unreadable store) S sends
   `{"ok": false, "error": "<reason>"}` instead, unauthenticated, and closes
   the connection.

4. **Ciphertext**, S to C: the AES-256-CBC encryption of the PKCS#7-padded
   payload, a JSON array of cookie objects with `expires` as an ISO 8601 UTC
   string or `null`:

   ```json
   [{"host": "tokyo.eit-gbi.science", "name": "mod_auth_openidc_session",
     "path": "/", "value": "...", "expires": "2027-12-13T10:00:00Z",
     "secure": true, "httponly": true, "samesite": "none"}]
   ```

   C checks the header's `mac` over `iv || ct` first, then decrypts and
   strips the padding strictly.

5. **Acknowledgement**, C to S, after C has written the cookies (or listed
   them, for a dry run):

   ```json
   {"ok": true, "written": 3, "dry_run": false, "mac": "<hex>"}
   ```

   If the write fails, C sends `{"ok": false, "error": "<reason>"}` instead,
   with no MAC. Only a valid MAC'd acknowledgement with `dry_run` false counts
   as a transfer on S.

### Keys

`secret` is the token's bytes ([`token_key`](@ref)), empty without a token.
`||` is concatenation. [`derive_keys`](@ref) gives three independent 32-byte
keys:

```
master = HMAC-SHA256(secret, "cookiehole v2" || ns || nc)
k_auth = HMAC-SHA256(master, "auth")
k_enc  = HMAC-SHA256(master, "enc")
k_mac  = HMAC-SHA256(master, "mac")
```

### MAC inputs

`0x00` is a single zero byte, `D` the `domain` string exactly as sent, `P` and
`B` are `"1"` for true and `"0"` for false, and `N` is `written` in decimal.
[`encrypt_payload`](@ref) and [`decrypt_payload`](@ref) implement the payload
steps.

```
request mac = HMAC-SHA256(k_auth, "request" || 0x00 || D || 0x00 || P)
payload mac = HMAC-SHA256(k_mac,  iv || ct)
ack mac     = HMAC-SHA256(k_auth, "ack" || 0x00 || N || 0x00 || B)
ct          = AES-256-CBC(k_enc, iv, pkcs7pad(payload))
```

All MACs are hex on the wire, and both sides compare them in constant time.
