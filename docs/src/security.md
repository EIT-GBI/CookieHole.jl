```@meta
CurrentModule = CookieHole
```

# Security and protocol

CookieHole moves live credentials, so it is worth knowing what it protects
against and what it leaves to you.

## What CookieHole relies on

- **The SSH tunnel encrypts the transfer.** CookieHole itself sends the cookies
  as plain JSON over TCP and adds no encryption of its own. Keep the
  connection inside the tunnel: `serve` listens on `127.0.0.1` by default, and
  `--address` should stay that way.
- **The machines are yours.** Anyone who can read your files on A or B can
  read your cookies there anyway, with or without CookieHole.

## What it adds

- **Consumer authentication.** Before reading a single cookie, the source sends
  a fresh 32-byte random nonce and the consumer must answer with its
  HMAC-SHA256 under the shared token. The token itself never crosses the
  connection, and a recorded answer is useless against the next nonce.
- **Payload integrity.** The source MACs the cookie payload together with the
  nonce, and the consumer refuses a payload whose MAC does not verify. A
  process that grabbed the forwarded port on B, or anything that alters the
  data in transit, is detected rather than trusted.
- **No blanket dumps.** The source refuses unless the source or the consumer
  names at least one domain, and a domain list on the source is an allowlist
  that the consumer cannot widen.
- **Constant-time checks.** MACs are compared without an early exit, so
  timing does not reveal how much of a guess was right.

## Limits and advice

- **Other users on the same machine** can connect to loopback ports. On a
  shared host, the token is what keeps them from pulling your cookies from A
  or posing as A on B; use a long random one (`openssl rand -hex 32`).
- **Pass the token through `COOKIEHOLE_TOKEN`**, not `--token`: command lines
  are visible to every user in `ps` and are saved in shell history.
- **Use `ssh -o ExitOnForwardFailure=yes`.** Without it, `ssh` keeps running
  when the forwarded port is already taken on B, and `pull` connects to
  whichever process holds it. The payload MAC catches that, but failing early
  is clearer.
- **Do not use `--insecure`** outside testing. It disables authentication on
  both sides.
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
messages except the payload are JSON objects. A transfer is four frames:

1. **Challenge**, source to consumer:

   ```json
   {"proto": 1, "nonce": "<32 random bytes, hex>"}
   ```

2. **Request**, consumer to source. `mac` is the hex HMAC-SHA256 of the raw
   nonce bytes under the token (`""` without a token), `domain` the requested
   comma-separated domains, and `persist` whether session cookies should get
   an expiry:

   ```json
   {"mac": "<hex>", "domain": "tokyo.eit-gbi.science", "persist": true}
   ```

3. **Header**, source to consumer. On success, `mac` is the hex HMAC-SHA256 of
   the nonce bytes followed by the payload bytes:

   ```json
   {"ok": true, "count": 3, "mac": "<hex>"}
   ```

   On refusal (bad MAC, no domain filter, unreadable store) the source sends
   `{"ok": false, "error": "<reason>"}` instead, and closes the connection.

4. **Payload**, source to consumer: a JSON array of cookie objects, one per
   cookie, with `expires` as an ISO 8601 UTC string or `null`:

   ```json
   [{"host": "tokyo.eit-gbi.science", "name": "mod_auth_openidc_session",
     "path": "/", "value": "...", "expires": "2027-12-13T10:00:00Z",
     "secure": true, "httponly": true, "samesite": "none"}]
   ```

The source closes the connection after the payload. The version in `proto` is
[`PROTO`](@ref); both ends of a transfer should run the same CookieHole
release.
