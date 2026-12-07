# Adding Cyphr sign-in to an OIDC relying party

You already run OIDC. Your users click "Sign in with X", your app gets an
identity from a provider, and you turn that into a session. Adding Cyphr
sign-in replaces the provider with a signature the user's own device makes.
Everything downstream of "who is this?" stays where it is.

Concretely, you build three things:

- A **Cyphr server** your app can reach, or a pointer to one someone else
  runs. It holds users' key history and verifies logins.
- A **signing step in your client** — a few dozen lines. The user's key never
  leaves their device, so nothing on your side can do this for them.
- A **mapping from principal identifier to your account row**, which is the
  same table you already have for `sub`.

What you do not build: a password reset, an email verification loop, a
session-cookie scheme (keep yours), or an authorization model (keep yours).

The rest of this guide walks the exchange end to end with real requests, then
covers the case that makes this subject non-trivial: a user who has dropped
their phone in a lake and is signing in with a key your server has never seen.

## Terms you need

| Term      | What it is                                                                                                         |
| :-------- | :----------------------------------------------------------------------------------------------------------------- |
| Principal | A user's identity: a chain of commits that adds and revokes keys over time. Not a key — a key _history_.           |
| `pg`      | The principal's identifier, derived from its genesis keys. This is what you store on your account row.             |
| `tmb`     | A key's thumbprint. A hash of the key's algorithm and public key.                                                  |
| Coz       | The signed-message format: `{"pay": {...}, "sig": "..."}`. Login payloads and bearer tokens are both Coz messages. |
| Audience  | The identity your Cyphr server answers to, named inside every login signature.                                     |

## Stand up a server

Point the server at a data directory, give it a signing key, and tell it what
audience it answers to. The server's own principal is created once with
`init`; `serve` only finds it, and refuses to start on a store where no
principal holds the key:

```sh
cyphr-server init --data-dir ./data --signing-key-path ./signing-key.json
cyphr-server serve \
  --listen 127.0.0.1:3999 \
  --data-dir ./data \
  --signing-key-path ./signing-key.json \
  --audience localhost:3999
```

The equivalent environment variables are `CYPHR_LISTEN`, `CYPHR_DATA_DIR`,
`CYPHR_SIGNING_KEY_PATH`, and `CYPHR_AUDIENCE`; a `cyphr-server.toml` in the
working directory sets the same fields.

**The signing key** is what the server signs bearer tokens with. It is a JSON
file holding a raw keypair:

```json
{
  "v": 1,
  "alg": "Ed25519",
  "pub_key": "5WoSBsRvhGa8e-MaacAftYi0DwhluQdcAczY3tkS80o",
  "prv_key": "_T0Z2rSa_mfEAdSDOpm6TIwvAknqiKRwUTebQFoM6Ko"
}
```

Both fields are base64url without padding, over raw key bytes — for Ed25519,
32 bytes each. The server writes one for you:

```sh
cyphr-server key generate --out ./signing-key.json
```

It writes the file readable only by its owner and refuses to overwrite a file
that exists.

Without a signing key the server refuses login entirely — it cannot issue a
token it cannot sign. `POST /auth/login` and `POST /auth/challenge` both
answer `501`:

```json
{
  "v": 1,
  "payload": {
    "error": "this server runs without a signing identity; login is not offered -- see GET /server for the declared capability tier",
    "now": 1795229749
  },
  "statement": { "kind": "unsigned" }
}
```

**The audience** is the part that stops a relay attack, and it is worth
understanding before you pick a value. Every login signature names the service
the user believes they are signing in to. Your server compares that name
against its own `--audience` and rejects anything else. Without it, a hostile
service could take a login a user signed for _it_, replay it to _you_, and
collect a session as that user. Pick the host your users' clients actually
address — `login.example.com`, not `Example Inc`.

Setting a signing key but forgetting `--audience` leaves the server unable to
bind a login to a service, so `POST /auth/challenge` and `POST /auth/login`
both answer `501` ("this server has no configured audience; login is not
offered"). Configure both together.

Check what you got:

```sh
curl -s http://127.0.0.1:3999/server
```

```json
{
  "v": 1,
  "payload": {
    "tier": "attestor",
    "pg": "SHA-512:jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
    "alg": "Ed25519",
    "pub": "5WoSBsRvhGa8e-MaacAftYi0DwhluQdcAczY3tkS80o",
    "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
    "genesis": {
      "alg": "Ed25519",
      "pub": "5WoSBsRvhGa8e-MaacAftYi0DwhluQdcAczY3tkS80o",
      "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
      "first_seen": 0
    }
  },
  "statement": {
    "kind": "signed",
    "coz": {
      "pay": {
        "alg": "Ed25519",
        "now": 1796671616,
        "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
        "typ": "cyphr-server/receipt/server",
        "pg": "SHA-512:jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw"
      },
      "sig": "orcC70wwbLBurPQRtN4ECL4e5ZJ3CbuhAUQnyh2gSYjGW1vpRU0OQV9Hpd2X0gen8Q3L2bluhaFmyT-T2C_mAg"
    }
  }
}
```

`payload.pub` is the key you will verify bearer tokens against. `tier` reads
`repository` on a server with no signing key, and `attestor` on one that can
sign. Every response from this server is wrapped the same way: a version `v`,
your `payload`, and a `statement` slot that says explicitly whether the server
signed the response. Errors come back in the same envelope with
`payload.error`.

## Make a test principal

You need a user to sign in as, and in production your client creates one. To
get one now, use the `cyphr` CLI. `cyphr push --identity="$PR"
--peer=http://127.0.0.1:3999` sends a principal's commits to a server
(`cyphr --help` lists `push`, `fetch`, `verify` and `watch`). This
guide builds the push by hand with `curl` instead, so that you see the raw
request and the signed response your app will meet.

```sh
PR=$(cyphr --format json key generate --algo ES256 | jq -r .tmb)
cyphr upgrade --identity="$PR"
cyphr --format json key add --identity="$PR" --signer="$PR"
cyphr gossip export --identity="$PR" --file ./export.json
```

That leaves keys in `./cyphr-keys.json`, a principal in `./cyphr-data`, and a
bundle file whose first chain lists the commits. A new principal exports two
commits (the genesis commit, then the key add). Turn each commit into a push body and send
them in order, because the server refuses a first push that is not a genesis
commit:

```sh
jq -c --arg pid "$PR" '.chains[0].commits[] |
  {principal_id: $pid, keys: .keys, txs: .txs}' \
  ./export.json |
while IFS= read -r body; do
  curl -s -X POST http://127.0.0.1:3999/push \
    -H 'content-type: application/json' -d "$body"
  echo
done
```

`201`, with a receipt the server signed over exactly these roots:

```json
{
  "v": 1,
  "payload": {
    "blob_hashes": [
      "BLAKE3:Ef3Ahy9NZumQKP8EPI-WSsPO72twGQKZlDqhfPRkhOs",
      "BLAKE3:4BMMv4wFl5cLhKW9zObFRA2PMioSpjd7-jqVVSWRkeY",
      "BLAKE3:B69q_A23u3OE9UPJIwJUbDzV9t_z7kB21778ksAxvTg"
    ],
    "commit_id": "SHA-256:-VeBukK45-AuzYIGyKTB5U7BnuWJE-H4PKPyyS8I6H4",
    "sequence": 0,
    "roots": {
      "pr": "SHA-256:KAmHNOUh0N-oonxMDjysoH9bi44_JjlmjrVhHndfxpE",
      "sr": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
      "ar": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
      "cr": "SHA-256:-VeBukK45-AuzYIGyKTB5U7BnuWJE-H4PKPyyS8I6H4"
    }
  },
  "statement": {
    "kind": "signed",
    "coz": {
      "pay": {
        "alg": "Ed25519",
        "now": 1796671616,
        "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
        "typ": "cyphr-server/receipt/commit",
        "pg": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
        "sequence": 0,
        "commit_id": "SHA-256:-VeBukK45-AuzYIGyKTB5U7BnuWJE-H4PKPyyS8I6H4",
        "roots": {
          "pr": "SHA-256:KAmHNOUh0N-oonxMDjysoH9bi44_JjlmjrVhHndfxpE",
          "sr": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
          "ar": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
          "cr": "SHA-256:-VeBukK45-AuzYIGyKTB5U7BnuWJE-H4PKPyyS8I6H4"
        }
      },
      "sig": "KHGvPXiwHFFcf2O4VwjzmaL20msmOAZymiaOTpF9kXusUCRM6ADC1Qt37eMW32vksDVHaIwTWWQoD0sF2j6sAw"
    }
  }
}
```

The exported commit already holds the commit's `txs` (an array of
transactions, each an array of coz objects, the commit transaction last) and
the `keys` it introduces. The `jq` adds the principal id; each coz is already
the `{pay, sig}` object `/push` wants. The loop sends every exported commit in order and
prints one response per commit (`201` each for a new principal). To add
a commit to a principal the server already holds, send only the lines it
lacks: re-sending one it already holds is an error.

Use the genesis thumbprint as the principal id, as above. Any other id is
refused with a `400` before anything is stored; see
[Map `pg` to an account](#5-map-pg-to-an-account).

`cyphr init --algo ES256 --genesis-commit` does the first two steps in one
command. A plain `cyphr init` makes a Level 1 principal with no commit, and
`cyphr push` has nothing to send for it until `cyphr upgrade` (or
`--genesis-commit` at `init`) creates the genesis commit.

One CLI limit to know before you lean on it: `key revoke` refuses unless
`--key` equals `--signer`, so it can only ever self-revoke.

## The exchange

Five steps. Steps 2 and 3 are the only new code in your app.

1. Your app asks the Cyphr server for a challenge.
2. Your client signs a login request naming the challenge, the audience, and
   which principal it is logging in as (`cyphr login` does this).
3. Your app posts that to the Cyphr server and gets a bearer token.
4. Your app verifies the token against the server's public key and its own
   audience.
5. Your app looks up the token's `pg` in your account table and starts its own
   session.

### 1. Get a challenge

```sh
curl -s -X POST http://127.0.0.1:3999/auth/challenge
```

```json
{
  "v": 1,
  "payload": {
    "challenge": {
      "pay": {
        "alg": "Ed25519",
        "nonce": "3tCcD0iFTAqeoUSvCneItEwUXkDq5cLxKCKF8suMFo8",
        "now": 1796671221,
        "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
        "typ": "localhost:3999/user/login/challenge/create"
      },
      "sig": "of7gEiSpwVI8S8MywaAKHlv0fMjeaDEdFpcLtYDrlB_4rsEuTFHgOvgg95EteZNewH06XjNHkFWUsl1NyLeqDQ"
    }
  },
  "statement": {
    "kind": "unsigned"
  }
}
```

A Coz the server signed over a 256-bit nonce, good for one login and 120
seconds. The login names the challenge and carries it whole; the server only
has to recognise its own signature on it. Challenge-response is the default
flow: `cyphr login --peer` fetches a challenge and answers it.

**Timestamp login is the opt-in alternative.** A client may instead sign a
current `now` and name no challenge (`cyphr login --timestamp`), and the
server accepts it if `now` is within 60 seconds of its own clock. It saves a
round trip and it is weaker: the server keeps no record of timestamp logins,
so **the same signed payload is accepted again, by anyone who captures it,
for the whole window**. A relying party built on `cyphr_net::RelyingParty`
keeps no record of timestamp logins either: it protects one by its time
window alone, so a second login of the same payload inside the window is
accepted. Use challenge-response for sign-in; consider a timestamp
login only for a client re-authenticating its own background traffic over a
channel you already trust.

### 2. Sign the login payload

The payload carries six fields: the algorithm, the timestamp, the signing
key's thumbprint, a `typ` that carries your audience, the principal the signer
claims to be, and the challenge's nonce. The signed challenge itself travels
beside the payload, outside the signature.

```json
{
  "pay": {
    "alg": "ES256",
    "challenge": "3tCcD0iFTAqeoUSvCneItEwUXkDq5cLxKCKF8suMFo8",
    "now": 1796671221,
    "pg": "SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
    "tmb": "xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU",
    "typ": "localhost:3999/user/login/request/create"
  },
  "sig": "0Se5JdASMsN_Y1DncwjWLr-k4c_x0YCpM0KqnvGTFqUlHnxOffsH3gplNXGhvHDcW9mxXJAL88KbkhZY-XNjkw",
  "challenge": {
    "pay": {
      "alg": "Ed25519",
      "nonce": "3tCcD0iFTAqeoUSvCneItEwUXkDq5cLxKCKF8suMFo8",
      "now": 1796671221,
      "tmb": "jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw",
      "typ": "localhost:3999/user/login/challenge/create"
    },
    "sig": "of7gEiSpwVI8S8MywaAKHlv0fMjeaDEdFpcLtYDrlB_4rsEuTFHgOvgg95EteZNewH06XjNHkFWUsl1NyLeqDQ"
  }
}
```

`typ` is your audience followed by `/user/login/request/create`. The server
splits on that suffix and compares the front half to its own configured
audience.

`cyphr login --sign-only --identity "$PG" --signer "$TMB" --audience
localhost:3999 --challenge ./challenge.json` prints exactly this request, and
`--peer` fetches a challenge itself, posts the request and prints the token.
A client written in another language should not hand-roll this signing: use a
maintained Coz implementation (the `coz` crate in Rust, the Go Coz library), or
call `cyphr login` and read its output. The rules a signer must meet are below.

The `pg` field is the reason this looks different from OIDC. One key can be
active in several principals at once, so the server cannot look up "who is
this?" from the thumbprint — the answer might be three people. The signer
names the principal, and the server checks that this key is active in _that_
principal specifically. Your client therefore has to remember which principal
it is signing in as. Store it next to the key.

`cyphr key generate` left your test key in `./cyphr-keys.json`, keyed by
thumbprint, beside a top-level `"v": 1`: `{"v": 1, "<tmb>": {"alg", "pub_key", "prv_key"}}`, both key fields
base64url without padding over raw bytes. Base64url-decode them to
get the raw key bytes.

The login payload is signed as follows:

1. Build `pay` with `alg`, `now` (the signer's clock, in seconds), `tmb`, `typ`
   (your audience followed by `/user/login/request/create`) and `pg`, and add
   `challenge` (the challenge's nonce) when answering one.
2. Serialize `pay` once, compactly, with its fields in that order.
3. Sign those bytes with the key (ECDSA over SHA-256 for ES256, SHA-384 for
   ES384, SHA-512 for ES512; Ed25519 as described below), and encode the
   signature base64url without padding.
4. Send `{pay, sig}`, with the whole challenge Coz beside them when you
   answered one.

The thumbprint in `tmb` is a hash of the exact canonical string
`{"alg":"<alg>","pub":"<pub>"}`, with the algorithm's own hash: SHA-256 for
ES256, SHA-384 for ES384, SHA-512 for ES512 and Ed25519.

Three details will cost you an afternoon if you meet them by
surprise:

**Field order is part of the signature.** The signature covers the compact
JSON of `pay` with its fields in the order you wrote them. Serialize once and
send those exact bytes. Whitespace does not matter — the server re-compacts —
but if anything reorders your keys between signing and sending, the signature
will not verify. That is true here and for the naked-revoke request later in
this guide, both of which verify the bytes exactly as sent. `POST /push`
works the other way, and it bites if you assume otherwise: it canonicalizes
`pay` before verifying — sorting keys recursively, including objects nested
inside arrays — and checks your signature against that sorted form. So for a
pushed payload, sort the keys before you serialize and sign. Then the order
you built the object in is genuinely free, and so is the order you send it
in; only the bytes you signed have to be the sorted ones.

**ECDSA signatures have to be low-S.** A P-256 signature `(r, s)` is equally
valid as `(r, n − s)`, and most libraries emit whichever the RNG lands on. The server
rejects the high one outright. Fold it, or roughly half your logins will fail
with `login signature is invalid` and nothing about the failure will look
deterministic.

**Signatures are raw `r ‖ s`, not DER.** Many libraries default to DER; ask
for the fixed-width form.

Ed25519 works too, and its login payloads look identical apart from `alg`. It
differs in two places: the thumbprint hashes with SHA-512 rather than SHA-256,
and the signature is made over the SHA-512 digest of the compact payload
rather than over the payload itself. There is no low-S concern.

### 3. Post the login

```sh
curl -s -X POST http://127.0.0.1:3999/auth/login \
  -H 'content-type: application/json' \
  -d '{"pay":{"alg":"ES256","challenge":"3tCcD0iFTAqeoUSvCneItEwUXkDq5cLxKCKF8suMFo8","now":1796671221,"pg":"SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU","tmb":"xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU","typ":"localhost:3999/user/login/request/create"},"sig":"0Se5JdASMsN_Y1DncwjWLr-k4c_x0YCpM0KqnvGTFqUlHnxOffsH3gplNXGhvHDcW9mxXJAL88KbkhZY-XNjkw","challenge":{"pay":{"alg":"Ed25519","nonce":"3tCcD0iFTAqeoUSvCneItEwUXkDq5cLxKCKF8suMFo8","now":1796671221,"tmb":"jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw","typ":"localhost:3999/user/login/challenge/create"},"sig":"of7gEiSpwVI8S8MywaAKHlv0fMjeaDEdFpcLtYDrlB_4rsEuTFHgOvgg95EteZNewH06XjNHkFWUsl1NyLeqDQ"}}'
```

```json
{
  "v": 1,
  "payload": {
    "token": "{\"pay\":{\"alg\":\"Ed25519\",\"now\":1796671226,\"tmb\":\"jDDG_MWdxJNJ8TRZKIo13yjcT1LpyEycJRsDfrdCiTI9l2CtAjCxJ7hQvNBf2YB0q6JstmWrt6bdkosTfxvzgw\",\"typ\":\"cyphr.me/user/login/bearer/create\",\"pg\":\"SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU\",\"aud\":\"localhost:3999\",\"exp\":1796672126,\"perms\":[],\"ltmb\":\"SHA-256:xKBEluFWDgvYne_SHmBzAzizaHCQDFzmQysJ4Lg7vZU\"},\"sig\":\"DE83Iyd9ndRu0NI5_6YDGXuoAG7_FxtKICp3z1ZGLZEuVR5p4Tp4Wd4tkRHWTb4ye89vvcrvThBG7WXs2qrYCA\"}"
  },
  "statement": {
    "kind": "unsigned"
  }
}
```

`payload.token` is a JSON string containing a Coz message the server signed.
It lives 15 minutes. `perms` is whatever the service's login policy granted;
a Cyphr server with no policy grants none, as here. Your own authorization
stays yours. `aud` is the audience the login signed, which is the app the token
was minted for. `ltmb` is the thumbprint of the key that opened the session,
labelled with that key's hash algorithm (`SHA-256:` for ES256, `SHA-512:` for
Ed25519); a bare thumbprint is refused. The server's own routes use it, as the
next section says.

### 4. Verify the token

The token proves the Cyphr server vouched for this principal, so check the
signature rather than trusting the transport. You need `payload.pub` from
`GET /server`, fetched once at startup.

Check these, in order:

1. `payload.token` parses as a Coz `{pay, sig}`.
2. `sig` verifies over the compact `pay` under the server's `pub`. The server's
   key is Ed25519 by default, so the signature is over the SHA-512 digest of the
   compact `pay`, as in step 2. Use a maintained Coz implementation for this
   rather than assembling it from primitives.
3. `pay.typ` is `cyphr.me/user/login/bearer/create`.
4. `pay.aud` is your own audience, the name you configured the server with and
   your clients sign into their login `typ`.
5. `pay.exp` is still in the future.

Then read `pay.pg` and `pay.perms`.

Check `typ`, not just the signature. The server's key signs other things —
commit receipts, tip reports — and every one of those is a genuine signature
by the same key. `typ` is what separates "the server said something" from "the
server issued a session".

Check `aud` too. A token names the app it was minted for, in `aud`, under a
genuine signature. A token for another audience, say one the same server key
signed for a different deployment, verifies and still is not yours; accept it
and a login to that app opens a session in yours. A token with no `aud` was
minted for no one, so refuse it as well. The server applies the same rule to
its own routes, with one audience per server: it answers `401` with `bearer
token was minted for another audience`, or `missing required claim `aud``.

There is no revocation list your app can consult: a valid signature says
nothing about whether the key that opened the session is still active. The
Cyphr server's own routes that take a token (`POST /push`) do check, on each
request, that the key named by `ltmb` is still active, and refuse the token
once it is not:

```
-> 401 {"error":"bearer token rejected: the key that opened this session was revoked"}
```

That protects the server's routes, not your app. If you need to cut a
session short, cut yours.

### 5. Map `pg` to an account

Look up the verified token's `pg` in your account table, create the row on
first sight, and start your own session for that account.

This is the same shape as your `sub` handling, with one difference worth
sitting with: `pg` is derived, not chosen. A principal's identifier is the
one its genesis keys derive — for a single-key genesis, the genesis key's
thumbprint — and the server refuses a first push filed under any other id
with a `400`,
`invalid input: principal_id is not the genesis-derived id: <id>`. The server
stores the algorithm-labelled spelling (`SHA-256:M9wE…`), which is the only
spelling it accepts as input: a bare digest is refused. No one can
claim another principal's identifier by pushing first.

Two consequences for your account table:

- **Key the row on the token's `pg`, verbatim.** It is the principal's
  labelled id, one spelling whichever way the client named the principal at
  login (a login claiming a bare digest is refused), so one person is one
  row.
- **Addressing a principal by its Principal Genesis (PG) is not
  supported yet.** A principal that adds keys before
  `principal/create` has a PG that differs from its genesis-derived id,
  and the server refuses a push filed under that PG with a `400`. Use the
  genesis-derived id.

Who may create a principal on a server at all is the server's admission
policy. On a server with open admission, anyone can. If your deployment
cares, run the server yourself with `[admission] policy = "invite"`, or
scope your account table to the specific server that vouched for the
principal. `invite` also needs a `tokens_path` set alongside it; the
policy alone will not parse.

The identifier you store is the principal's PG, and it is the same at every
service the principal signs in to, as is each key's `tmb`. Another service
that holds the same identifier can match its account to yours, so accounts
can be correlated across sites. Cyphr sign-on does not hide this; if your
users need accounts that cannot be linked, this scheme does not provide it.

## Skipping the server's token

The exchange above makes your app trust the Cyphr server's word: the token says
the server found the key active. If your app is written in Rust, you can drop
that trust. `cyphr_net::RelyingParty` (in `rs/cyphr-net`) holds its own
copy of one principal's record and decides a sign-in from the key set it
replayed itself; the server is only a peer it pulls from.

- **Pin the principal.** You construct a `RelyingParty` with an `Anchor`, the
  principal's genesis key or genesis commit id, never the `pg` alone: one key
  set under different openers derives one `pg`, so a `pg` cannot tell which
  principal you meant.
- **Give it a store.** `RelyingParty::new` takes ownership of a
  `VerifierStore`, which keeps what must outlive the process: the fork
  evidence the relying party proved and the login challenges it has spent. A
  spent challenge stays spent across a restart, and a store that cannot say
  whether a challenge was spent refuses the login. Reach it with `store()`
  when you pin peers through the same one.
- **Pull from peers you choose.** `refresh` (async) runs the same pull step a
  verifying client runs, over any `Connector` (`HttpConnector`, or the Noise
  transport) and the peers you give it. No peer's statement about the current
  key is believed; only what replays and verifies is kept.
- **Sign in against the replayed record.** `challenge()` issues a challenge
  your service signs, `sign_in` (async) verifies the user's login against the
  replayed key set and returns a `Session`, and `check_session` re-decides a
  session token on every use. `sign_in_on` does the same for a native client
  and binds the session to the channel its carrier reports.
- **Currency is yours to bound.** `RpConfig::pull_age_bound` is the longest the
  view may go without a successful pull. Past it the relying party refuses to
  sign anyone in and ends its sessions, and says why (`Refusal::Stale`). A
  removed key stops holding a session within the bound plus one refresh
  interval of the removal reaching a peer you pull from. A fork it cannot
  record, or one that abandoned its own branch, also refuses.

`cargo run -p cyphr-net --example relying_party -- --server
http://127.0.0.1:3999` signs a fresh principal in this way against a running
server. The login itself is the same signed request as above (`cyphr login`
makes it), so a user's client does not change. The library does not run the
refresh timer, generate or store your service's signing key, or map `pg` to
an account: those stay yours.

The `pg` and the keys' `tmb` are the same at every service, with either path, so
accounts can be correlated across sites; see step 5.

## The rejections you have to handle

The message text is the `payload.error` field verbatim. Every row except the
frozen-or-deleted one came from a running server; that one is exercised by the
server's own test suite rather than reproduced here, because no shipped tool
freezes a principal.

| Status | `payload.error`                                             | What happened                                         | What to do                                                                                                 |
| :----- | :---------------------------------------------------------- | :---------------------------------------------------- | :--------------------------------------------------------------------------------------------------------- |
| 400    | `failed to parse login body as JSON: ...`                   | The body is not JSON.                                 | Bug in your client.                                                                                        |
| 401    | ``login payload is missing required field `pg` ``           | No principal claimed.                                 | Bug in your client.                                                                                        |
| 401    | ``login payload `typ` is not a login request``              | `typ` does not end in `/user/login/request/create`.   | Bug in your client.                                                                                        |
| 401    | `login payload names no audience`                           | `typ` is the bare suffix.                             | Bug in your client.                                                                                        |
| 401    | `login audience does not name this server`                  | The signature names a different service.              | Either a config mismatch or a relayed login. Do not retry; log it.                                         |
| 401    | `login signature is invalid`                                | Signature does not verify.                            | Usually high-S, or reordered fields.                                                                       |
| 401    | `login: unknown principal`                                  | The server has never seen this `pg`.                  | See below — likely an unsynced client.                                                                     |
| 401    | `signing key is not an active key of the claimed principal` | The key is not active in that principal.              | See below — likely an unsynced client.                                                                     |
| 401    | `claimed principal is not in an active lifecycle state`     | Frozen or deleted.                                    | Tell the user their identity is frozen. A frozen principal is a deliberate act, often a response to theft. |
| 401    | `login challenge is unknown, already used, or expired`      | Nonce spent or older than 120 seconds.                | Fetch a fresh challenge and retry once.                                                                    |
| 401    | `login timestamp is outside the acceptance window`          | `now` more than 60 seconds from server time.          | Client clock skew.                                                                                         |
| 401    | `signing key was naked-revoked`                             | The key's holder declared it compromised out of band. | Never retry. This key is dead on this server for every purpose.                                            |
| 501    | `this server has no configured audience; ...`               | No audience configured.                               | Fix your deployment.                                                                                       |
| 501    | `this server runs without a signing identity; ...`          | No signing key.                                       | Fix your deployment.                                                                                       |

The two rows that say "see below" are the ones a legitimate user hits, and
they are the subject of the rest of this guide.

## When a user shows up with a new key

A user's phone goes into a lake. They buy a new one, generate a key on it, and
try to sign in. What happens next depends entirely on whether they still hold
_any_ key of their principal.

### They still hold a key: nothing breaks, but you have to sync

This is the ordinary case and the one to design for. The user had a backup key
— a hardware token, a second device, a paper key — so their principal is
intact. Their client signs a `key/create` transaction with the surviving key,
adding the new one. The principal is the same principal. `pg` does not change.
Your account row does not change.

The same surviving key can also remove the lost device's key from the
principal outright with `cyphr key delete --identity "$PG" --key "$LOST"
--signer "$SURVIVOR"`, which signs a `key/delete` commit (SPEC 6.2);
`cyphr push` then sends it. Afterward the lost key fails login exactly like
a key the server has never seen. A client that builds the commit itself
sends it through `POST /push`, which canonicalizes `pay` before verifying:
keys sorted recursively, including objects nested inside arrays. Sort your
keys before you serialize and sign, or you will have signed different bytes
than the server checks and the push will come back with an invalid
signature.

But your Cyphr server does not know yet. It reconstructs each principal from
the commits it has been given, so until the client pushes that new commit, the
new key is a stranger:

```
POST /auth/login   (signed by the new key, claiming the same pg)
-> 401 {"error":"signing key is not an active key of the claimed principal"}
```

The client pushes its new commit — the same `gossip export`, `jq`, and `POST /push`
sequence used to enroll the principal in the first place — and the server
answers `201`. The identical login then succeeds:

```
POST /auth/login   (same new key, same pg, fresh challenge)
-> 200  {"token": "..."}
```

**What this means for your integration:** treat `signing key is not an active
key of the claimed principal` as _maybe stale_, not _definitely wrong_. It is
the same response a genuine impostor gets, so do not weaken it — but the
recovery for a legitimate user is a push, not a support ticket. Have your
client push its pending commits and retry the login once before showing the
user an error. If you cannot make the client do that, at minimum make the
error message say "your device has changes this server has not seen yet"
rather than "invalid credentials", because the second one sends the user to
password-reset flows that do not exist here.

Retiring a key works the same way, one push later. Once the client pushes a
`key/revoke`, the retired key stops working:

```
POST /auth/login   (signed by the revoked key)
-> 401 {"error":"signing key is not an active key of the claimed principal"}
```

Note that both cases produce the same message. If you want to distinguish
"never seen" from "revoked" in your UI, you cannot do it from the login
response.

### Killing a stolen key immediately

A revocation pushed as a commit only takes effect on servers that receive the
commit. When a key is not merely retired but _compromised_, there is a faster
lever that does not need the principal's chain at all: `POST /revoke` takes a
self-signed `key/revoke` payload plus the public key it names, and marks that
key dead on that server for every purpose.

The request body is a `key/revoke` payload the dying key signs about itself,
plus that key's public bytes so the server can check the signature without
consulting anything: `{pay, sig, keys: [{alg, pub}]}`, exactly one key. The CLI
builds, signs and sends it for a key in its keystore:

```sh
cyphr key naked-revoke --key "$TMB" --msg "lost with the phone" \
  --peer http://127.0.0.1:3999
```

```
Signed a naked revoke of SHA-256:RGU9LGuknvknLrl6-kATF_y8xfYX3u6A1zy8Uj7-ZcA
  accepted by: http://127.0.0.1:3999
```

Without `--peer`, `--format json` prints the signed envelope, for you to post
yourself:

```sh
curl -s -X POST http://127.0.0.1:3999/revoke \
  -H 'content-type: application/json' -d "$REVOKE_BODY"
```

```json
{
  "v": 1,
  "payload": {
    "revoked_tmb": "9veK3L_l8SMZifoGpabEiuKJ1DyZT5m3Oo7oCXdtvOk",
    "recorded": true
  },
  "statement": { "kind": "unsigned" }
}
```

Logins by that key then fail with a message of their own, and no push, sync,
or principal state is involved:

```
-> 401 {"error":"signing key was naked-revoked"}
```

It is signed by the dying key itself, so what you need is a copy of that
exact key — the stolen device's own key, saved somewhere before it was
stolen — not a different backup key. This is for "I still have that exact
key," not for a key that is simply gone.

**It works for a genesis key too.** The server checks the revoke against the
key it discloses and nothing else, so a principal's original key, the one a
user is most likely to have on the device they lost, is revoked the same way
as a later one, and the same `200` answers a key the server has never seen.
Revoking a principal's only key leaves it nothing to sign with, so the
recovery paths below start from a new principal. The server bounds how many
keys it records (`max_dead_keys`, see the operator guide); past that it
records only keys a stored principal holds and answers `507` to the rest.

### They hold nothing: a new principal, and you have a stranger

If every key is gone, the principal cannot be extended — there is no key left
to sign the transaction that would add one. What the user creates on their new
phone is a genuinely different principal, with a different `pg`. There is no
cryptographic link between it and the old one. From your server's point of
view a new person just walked up.

This is where you have to build something, and it is worth being blunt: **the
protocol will not solve this for you and neither will the server.** Cyphr's
answer is a recovery agent — a backup key, a service, or a set of contacts the
principal designated in advance, who can sign a transaction into a new
principal that vouches for the link. That designation has to have happened
_before_ the loss, and today the Cyphr server implements none of it: there is
no recovery transaction type wired into the server, and no endpoint that
answers "is this new principal the successor of that old one?"

So the re-binding is your application's problem, exactly as account recovery
is your problem today with OIDC. Your options, and what each costs:

**Ask the old principal to authorize the swap.** If any old key still works,
the user signs in normally and adds the new principal to their account row.
Costs nothing, works only when the loss is partial — which means it is not
really the lockout case.

**Fall back to a second factor you already hold.** Email, phone, an existing
OIDC provider you have not turned off. Cheap and familiar, and it puts your
users' account security back on the weakest of those factors. If you are
adopting Cyphr to escape exactly that dependency, this option quietly
un-adopts it.

**Require the user to have designated a recovery path in advance.** Have your
client register a backup key at enrollment, kept somewhere the phone is not,
and treat sign-in by that key as authorization to bind a new principal. This
is the shape the protocol is built for and the only option that keeps the
security story intact. It costs you an enrollment step users will try to skip,
and it costs you a decision about what to do for the ones who skipped it.

**Manual review.** A human decides. Honest, does not scale, and worth having
anyway as the floor under the other three.

Whatever you pick, one design point holds across all of them: keep your
account row's link to `pg` one-to-many and mutable from the start. An account
that can hold two principal identifiers — the retired one and the current one
— makes every one of these paths a row update. An account with `pg` as its
primary key makes every one of them a migration.

## What is not there yet

Named plainly, because finding these out mid-integration is worse than reading
them here:

- **Signing a login is not an SDK for your language.** `cyphr login` signs one
  from the command line, and the Rust crate `cyphr-net` carries the login
  contract (`cyphr_net::login`) and a relying party that checks sign-ins
  without trusting this server's token (see [Skipping the server's
  token](#skipping-the-servers-token)). For any other stack, the code in this
  guide is the reference; port it.
- **`cyphr key revoke` only self-revokes.** It requires `--key` to equal
  `--signer`, and that is not a CLI shortcoming — non-self revoke is refused
  at the protocol level, full stop. Removing a key you no longer hold is
  `key/delete`'s job, and `cyphr key delete` does it. `cyphr key` has
  generate, add, delete, replace, revoke, naked-revoke, request, accept, and
  list.
- **No permissions by default.** A server grants a login the permissions its
  service's policy returns, and none if the service supplies none.
- **No token revocation.** Expiry only: 15 minutes by default, set with the
  server's `session_ttl_secs` (at most an hour).
- **No recovery transactions on the server.** Recovery agents, freeze, and
  thaw are specified; the server does not implement them.
- **Bearer tokens gate almost nothing.** `POST /push` accepts a token and
  checks it names the principal being written to, and rejects it otherwise.
  No other route requires one. The token's real job is telling your app who
  the user is.
