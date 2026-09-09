# Research commission: the OpenSSH ecosystem, as it constrains a credential plugin

You are researching for **cryptid**, a declarative provisioner of cryptographic
identities. Cryptid already has two credential plugins (`pgp`, `age`) that each mint key
material into a directory box, and is about to attempt a third (`ssh`). The purpose of
this research is to establish a factual baseline about OpenSSH *before* that attempt, so
the attempt is an experiment with a hypothesis rather than a surprise.

We are **not** asking you to design anything, recommend a plugin architecture, or
evaluate cryptid. Report what OpenSSH and its ecosystem actually do, with sources.

Your search budget is limited. Prefer authoritative primary sources (OpenSSH manual
pages, `PROTOCOL.*` files in the OpenSSH source tree, IETF RFCs, the FIDO/CTAP2
specification) over blog posts. If a question can be answered from a man page you already
found, do not spend a query on it. Breadth over depth: a correct pointer we can follow
ourselves beats an exhaustive answer to one question and silence on the rest.

## Question clusters

### 1. What a key *is*, on disk
- What exactly is an OpenSSH public key as stored — the one-line `authorized_keys` /
  `.pub` form? Name its fields, which are optional, and what the comment field is
  permitted to contain.
- What are the private key formats in current use (the `OPENSSH PRIVATE KEY` container
  versus older PEM forms)? Which is default, and is the format stable across versions?
- Is a public key always derivable from a private key with `ssh-keygen`, for every key
  type including hardware-backed ones?

### 2. Composition of `authorized_keys`
- Is `authorized_keys` genuinely just concatenation of public-key lines, or does anything
  about ordering, duplicate keys, options prefixes, or `Match`/`AuthorizedKeysCommand`
  make naive concatenation wrong?
- What per-line options exist (`command=`, `restrict`, `from=`, expiry, etc.), and are
  they properties of the *key* or of the *grant of access*?
- Is there any canonical or normalised form of the file, or any tooling that validates
  one?

### 3. Revocability: certificates versus bare keys
- How do OpenSSH certificates work — CA signing, principals, validity intervals,
  `TrustedUserCAKeys`, `known_hosts` CA markers?
- What are the actual revocation mechanisms available: KRL (key revocation lists),
  `RevokedKeys`, certificate expiry? What does each require operationally, and what does
  it cost to revoke exactly one credential without disturbing others?
- Concretely: if an operator holds several SSH credentials and needs to revoke exactly
  one, what are the available paths and what does each demand of every host?

### 4. The `-sk` / FIDO2 surface
- What does `ssh-keygen -t ed25519-sk` / `-t ecdsa-sk` actually produce — what lives on
  the token, what lives on disk, and what is the relationship between the two halves?
- What is the difference between resident (discoverable) and non-resident `-sk` keys, and
  what does recovering an `-sk` key onto a new machine require?
- Which `-sk` operations are destructive or irreversible at the token level, and which
  are safely repeatable? We care specifically about which operations a test suite could
  run repeatedly without consuming or destroying token state.
- What options exist for a *virtual* FIDO2/CTAP2 authenticator usable in automated
  testing (e.g. `virtual-fido`, `softfido`, Chromium's virtual authenticator, the
  `SSH_SK_PROVIDER` middleware interface)? For each: what it is, whether it is
  maintained, and whether `ssh-keygen -sk` can be pointed at it.

### 5. Recovery
- Assume an operator has a private key file and nothing else — no cryptid, no scripts.
  What is the minimal sequence of stock `ssh-keygen` invocations that recovers a usable
  credential, including the public half and any certificate?
- Is `ssh-keygen` genuinely ubiquitous across platforms, and are its relevant flags
  stable enough that written instructions age well?

## Output format

Return a **JSON transcript**: an array of objects, one per finding, each with
`cluster` (the number above), `question`, `finding` (prose, precise, no hedging beyond
what the sources support), `confidence` (`high`/`medium`/`low`), and `sources` (array of
URLs). Where you could not establish something within budget, emit a finding with
`confidence: "low"` that says so plainly and points at where the answer would be found.
Do not omit a cluster silently.
