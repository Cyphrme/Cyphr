# SPEC: Third-Party Key and Commit Inclusion

<!--
  Implementation-domain design record closing issue #19's substance:
  making key and commit inclusion verification portable to a third party
  that never owns or trusts the principal being checked. This document
  does NOT replace SPEC.md; it sits alongside `docs/specs/receipts.md`
  (the trust anchor this design consumes) without editing it.

  The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
  "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" are to be
  interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
  when, they appear in all capitals.
-->

## Domain

**Problem.** A thin client holding only a Principal Root (PR) it trusts by
other means, such as a server's signed tip report, must be able to check
that a key is a member of the principal, or that a commit is in the
principal's log, from values alone: no `Principal`, no store, no tree, no
query against the principal.

**Target system.** Two free functions in `rs/cyphr/src/proof/inclusion.rs`,
re-exported from the crate root, and the prover accessor that feeds the
first:

| Item                                                          | Role                                                        |
| :------------------------------------------------------------ | :---------------------------------------------------------- |
| `Principal::key_opening(tmb, alg) -> KeyOpening` (async)      | prover: what the tip's stored trees disclose for one key    |
| `verify_key_inclusion(key, pr, opening) -> Result<(), _>`     | verifier: the key is a leaf of the Key Tree under `pr`      |
| `verify_transaction_inclusion(pr, size, index, commit, cert)` | verifier: `commit` is commit `index` of the log `pr` closes |

Each verifier takes a `Key` or a bundle, a `PrincipalRoot`, and the proof
material. None takes a `Principal`, a store or a tree. They are tested that
way: `rs/cyphr/tests/inclusion_portability.rs` and
`rs/cyphr-server/tests/inclusion_portability.rs` drop the prover before
verifying.

**Scope boundary.** How the trusted root is obtained is `docs/specs/receipts.md`'s
concern. Equivocation detection and proof-serving endpoints are not
covered (see the roadmap below).

## An opening is the disclosed children, level by level

A state tree is an eml keyed tree (`canonical-kt`). Its opening for a member,
`Tree::opening(store, key, alg)`, is the digest lists along the member's path
in one hash family, bucket first and the root node last. Each list is one
node's children, exactly as `eml::nary_mr` folds them.

The verifier needs `eml::nary_mr` and the family's hasher, and takes no
shape, no index and no intermediate digest from the prover:

1. it computes the member's leaf digest from the typed member (a key's
   thumbprint in its own family, the family's hash of it in any other,
   SPEC 14.2);
2. that digest is a child in the first list; it folds the list;
3. each fold is a child in the next list; it folds that;
4. the last fold equals the root it trusts.

### The key opening

The prover reads `Tree::opening` from the tip's stored trees: it needs the
principal to be the tip of its store, and builds no tree for any other state.

`KeyOpening` is for one family, labelled once (`alg`). The digests are raw
bytes of that family's width.

| Part | What it holds                                        | How the verifier uses it                                    |
| :--- | :--------------------------------------------------- | :---------------------------------------------------------- |
| `kt` | the Key Tree opening of the thumbprint, bucket first | steps 1 to 3, by containment; the last fold is KR           |
| `at` | the Auth Tree root's children                        | child 0 equals KR; the fold is AR                           |
| `st` | the State Tree root's children                       | child 0 equals AR; the fold is SR                           |
| `pt` | the Principal Tree root's children                   | child 0 equals SR; the fold equals the trusted PR's variant |

A role cell is a child of its tree's root at every size: role keys are one
byte (AT `0x00` KR; ST `0x00` AR, `0x01` DR; PT `0x00` SR, `0x01` CR; nonces
under `0x02`), so up to 256 entries the root is one bucket of every entry,
and past 256 a role key is alone under its byte and is promoted. So the
position of KR, AR and SR is fixed by the protocol, not given by the prover,
and a role cell at any other position is refused.

KR needs no independent source: it is the fold of the last `kt` list, and
the chain `at`, `st`, `pt` binds it to the one root that is trusted. Only
the outermost root of the chain needs independent authentication.

**Bounds**, checked before any hashing: a list holds 1 to 257 digests, each
the family's width; `kt` holds 1 to 256 lists. Out of bounds is
`ProofError::Malformed`; an opening that does not fold, or whose family the
trusted root has no variant of, is `ProofError::Refuted`.

**What is proved.** That the thumbprint is a leaf of the Key Tree under
`pr`. A revoked key stays a leaf (SPEC 6.4) and its opening verifies; a
deleted key is removed from the tree, so `key_opening` returns
`Error::UnknownKey` and an opening taken before the deletion is refused
against a later root. A Key Tree nonce of equal bytes would satisfy the
same fold; this is membership of a leaf, not "an active key".

A list of one digest and that digest repeated fold alike (SPEC 3.7: equal
digests collapse), so that single pair of lists is not distinguishable by
the fold and is not an edit of what the list says.

## The certificate's Principal Tree opening

A commit's inclusion is shown by a certificate (`proof::Certificate`,
`proof::verify`), whose every proof is `PR` -(open)-> `CR` -(hop)\*-> terminal.
The opening of `PR` carries the Principal Tree root's children, labelled
once per family by its Coz name:

```text
"pt_children": { "<family>": [bytes] }   // SR at child 0, CR at child 1, then PR nonces
```

It appears in `top`, in `base` (extensions) and in each stitch's opening
(the Principal Tree at the commit before the stitch). The verifier requires
at least two digests and at most 257, each the family's width, and not one digest repeated (it collapses under SPEC 3.7, so it would stand for a single node); folds each
list with `nary_mr`; and requires the fold to equal the pinned PR's variant
in that family. A family the pinned PR does not carry is refused, and a
family it carries that the certificate omits is refused. The Commit Root's
variants are child 1. No cell payload, no key and no tree built by the
verifier are involved; a PR nonce is not visible as a nonce at all, and past
256 nonces they are one digest.

## The binding step

Child 1 of a family's list is that family's EML binding root, not its
member root (the root of its own tree, which the log paths and
consistency proofs reach). Each place a certificate carries a
`pt_children` (`top`, `base`, a stitch's opening) therefore carries a
`binding` beside it:

```text
"binding": {
  "member_roots": [[alg_id, bytes]],          // one per family active at the size
  "alg_epochs":   [[alg_id, [[start, end]]]]  // the committed timeline; end 2^64-1 while open
}
```

The verifier hands these to polydigest's `BindingProof::verify` with each
family's child 1 as its trusted binding root, under that family's own
hash, at the log size the cell belongs to, and reads each family's member
root from `member_roots` only when it passes. A member root a binding root
does not commit to is refused (`Binding`); for the `base` of an extension
that means the log is not an extension of the held root. Verification
folds nothing itself. With one active family the binding root is its
member root (promotion), and the witness is one member root and the
timeline.

`verify_transaction_inclusion` is `proof::verify` pinned at `Root { size, pr }`
with a `Member` claim: one verifier per claim, with no second copy of its
fold. The log half (the commit's transaction root as the leaf at `index`) is
`proof::verify`'s, unchanged.

## `[portability-r-endpoint-deferred]` Ruling: no key-opening HTTP endpoint

`GET /proof` serves commit certificates. A route serving key openings was
considered and is deferred: materialising an arbitrary caller-named principal
needs the genesis the handler has no public way to determine for an arbitrary
`pr`, and an endpoint invites caching, batching and rate-limit concerns this
design does not settle. The delegated prover role (the principal's owner or
the server holding the chain) is satisfied by `key_opening`; an endpoint would
only change who generates the opening, not whether verifying it is portable.
An opening is self-verifying against a tip report the caller fetches
separately, so such a route could return it unsigned.

## Roadmap: not built here

Equivocation detection is a separate design (`docs/specs/receipts.md`'s
roadmap). A key-opening endpoint is deferred per the ruling above.
