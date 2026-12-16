# Network scope registry

The network scope registry provides stable context for address and service identity.
Its reviewed administrator Settings page and API support scope creation, metadata,
history and archive; they do not assign evidence or run ingestion.

## Identity and lifecycle

- NCT generates an opaque `scope_<uuid>` ID. The ID never comes from a label, CIDR,
  Saved Network, scan target, filename or artifact hash.
- Labels and descriptions are display metadata. Labels use Unicode normalization and
  case folding to prevent confusing duplicate active names. An archived label may be
  reused, but it creates a new ID and never joins the two histories.
- Every edit requires the version the operator saw. Competing edits serialize, so one
  advances the version and the other receives a conflict instead of overwriting it.
- Scope creation, edits and archive write a complete before/after audit record in the
  same transaction. Database triggers prevent scope deletion, ID changes, and audit
  update/deletion. An audit failure rolls the scope change back.
- Archive is permanent in this slice and blocks new evidence. It does not remove or
  change existing endpoints, assessments, receipts, IDs, labels or audit records.

## Evidence enforcement

New assessments require an active registered scope. The active check and evidence
write share one immediate transaction, so an archive racing an assessment produces
one of two complete outcomes: evidence commits before archive, or archive wins and no
evidence rows are created. Database triggers also reject direct assessment/endpoint
inserts for missing or archived scopes.

An exact replay of an assessment already committed remains an idempotent no-op after
archive. A new artifact observation, parser version or assessment in that scope is
rejected. Scope IDs on endpoints and assessments cannot be changed in place.

## Compatibility and remaining gates

Pre-registry scope IDs are retained byte-for-byte as inactive legacy records with an
immutable migration event. The migration does not rebuild or modify entity/receipt
tables and is idempotent. Legacy scopes cannot silently accept new evidence.

Registry management is part of Mission Environment. The former
`/settings/network-scopes` route redirects there. Creating an entry, recording
the active collection review and assigning a retained observation are separate actions.

The [evidence assignment contract](EVIDENCE_SCOPE_ASSIGNMENTS.md) describes
manual Nmap upload assignment, correction history and local processing.
Device collections have their own scope decisions. Mixed-scope artifacts still
require a separately reviewed partition model. Do not infer identity from a CIDR
or Saved Network. The [December 2026 workflow review](NETWORK_SCOPES_REVIEW_2026-12-16.md)
traces the available decisions, view filters and exports across NCT.
