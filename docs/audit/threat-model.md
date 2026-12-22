# Threat model for offline and connected verification

The protected decision is what a consumer may say about a station, a key at a reading time, a
published price or a document. The other assets are continuity of retained history, availability
of the verifier and confidentiality of session metadata. See the [trust boundaries](trust-model.md)
and [reverse index of requirements and tests](traceability.md#threat-index).

Assume an untrusted distributor can choose, omit, delay, replay or combine documents. A legitimate
participant may sign false or conflicting statements. A verifier may receive malformed inputs or
lose local state. The baseline assumes an intact application, trustworthy local policy storage and
correct cryptographic primitives. Entries below identify who must handle failures of these assumptions.
Review the affected entries when changing a role, key profile, time source, parser, policy or dependency.
Severity depends on what the integrating application does with the result.

## THR-001

**Substituted infrastructure or authority.** A distributor supplies a different station or a
self-consistent bootstrap for a network it controls. Parse unambiguous input, require local pins,
reconstruct the signed root and check the requested subject. A valid root can still describe
incorrect physical equipment. The operator and app must establish the station identity on site.

## THR-002

**Wrong measurement key.** A genuine key belongs to a different device, time or encoding.
Check the requested EVSE, meter, SPKI or declared format and applicable assignments. Verify
the equipment reference in supporting documents. The consumer must match the original measurement
signature and protect the association between physical meter and serial. A cloned device is outside this proof.

## THR-003

**Compromised or stale authority.** A previously accepted signer is compromised or a local pin
is withdrawn during replay. Apply the local compromise cutoff at each relevant use and rebuild
authorization after policy changes. The caller must distribute and retain authenticated revocation
decisions. An undetected compromise or inaccurate cutoff can still affect results.

## THR-004

**Rollback or selective presentation.** An older signed head may omit a later reassignment.
Check authenticated transitions and compare against retained observations. Preserve unknown
freshness in the UI. The host must persist accepted heads and conflicts across restarts. First use
or loss of state can make a stale but consistent view indistinguishable from the current view.

## THR-005

**Conflicting histories.** Different clients receive different signed heads. Require the selected
checkpoint and witness policies, compare observations and quarantine recorded forks. The operator
needs cross-view reconciliation or independent observations. A client seeing only one branch
cannot determine global consistency, even with an intact renewal chain.

## THR-006

**Inflated quorum or collusion.** Key aliases or repeated signatures may appear to provide several
votes. Enforce the applicable holder or organization grouping and keep independent witness
authorization separate. The policy owner must verify the real organizations behind those labels.
Enough colluding authorized parties can still attest false facts.

## THR-007

**Misleading time.** Device time, witness observation time and verification time may differ.
Check authorization deadlines and the receipt ordering rules. Mark independent measurement time
unproven. The host must establish clock provenance, accuracy and rollback protection. Even a
consistent signed timeline can be offset from physical events.

## THR-008

**Omitted publication or archive data.** A distributor withholds a checkpoint, receipt, commit
or batch. Require publication explicitly where needed and use the trusted archive API for
authenticated coverage. The archive operator must preserve the evidence and its boundaries.
A valid segment alone gives no completeness guarantee for dates outside it.

## THR-009

**Resource exhaustion.** Large documents or many candidate combinations consume CPU and memory.
Enable a shared operation budget, treat interruptions as undecided and cap input before buffering.
A primitive can exceed the cooperative deadline. The host must isolate workers, limit aggregate
load and enforce hard memory and time ceilings where needed. See [limits](../resource-limits.md).

## THR-010

**Algorithm substitution or loss of strength.** A component or CA policy might be mistaken for
authorization of a different key profile. Check full composite encodings, apply CA constraints
separately and inspect the renewal policy. The consumer must verify both OCMF components.
Operators must maintain acceptable profiles over time. Old evidence can outlive an algorithm's strength.

## THR-011

**Build or dependency substitution.** A modified verifier can falsify every local result.
The release engineer must independently obtain the revision and lockfile, check signer identity
and provenance, review dependency changes and compare the delivered package with a controlled
build. Inspect [the package tests](../../tests/build/bundle.test.js) for declared imports and
run the [release checks](../../README.md#publishing). These checks cannot detect every compromised
dependency or compiler. This external release control has no verifier requirement or automatic acceptance verdict.

## THR-012

**Disclosure or reuse of diagnostics.** A trace may be shared as if it authenticated a session.
Use typed results, preserve only necessary metadata and verify the original evidence again.
The integrator must restrict access and retention. Digests, identifiers and timestamps can
still correlate sessions. A serialized trace can be edited freely.
[Signed verification reports](verification-report.md) bind the signer's observations, including
refusals. Pin the signer independently, check the decision and replay with local trust settings.
Full reports contain unredacted input bytes. Protect them like the original records.

## THR-013

**Misrepresented contract or consent.** A valid price for one session is displayed for another,
or publication is presented as acceptance. Check the assignment, start and publication independently
and display the consent outcome separately. The app must establish the start association and
protect the user interaction. A signature alone cannot establish what the customer actually saw.

## THR-014

**Misleading metrological documents.** A valid certificate may refer to a different model,
issuer or unit, or be presented without its supporting chain. Bind the target, require the relevant
documents and expose partial review. The relying party must establish issuer competence and
inspect the physical installation. Bundle verification cannot determine actual measurement error.
