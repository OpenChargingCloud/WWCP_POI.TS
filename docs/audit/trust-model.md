# Who can establish which claim?

A consumer decides **which network and authorities to trust**. Evidence can establish a binding
under that decision. Downloading a key, a witness recommendation or an internally consistent
chain never records a local approval. All fixture identities and signing seeds are public test data.

## Actors and boundaries

| Party or component | Accepted input and authority | What the relying application still owns |
| --- | --- | --- |
| Local policy owner | Network ID, holder groups, approved identity pins, thresholds, time sources, revocations and witness policies | Authenticate changes and protect local storage. Decide which evidence is mandatory. |
| Distributor, QR code, discovery list or archive | Supplies candidate endpoints, statements and proofs. A trusted curator can authenticate list contents. | Review changes and select anchors separately. Protect availability and prevent rollback of local state. |
| Roaming network operator (RNO) identity holders | A quorum authorizes an operator key statement. Compact succession requires both holder quorums. | Establish organizational independence and keep a trusted starting point. |
| Certified RNO signing keys | Attest a station tree or sign a checkpoint under the applicable statement and time. | Confirm the network and requested station. An attestation can contain incorrect real-world data. |
| Charging station operator (CPO) | Authorized keys sign prices and session assignments or charging documents for the appropriate subject and purpose. | Bind the original signed start to the session and assess each price dimension. |
| Checkpoint witnesses | Locally authorized keys corroborate the checkpoint under the requested witness policy. | Decide how many witnesses to require and retain independent observations. |
| Publication witnesses | Approved organizations attest retrieval of a particular signed price and tariff under a separate time policy. | Verify clock assumptions and organizational separation. Witnessing a checkpoint alone gives no pre-start receipt. |
| Meter and certificate issuers | A selected key or a validated chain links key material to the equipment in the proof. QI-Digital issuer keys authenticate the submitted documents. | Establish the physical identity, issuer competence and applicable scope. Check actual calibration and installation separately. |
| WWCP_POI.TS | Checks the supplied POI evidence and returns bindings, policy outcomes and optional diagnostics. | Keep the exact request, observed state, policy and original evidence for replay. |
| Measurement consumer such as ChargyCore | Uses the returned key for the original signed measurement and checks the measurement format. | Require all signature components, match device and times, and assess plausibility, billing and legal consequences separately. |

## Three decisions to reproduce

1. **Authorize the basis.** A direct `TrustAnchor` grants trust to all its pinned identities.
   When a user has approved only a subset, construct a [TrustContext](../../src/proofs/trustContext.ts)
   with those pins. Count holders once, retain the required quorum and bind the actual signed
   statement. Reconstruct the context after local policy changes. See [trust requirements](traceability.md#req-trust-001).
2. **Check the historical association.** Reconstruct a [historical context](../../src/verifier/historicalMeasurements.ts)
   from current local decisions and a saved reference or verified authority intervals. For each
   original reading select the EVSE, meter and key from an authorized station proof. Reject
   conflicting applicable assignments. Check compromise at the relevant use time. Revoke each affected
   composite identity explicitly if a component is compromised. See [meter requirements](traceability.md#req-meter-002).
3. **Check the extent of publication.** Require commit inclusion and witness thresholds according
   to local policy. For prices, distinguish signed terms, applicability, checkpoint publication,
   independent publication before the signed start and customer consent. Compare authenticated
   heads with retained [observations](../../src/verifier/observedVersions.ts), or with the
   [latest versions seen](../../src/verifier/lastSeenVersions.ts) of a client asking one server at a time. Persist conflicts
   even on refusal. See [publication](traceability.md#req-price-002) and [history](traceability.md#req-history-001).

## Time and state

| Time or state | Source | Use |
| --- | --- | --- |
| Local evaluation and operation clock | Host outside the evidence | Historical permission for one operation, from evaluation inclusive to 60 seconds later exclusive under §13.2. Reevaluate after asynchronous work. |
| Statement or attestation signing time | Signed object | Check authority and compromise at signing. Expiry today alone does not invalidate historical use. |
| Reading times | Original measurements supplied by the consumer | Evaluate each binding, including compromise effective exactly at the reading. Match these times to the signed measurements. |
| Checkpoint time | Signed checkpoint and associated authority | Check the later publication on its own timeline. |
| Receipt observation and signature bounds | Publication witnesses plus locally accepted clock error | Require the upper bound strictly before signed start for a pre-start claim. |
| Elapsed processing time | Monotonic budget clock | Interrupt expensive work. This clock supplies no evidence about the session. |
| Previous heads and conflicts | Protected consumer storage | Detect known contradictions and gaps. Historical inspection must not advance current heads. |

A caller-provided clock can be internally consistent and wrong. A context cannot observe a
withdrawal until the caller supplies fresh local decisions. Keep old policy and the evaluation
instant to reproduce an earlier decision, then rerun under current policy for a present decision.
Label the two results separately.

## Limits of a successful result

A historical association establishes neither independent physical time nor sole or latest
membership. A later checkpoint cannot establish that a price was public before charging.
A Merkle path ties one item to a particular root. A quorum cannot prove that the people
behind the keys acted independently. A verified document cannot establish measurement
accuracy. The consumer must keep absent, unproven, invalid and interrupted checks distinct.

For failure scenarios and residual responsibilities see the [threat model](threat-model.md).
