# Entscheidungsliste: TS-Abweichungen seit 0.7.0

Stand 2026-12-13, WWCP_POI.TS `02d9f65`, WWCP_POI3 `75c3ab5`. Die Spezifikation ist in
`docs/audit/SPECIFICATION.md` gepinnt; sie ist byte-gleich mit `75c3ab5:SPECIFICATION.md`.

Grundlage ist das Review der Commits `9a34ab3`, `3411606`, `cdaf339`, `3320cf1`, `d6759f9` und `02d9f65`.
Jeder Punkt unten ist eine Stelle, an der TS und C# verschieden entscheiden oder verschieden formulieren.
Die geltenden Conformance-Vektoren decken keine davon ab, deshalb ist CI grün.

**Regel:** Am Ende entscheiden Spec, C# und TS gleich. Welche Seite nachzieht, ist offen. Pro Punkt gibt es dafür:

- **Spec**: Text in `SPECIFICATION.md` (WWCP_POI), deine Entscheidung.
- **C#**: Patch in WWCP_POI3.
- **Vektor**: in WWCPPOIConformanceTests. Bis C# nachzieht, steht der Vektor mit `knownDeviations` der
  C#-Seite drin, so wie es bei D25 bis D28 war.
- **TS**: Änderung hier.

Die Entscheidungen sind am 2026-12-13 getroffen und stehen im Feld **Entscheidung**.

---

## A. Die Spec deckt TS, C# zieht nach

### P1 Frist von 60 s für einen historischen Kontext
- **TS:** `src/verifier/historicalMeasurements.ts:225`. `assertActive()` wirft „Historical authorization is outside its
  operation deadline“, wenn `clock()` vor `evaluatedAt` oder ab `evaluatedAt + 60 s` liegt.
- **C#:** `Verifier/HistoricalTrustContext.cs:182` setzt `ValidUntil = EvaluatedAt + OperationDeadline` und prüft es nie.
  `HistoricalMeterEvidence.cs:410` kopiert den Wert nur.
- **Spec:** Zeile 2498, „`validUntil` is `evaluatedAt + 60 s`, bounding one verification operation“.
- **Einschätzung:** Die Grenze sichert, dass die Vertrauensentscheidung zu „now“ (aktuelle `trustedIdentityKeyIds`) nicht
  Stunden später noch benutzt wird. Das ist sinnvoll. Das Urteil hängt dabei aber von der Uhr ab. Ein langsamer Browser
  mit großem Archiv kann die Frist überschreiten.
- **Vorschlag:** C# prüft die Frist ebenso. Die Spec sagt ausdrücklich „MUST refuse“, nennt den Wortlaut und sagt, ob
  das Ende der Frist geprüft wird, wenn eine Operation beginnt oder bei jeder Teilprüfung.
- **Aufgaben:** Spec präzisieren · C#-Patch · Vektor (beide Harnesses brauchen dafür eine eingespeiste Uhr) · in TS
  nichts, außer der Wortlaut ändert sich.
- **Entscheidung:** C# zieht nach (2026-12-13). Die Spec präzisiert: MUST refuse, Wortlaut, Zeitpunkt der Prüfung. C# prüft die Frist wie TS, Vektor mit eingespeister Uhr.
- **TS umgesetzt:** Der Wortlaut endet wie in WWCP_POI3 62ca911 mit „!“: „Historical authorization is outside its operation deadline!“.

### P2 Grenze von 2 MiB für eine Trust Transition
- **TS:** `src/verifier/trustTransitions.ts:95`. Gemessen wird die eingerückte UTF-8-Größe, die Meldung lautet
  „Unsupported or excessive trust transition“.
- **C#:** `Verifier/TrustTransition.cs:310`. Gemessen wird `CanonicalJSON.ToUTF8Bytes(json).Length > MaxSize`, die Meldung
  endet auf „…trust transition!“.
- **Spec:** Zeile 2541, „an indented UTF-8 representation exceeding 2 MiB“.
- **Vorschlag:** C# misst eingerückt, wie die Spec es verlangt. Beide nehmen denselben Text.
- **Aufgaben:** C#-Patch · Vektor: eine Transition, kanonisch ≤ 2 MiB und eingerückt > 2 MiB · Wortlaut abgleichen.
- **Entscheidung:** C# zieht nach (2026-12-13). C# misst eingerückt wie die Spec, der Wortlaut wird abgeglichen, dazu ein Vektor.

### P3 `effectiveTree` in einer Precondition
- **TS:** `src/history/preconditions.ts:76` lehnt ab.
- **C#:** `RoamingNetworkPrecondition.TryParse` nimmt an. `EntityETag` (`RoamingNetwork.Preconditions.cs:213`) hasht
  dann das kanonische JSON, die Precondition hält also.
- **Spec:** Zeilen 1236-1237, „A precondition (section 4) names no `effectiveTree` ETag: an entity has none.“ Das ist
  beschreibend, es fehlt ein MUST.
- **Vorschlag:** In die Spec „a reader MUST refuse a precondition naming an `effectiveTree` ETag“ schreiben. C# lehnt
  dann ab, mit gemeinsamem Wortlaut.
- **Aufgaben:** Spec · C#-Patch · Vektor: ein Change Set oder Commit mit einer solchen Precondition.
- **Entscheidung:** MUST in der Spec, C# lehnt ab (2026-12-13), gemeinsamer Wortlaut, Vektor.
- **TS umgesetzt:** Keine Änderung nötig. Im Change Set lehnen TS und WWCP_POI3 62ca911 mit „Invalid precondition {n}!“ ab. Den inneren Text „A precondition names no effectiveTree ETag: an entity has none!“ gibt C# nur beim einzelnen Lesen aus, das TS nicht anbietet.

### P4 Epoch-Recovery: was am Operator sich ändern darf
- **TS:** `src/verifier/epochRecovery.ts:132-138` vergleicht die Operator-Felder bis auf `identityKeys`,
  `keyStatement`, `signingKeyCertificates`, `minConsensus` und `lastChange`.
- **C#:** `EpochRecovery.cs:836-845`. `StripOperatorAndRootLastChange` entfernt den ganzen Operator, also nimmt C# auch
  eine Änderung von `operator.name` oder `created` an.
- **Spec:** Zeilen 3558-3562, „MUST differ from `anchorVersion` **only** in `operator` (`identityKeys`, …,
  `lastChange`)“.
- **Vorschlag:** C# nur die genannten Felder entfernen lassen.
- **Aufgaben:** C#-Patch · Vektor: eine Recovery, die `operator.name` ändert.
- **Entscheidung:** C# zieht nach (2026-12-13), entfernt nur die genannten Operator-Felder, dazu ein Vektor.

### P5 `eMobilityProviderId` einer Reservierung in kanonischer Form
- **TS:** `src/proofs/statusStatement.ts:144` lehnt `DE*EMP` und `DEEMP` ab.
- **C#:** vergleicht `EMobilityProvider_Id.ToString() == text`. `ToString` behält das Eingabeformat
  (`EMobilityProvider_Id.cs:241-243, 528-532`), deshalb nimmt C# beide an.
- **Spec:** Zeile 2400, „written in canonical form (`DE-EMP`)“.
- **Vorschlag:** C# gegen die kanonische Schreibweise vergleichen.
- **Aufgaben:** C#-Patch (eventuell in Styx/WWCP für `EMobilityProvider_Id`) · Vektoren `DE*EMP` und `DEEMP`.
- **Entscheidung:** C# zieht nach (2026-12-13), vergleicht mit der kanonischen Schreibweise, dazu Vektoren.

### P6 Revision 0 einer Genesis, Länge der IDs im Checkpoint-Beweis
- **TS:** `src/history/commit.ts:351-352` lehnt eine Genesis mit einer anderen Revision als 0 schon beim Lesen ab.
  `src/history/checkpoint.ts:300-302` lehnt IDs falscher Länge im Checkpoint-Beweis beim Lesen ab.
- **C#:** `RoamingNetworkCommit.TryParse` prüft die Revision der Genesis nicht, `Genesis(RoamingNetwork)` übernimmt
  `RoamingNetwork.Revision`. `RoamingNetworkCheckpointProof.TryParse` prüft die Länge nicht und scheitert erst bei
  `Verify` mit „does not lead to …“.
- **Spec:** Zeile 622, „0 for a genesis commit“. Für die Länge der IDs nichts Ausdrückliches.
- **Vorschlag:** Revision 0 in C# beim Lesen prüfen. Für die Länge der IDs entweder C# beim Lesen prüfen lassen oder
  TS die Ablehnung bis `Verify` aufschieben lassen, mit dem C#-Text.
- **Aufgaben:** C#-Patch · Vektoren · bei der Länge der IDs eventuell TS.
- **Entscheidung:** Revision 0 prüft C# beim Lesen. TS schiebt die Ablehnung falscher ID-Längen bis `Verify` auf, mit dem C#-Text (2026-12-13).
- **TS umgesetzt:** Die Ablehnung beim Lesen ist entfernt. Eine ID anderer Länge oder Schreibweise führt bei `verify` zu „The proof does not lead to the commits of the checkpoint!“.

---

## B. Die Spec schweigt, TS bringt etwas Neues

### P7 Lücke über 1.000.000 zwischen übergebenen Preisen im Stationsbeweis
- **TS:** `src/verifier/chargingStation.ts:501-503` wirft „The price statement sequence of '…' advances by more than
  1,000,000!“.
- **C#:** `VerifiedChargingStation.cs:332-339` prüft keine Lücke. `MaxPriceStatementSequenceGap` gilt nur beim
  Übernehmen auf dem Server (`History.PriceStatements.cs:680`).
- **Spec:** 12.2 (Zeile 2292) regelt nur den Server.
- **Einschätzung:** Ein Beweis sollte nicht gelten, wenn ein Server die Statements nie übernommen hätte. Das ist
  sinnvoll.
- **Vorschlag:** Die Regel in die Spec beim Stationsbeweis aufnehmen. C# prüft ebenso, Vorlage für den Wortlaut ist
  `History.PriceStatements.cs:682`. Außerdem prüfen, ob dasselbe für Status-Statements gelten soll (Spec Zeile 2410).
- **Aufgaben:** Spec · C#-Patch · Vektor (Sequenz 1 und 2.000.000) · TS-Wortlaut an C# anpassen.
- **Entscheidung:** Spec und C# ziehen nach (2026-12-13). Die Regel kommt in die Spec beim Stationsbeweis, C# prüft ebenso, der Wortlaut folgt `History.PriceStatements.cs:682`, TS übernimmt ihn. Status-Statements werden mitgeprüft.
- **TS umgesetzt:** Die Wortlaute stammen aus WWCP_POI3 62ca911, „The price statement {n} of the {type} '{id}' lies more than 1000000 beyond the one before, {m}!“, für Status-Statements entsprechend. TS prüft jedes Paar wie C#: zuerst die Lücke, dann die Verkettung. D35 ist keine Abweichung, die Session-Preise wählen bei der Lücke in beiden keinen Preis.

### P8 Composite-Meter-Schlüssel (RFC 10073)
- **TS:** `src/crypto/publicKeys.ts:298-300` und `src/verifier/measurementKeys.ts:387-395` nehmen die fünf Profile an
  (MLDSA44-Ed25519 bis MLDSA87-Ed448).
- **C#:** `Verifier/VerifiedMeterKeyBinding.cs:875` lehnt ab mit „Unsupported measurement public key algorithm
  '1.3.6.1.5.5.7.6.39'!“. BouncyCastle 2.7.0 hat keine Klasse für Composite-Schlüssel, C# müsste die SPKI selbst
  zerlegen.
- **Spec:** nennt keine Composite-Schlüssel.
- **Vektoren:** Die Composite-Vektoren erzeugt bisher TS selbst (`tests/build/composite-vectors.mjs`), sie kommen
  nicht aus der Conformance.
- **Einschätzung:** Sinnvoll und zukunftsfest, aber der größte Brocken.
- **Vorschlag:** Spec und C# nachziehen. Bis dahin Conformance-Vektoren mit `knownDeviations` der C#-Seite und eine
  Notiz im CHANGELOG.
- **Aufgaben:** Spec (Schlüsselarten bei Messschlüsseln) · C#-Implementierung · Vektoren in der Conformance.
- **Entscheidung:** Spec und C# ziehen nach (2026-12-13). Bis dahin Conformance-Vektoren mit `knownDeviations` der C#-Seite und eine Notiz im CHANGELOG.
- **TS umgesetzt:** WWCP_POI3 aa474ac nimmt die fünf Profile wie TS an, die Vektoren von WWCPPOIConformanceTests 03f0493 markieren keine Abweichung mehr (D38). Die Notiz im CHANGELOG ist durch diesen Stand ersetzt.

### P9 Long-term checkpoint evidence (`verifyCheckpointEvidenceChain`)
- **TS:** `src/verifier/longTermEvidence.ts`, dazu fünf neue Fehlercodes in `src/errors.ts:42-43`, opt-in.
- **C#:** Es gibt kein Gegenstück. C# kennt nur die Renewal-Verkettung in `CheckpointEvidenceRecord.cs:608/619`.
- **Spec:** nichts.
- **Vorschlag:** Entweder Spec und C# nachziehen, oder es im README und im CHANGELOG ausdrücklich als TS-Erweiterung
  kennzeichnen, außerhalb der Parität.
- **TS-Fehler, behoben:** `decide` in `longTermEvidence.ts` hat jeden Quorum-Fehler zu `EVIDENCE_*` umgeschrieben,
  sobald die Policy eine Signatur verworfen hatte. Jetzt nennt es die Policy nur noch, wenn das Quorum ohne sie erreicht
  worden wäre. Sonst bleibt `CHECKPOINT_QUORUM_NOT_REACHED` bzw. `WITNESS_QUORUM_NOT_REACHED` stehen.
- **Entscheidung:** Spec und C# ziehen nach (2026-12-13), mit Conformance-Vektoren.
- **TS umgesetzt:** Keine Änderung nötig. WWCP_POI3 aa474ac prüft wie TS (`CheckpointEvidenceChain`), mit den TS-Texten und „!“. Die Vektoren `evidenceChains` von WWCPPOIConformanceTests laufen in beiden Implementierungen.

### P10 `verifyTrustedArchiveSegment` und Coverage-Felder
- **TS:** `src/verifier/archiveRedaction.ts:383` ff., mit vier eigenen Meldungen.
- **C#:** `ArchiveRedaction.cs` hat nur `TryRedact` und `TryVerify`.
- **Spec:** nichts.
- **Vorschlag:** wie bei P9.
- **Kein Fehler, nur dokumentiert:** Der Base-Boundary-Checkpoint steht in `authorities`, fehlt aber in
  `verifiedCheckpointIds`. Das ist so gewollt: `verifiedCheckpointIds` nennt die Checkpoints, deren Merkle-Baum mit den
  Commits des Segments abgeglichen wurde. Für den Base-Boundary-Checkpoint baut der Code den früheren Baum ausdrücklich
  nicht nach. `TrustedArchiveSegment.authorities` sagt das jetzt in seinem Kommentar.
- **Entscheidung:** Spec und C# ziehen nach (2026-12-13), mit Conformance-Vektoren.
- **TS umgesetzt:** Keine Änderung nötig. WWCP_POI3 aa474ac prüft wie TS (`TrustedArchiveSegment`, Coverage-Felder in jeder Archivprüfung). Die Vektoren `trustedArchiveSegments` laufen in beiden Implementierungen.

### P11 Verlangte Preis-Veröffentlichung bei Session-Preisen
- **TS:** `verifySessionPriceEvidence` wirft „Required price publication evidence is missing|incomplete|invalid“
  (`src/verifier/sessionPrices.ts:369`). `assessSessionPriceEvidence` wirft nicht, hängt die Diagnose aber auch an
  frühe Fehlerpfade (323-326).
- **C#:** `SessionPriceEvidence.cs:520-521` hängt nur „Required price publication evidence is incomplete“ an und gibt
  das Ergebnis zurück.
- **Spec:** 14.5 führt `publication` als Ergebnisfeld. Ein „MUST fail“ gibt es nur für historische Messungen
  (Zeile 2887).
- **Vorschlag:** `verify…` darf als TS-API werfen. Das Gegenstück zu C# ist `assess…`, und dessen Diagnose muss wie in
  C# lauten, auf denselben Pfaden. Achtung: Der Throw verdeckt einen gleichzeitigen Preisfehler. Besser wäre, zuerst
  den Preisfehler zu werfen.
- **Aufgaben:** TS: Diagnosetext und -pfade wie C#, Reihenfolge der Throws · Vektoren mit `requirePublication` oder
  `requiredWitnesses` (bisher hat keiner der 17 Session-Preis-Vektoren eine solche Policy).
- **Entscheidung:** `verify…` wirft weiter, aber einen gleichzeitigen Preisfehler zuerst. `assess…` gibt dieselbe Diagnose auf denselben Pfaden wie C#. Dazu Vektoren mit einer Policy zur Veröffentlichung (2026-12-13).
- **TS umgesetzt:** Ein Preisfehler wird zuerst gemeldet, `verify…` wirft für die Veröffentlichung nur noch, wenn der Preis hält. Die Diagnose wie in C# gibt es nur bei `requirePublication`, auf den Pfaden, auf denen C# bis zum Ende prüft: ein Preis ist ausgewählt, auch bei einem nicht unterstützten Profil (Vektor `sessionPrice-publication-required-unsupported`, D36).

### P12 Widersprüchliches Feld `algorithm` eines Messschlüssels
- **TS:** `src/verifier/measurementKeys.ts:1128` lehnt ein `algorithm` ab, das nicht zum Schlüssel passt.
- **C#:** `TryParse` (`VerifiedMeterKeyBinding.cs:453` ff.) liest nur `@id`, `key` und `certificateChain` und übergeht
  `algorithm`.
- **Risiko:** C# schreibt eigene Namen (`MeasurementPublicKey.AlgorithmOf`, z. B. `secp256r1`), TS erwartet
  `ECDSA-P256`. Ein Erzeuger mit C#-Namen würde in TS abgelehnt.
- **Vorschlag:** Erst in der Spec die Namen festlegen. Bis dahin baut TS die Prüfung zurück.
- **Entscheidung:** Erst legt die Spec die Namen fest, bis dahin prüft TS das Feld nicht, wie C# (2026-12-13). Danach prüfen beide.
- **TS umgesetzt:** WWCP_POI3 62ca911 nennt die Algorithmen so, wie die Spec es tut (`ECDSA-<curve>`, `EdDSA-Ed25519`, `EdDSA-Ed448`, `ML-DSA-44/65/87`). Damit prüft TS das Feld wieder: Ein anderer Text, eine Zahl oder `null` werden vor der Zertifikatskette als `invalid-key` abgelehnt, mit „The declared measurement key algorithm does not match the key!“ (Vektoren `meterKey-declared-algorithm-*`, D39). Der Text der Spec ist noch Entwurf.

### P13 Gültigkeit des Anker-Zertifikats in `certificateNotBefore`
- **TS:** `src/verifier/measurementKeys.ts:974-975` nimmt `notBefore` des Ankers hinein.
- **C#:** `VerifiedMeterKeyBinding.cs:1231-1234` berücksichtigt nur `notAfter`.
- **Folge:** Nur der ausgegebene Wert unterscheidet sich, nicht das Urteil.
- **Vorschlag:** C# nachziehen (der CHANGELOG nennt es als Absicht) oder TS zurück.
- **Entscheidung:** C# zieht nach (2026-12-13): Beide Grenzen schließen den externen Aussteller ein.

---

## C. TS zurück zu C#

P14 bis P16 baut TS wie vorgeschlagen zurück. Dafür gab es keine eigene Rückfrage, weil C# hier schon die Spec trifft oder die Spec nichts sagt.

### P14 BER: high tag number < 31
- **TS:** `src/crypto/ber.ts:136-138` setzt nur `der = false`, die Meldung lautet dann „…must be DER encoded!“.
- **C#:** BouncyCastle wirft „corrupted stream - high tag number < 31 found“.
- **Vorschlag:** einen `BERError` mit dem BC-Text werfen, wie Zeile 129 es schon für „invalid high tag“ tut.
- **TS umgesetzt:** wie vorgeschlagen.

### P15 Reihenfolge der Prüfungen bei der Epoch-Recovery
- **TS:** `src/verifier/epochRecovery.ts:290-293` prüft das Zeitfenster jetzt vor `TrustContext.create` und `reason`.
- **C#:** `EpochRecovery.cs:366-410` prüft es danach.
- **Folge:** Ein Dokument mit mehreren Fehlern bekommt eine andere Begründung.
- **Vorschlag:** die C#-Reihenfolge wiederherstellen.
- **TS umgesetzt:** wie vorgeschlagen.

### P16 Erneuern eigener Zertifikate: Fehler beim Lesen (plausibel, nachprüfen)
- **TS:** `src/history/apply.ts:2078/2088`. `SigningKeyCertificate.parse` und `cert.verify(rnoIdentity)` werfen eigene
  Fehler.
- **C#:** `OwnSigningKeysHolderOf` liefert dann `null`, also gilt die Quorum-Regel mit „needs signatures by …“.
  `RemoveProperty` behandelt C# als eigene Änderung, TS nicht. Nur TS prüft zusätzlich `roamingNetworkOperatorId`.
- **Vorschlag:** wie C#.
- **TS umgesetzt:** Bestätigt: Ein gefälschtes Zertifikat lehnt erst das Lesen der Version ab, wie in C#.

### P17 Ungültiges UTF-8 in einem JSON-Body
- **TS:** `src/json/parse.ts:98-104` lehnt ab mit „Invalid UTF-8 in JSON document“.
- **C#:** liest Bodies mit `Encoding.UTF8.GetString` (U+FFFD), z. B. `POI_API.Checkpoints.cs:648`.
- **Vorschlag:** passend zu D26 bis D28 entscheiden, entweder TS liest U+FFFD wie Json.NET, oder Spec und C# lehnen ab.
  Ablehnen ist für signierte Daten das Sicherere.
- **Entscheidung:** Spec und C# lehnen ab (2026-12-13). Die Spec schreibt MUST refuse, C# dekodiert strikt, dazu Vektoren. TS bleibt, nur der Wortlaut wird abgeglichen.
- **TS umgesetzt:** Der Wortlaut endet wie in WWCP_POI3 62ca911 mit „!“: „Invalid UTF-8 in JSON document!“.

---

## D. Gleiches Urteil, anderer Wortlaut

| TS | TS-Text | C#-Text |
|---|---|---|
| `src/history/commit.ts:270` | eigener | „A commit must not name a parent twice. (Parameter 'ParentIds')“ (`RoamingNetworkCommit.cs:233`) |
| `src/history/checkpoint.ts:182` | eigener | „A checkpoint has at least its own commit. (Parameter 'CommitsSize')“ (Zeile 340) |
| `src/proofs/priceStatement.ts:395` | eigener | „The price statement {Digest} is one of the roaming network '{id}'!“ (`History.PriceStatements.cs:978`) |
| `src/proofs/statusStatement.ts:454` | eigener | „The status statement {Digest} is one of the roaming network '{id}'!“ (`History.StatusStatements.cs:968`) |

**Entscheidung (2026-12-13):** C# liefert für die beiden ArgumentException-Fälle eine eigene Meldung ohne den Zusatz „(Parameter '…')“, TS übernimmt alle vier C#-Texte.

**TS umgesetzt:** alle vier Texte. Für doppelte Parents und die Größe des Checkpoints gelten die Meldungen aus WWCP_POI3 62ca911, „A commit must not name a parent twice.“ und „A checkpoint has at least its own commit.“

**Vorschlag war:** TS übernimmt die C#-Texte. Bei den beiden ArgumentException-Texten mit „(Parameter '…')“ wäre es
sauberer, wenn C# eine eigene Meldung ohne den Parameter-Zusatz liefert und TS diese übernimmt.

---

## E. Ohne Paritätsbezug, trotzdem vor 0.8.0

Umgesetzt (2026-12-13):

- **Tests sichern den Wortlaut:** Die 38 `toThrow()` in `tests/protocolReview.test.ts`, die drei in
  `tests/authorityReview.test.ts` und die Negativtests in `tests/compositeKeys.test.ts` nennen die Meldung, Schleifen
  über verschiedene Eingaben als Paare aus Eingabe und Meldung. `entityETags` ist darin enthalten.
- **API:** `Checked<T>` mit `reasonCode` steht im CHANGELOG unter „Breaking“. `SignatureConstraint` ist exportiert.
  Die kleinen Codes von `MeasurementKeyError` bleiben, wie WWCP_POI3 und die Vektoren sie nennen; das ist an der Klasse
  und im CHANGELOG dokumentiert. `CompositePublicKey.bytes` ist entfernt.
- **Trace:** Eine Signatur mit einem Schlüssel, der beim Signieren nicht gültig war, heißt `time`, nicht `counted`
  (Test in `tests/verificationTrace.test.ts`).
- **Reproduzierbarkeit:** `.gitattributes` setzt `* text=auto eol=lf`. Im Index lag schon alles in LF, nur die
  Arbeitskopie ändert sich.
- **Nightly:** Der Lauf entspricht dem Gate, mit `audit:check`, `vectors:check`, OpenSSL, Rebuild und Coverage, dazu ein
  generierter Korpus mit dem Datum als Seed (512 Läufe).
- **Spec-Drift:** Der Nightly-Job `specification-drift` vergleicht `docs/audit/SPECIFICATION.md` mit dem
  `SPECIFICATION.md` von WWCP_POI master und zeigt den Diff. Er ist informativ und wird rot, sobald WWCP_POI master
  über die Kopie des Audits hinausgeht.
- **Traceability:** REQ-METER-004 hat einen Positivtest mit `requirePublication`. Dass `audit.mjs` die erwarteten
  Beobachtungen nicht gegen die Tests prüft, ist in `docs/audit/README.md` als Grenze beschrieben.
- **canonicalJSON gegen deterministicCbor:** dokumentiert an beiden Funktionen und im CHANGELOG. Ein Wert aus dem Code
  mit einzelnem Surrogat wird in JSON zu U+FFFD und in CBOR abgelehnt; `parseJSON` liefert so einen Wert nie.
- **CHANGELOG:** Von A bis C ist nichts mehr offen; P8 ist seit WWCP_POI3 aa474ac keine Abweichung mehr. Die Einträge zu U+FFFD und zu den Vektoren
  sind auf den Stand gegenüber 0.7.0 gekürzt.

Spezifikation im Audit (2026-12-13): Die Offline-Kopie ist `SPECIFICATION.md` von WWCP_POI c688bcc, mit den von dir
freigegebenen Texten zu P8 bis P10. Die Prüfbereiche
sind verschoben. Die neuen Regeln sind verknüpft: REQ-JSON-001 (Abschnitt 1), REQ-TREE-010 (4), REQ-PRICE-047 (12.4),
REQ-TIME-001 (13.2) und REQ-TRUST-013 (13.3), dazu neu REQ-METER-073 (14.1, deklarierter Algorithmus) und
REQ-STATUS-023 (14.11, Lücke bei Status-Statements). Zu P8 bis P10 sind REQ-CRYPTO-001 (14.1, Composite-Schlüssel),
REQ-ARCHIVE-001 bis -004 (10.6) und REQ-LTV-001 bis -008 (14.13) verknüpft; REQ-CRYPTO-001 und REQ-LTV-001 bis -006
nennen jetzt die Spezifikation als Quelle, das Ressourcenbudget (-007) und die erneute Prüfung der Ziel-Epoche (-008)
bleiben lokale Ergänzungen. Der Nightly-Job `specification-drift` meldet die nächste
Abweichung.

---

## Reihenfolge

1. Du füllst die Felder „Entscheidung“ aus.
2. Spec-Texte (A, B) in WWCP_POI.
3. Die Conformance legt Vektoren an, mit `knownDeviations` für die Seite, die noch nicht nachgezogen hat.
4. C#-Patches. Die Vektoren verlieren ihre `knownDeviations` auf der C#-Seite.
5. TS: C, D, P1, P3, P6, P7, P11, P12 und P17 sind erledigt, die Vektoren von WWCPPOIConformanceTests 9cf04ce sind gespiegelt.
6. E und die Spezifikation im Audit sind erledigt. Es fehlt Release 0.8.0.
