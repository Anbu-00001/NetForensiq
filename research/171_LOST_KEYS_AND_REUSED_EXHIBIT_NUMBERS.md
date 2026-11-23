# 171 — A reused exhibit number and a lost key, and why neither now brands an exhibit

Dated 23 Nov 2026. A field audit by a separate AI agent (9 Nov 2026, `prep/` outside the
repository) reproduced two faults that destroyed an exhibit or made the system state, in a hashed
custody log, that an exhibit had been altered when it had not. Both were read in the code before
anything changed. Each fix has tests that are the audit's reproductions, and each test was checked
by removing the fix and watching it fail.

## F-01: a duplicate exhibit number overwrote the sealed copy

**What happened.** `ingest_evidence` copied the upload to `<store>/<exhibit number><suffix>`,
hashed and encrypted it, and only then created the database row, which the unique constraint on
the exhibit number refused. The transaction rolled back the row, not the file. The existing
exhibit's sealed copy now held the new bytes; its next check recorded *INTEGRITY FAILED* and set
the permanent TAMPERED status, and no custody or audit entry mentioned the failed upload. Both the
browser upload and `import_pcap --exhibit` accept a typed number.

**What it does now.**

* A number already in use is refused before the disk is touched, with a message naming the date
  the existing exhibit was sealed.
* The sealed copy is created with `O_CREAT | O_EXCL`. Two requests racing for one number, or a file
  left in the store by an earlier failure (which may be the only copy), are refused rather than
  overwritten.
* If anything fails after that, the files this call created, and only those, are removed.

**Not done.** A failure in the upload's own transaction *after* `ingest_evidence` returns (the
import session failing to be created) rolls back the row and leaves the sealed file; the number
then reads as taken by a file with no exhibit, and the message says so. No tool ships to find
exhibits an earlier version already damaged. The sign is a TAMPERED exhibit whose *INTEGRITY
FAILED* custody entry gives another exhibit's SHA-256 as the computed hash.

## F-02: a lost key was silently replaced

**What happened.** `crypto.load_key(create=True)` generated a key whenever none was found, and
every intake called it. With the key file gone (a disk swap, a restore, or a container recreated
without the `/app/data` volume, which research/170 fixed), the next upload wrote a new key. Every
older exhibit then failed its AES-GCM tag under the new key, and since a wrong key and altered
bytes fail identically, `verify()` set TAMPERED. The anonymous `/api/verify/` page triggered it
too. Before the first upload the status page said the store was "written in the clear", which was
false. The signing key was replaced the same way on the next export, so later packages carried a
fingerprint matching nothing given out before.

**What it does now.**

| Part | Change |
|---|---|
| Key identifier | Each encrypted exhibit records `encryption_key_id`, the first 16 hex digits of SHA-256 over a fixed context and the key. It identifies the key; it is not the key |
| Wrong key | `verify()` compares the identifier with the configured key's before decrypting. A mismatch answers *not checked*, names both identifiers in the custody entry, and leaves the status alone |
| No silent generation | `load_key(create=True)` raises `EvidenceKeyLost` while any exhibit or filed second-opinion report is stored encrypted. Upload answers 422, second-opinion filing 503, `encrypt_evidence_store` a command error; each says to restore the key |
| Status page | With encrypted artefacts and no key it says they cannot be read and intake is refused, not that the store is clear |
| Signing key | `load_private_key(create=True)` raises once a signed package has been exported, which it finds from the custody text every export writes, and names that key's fingerprint prefix |
| Deliberate replacement | `manage.py replace_lost_key evidence\|signing --old-key-is-lost`. Without the flag, or with a key present, it refuses. For the evidence key it writes a `KEY_REPLACED` custody entry on every exhibit sealed under the old key, and marks those with no recorded identifier as sealed under an earlier key, so the new key never judges them |
| Existing exhibits | Migration 0013 records the configured key's identifier on an exhibit only if the first chunk of its stored copy authenticates under that key (at most 1 MiB read each); a tag passing under a wrong key is a 2⁻¹²⁸ event. The others get it at their next successful check |

Altered bytes under the right key still fail and still set TAMPERED; a test holds that.

**What this does not do.** An exhibit sealed before this change, never checked since, whose key is
then lost, has no identifier and will still read TAMPERED if checked under a different key that an
administrator configured by hand without running `replace_lost_key`. The key identifier sits in the
database, so someone with write access could change it to turn a genuine failure into *not
checked*; the same person could already change the recorded hash. The file format is unchanged:
the identifier is not in the ciphertext header.

## Tests

`backend/evidence/tests_key_and_number_loss.py`, 20 tests. Removing the taken-number check and the
exclusive create made 3 of the 4 F-01 tests fail; removing the generation refusal and the key
comparison made 5 of the 12 evidence-key tests fail. `SigningKeyTests` became a database test case,
because generating a key now asks the database whether a package has left.
