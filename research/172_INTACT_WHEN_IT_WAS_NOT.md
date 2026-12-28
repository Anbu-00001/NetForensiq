# 172 — Seven faults that made evidence look intact, or put it at risk

Dated 28 Dec 2026. An audit by a separate AI agent (`prep/` outside the repository) reported 65 new
faults. This note covers seven of them, numbered as in that report: 1, 2, 3, 6, 7, 9 and 10. Each
was read in the code before anything changed. The other 58 are open.

| # | What happened | What it does now |
|---|---|---|
| 1 | A certificate request checked the exhibit inside the transaction that issues the certificate. On a failed check, the refusal rolled back the *Integrity check FAILED* status just saved. The exhibit went on reading as sealed, with nothing in the custody or audit log | The check runs first, on its own. A failed or impossible check is entered in the custody log and the audit log, then the certificate is refused. Countersigning Part B does the same. The rest is still all or nothing |
| 2 | `record_custody` overwrote the recorded end of a log without comparing it with the log. If the last entries had been deleted, the next entry hid it, and the certificate and package then said intact | The two are compared first. A mismatch goes in as a `log_gap` entry stating both ends, and a log holding one never verifies again: not in the application, on the certificate, or in either package verifier. Deleting that entry is another removal from the end, and is marked again |
| 3 | The certificate's custody annexure printed each entry's label without its detail. Every check has the label "Integrity verified", including those that failed or were never made | The detail is printed under the label, and the label is now "Integrity check" |
| 6 | Settings looked for `test` anywhere on the command line, so `import_pcap x.pcap --case test` sealed the exhibit into the test suite's temporary store and deleted it on exit | Only `manage.py test` counts |
| 7 | The evidence page showed "Sealed — hash verified" for every sealed exhibit, and kept it when a check could not be made or the request failed | The label is "Sealed", with the time the hash last matched beside it. The result of a check is shown in words, and *not checked* says it is not a pass. After a refused certificate the exhibit's status is read again |
| 9 | `build_offline_bundle.sh` packed the evidence key, the signing key, the list of trusted publishers and database backups. It had also been unable to finish since 2 Oct, because it took licence URLs in `nfverify.html` for external loads, which hid the leak | All four are excluded, and the build stops if any is found in the staged tree. HTML is now checked for things that load, as JavaScript already was. CI builds a bundle with dummy keys planted |
| 10 | `RUN_OFFLINE.md` gave steps to "reset the case data but keep the sealed exhibits". They deleted the exhibits' records, custody logs and signing key, and sometimes the evidence key | The guide says the two volumes are one record, gives a backup of both, and then deletes both |

## What to check on an existing installation

* Run `manage.py migrate`. Migration 0014 changes labels only.
* **If an offline bundle was ever built from a directory holding real keys and given to anyone,
  treat both keys as disclosed.**
* A refused certificate before this date may have hidden a failed check. Pressing *Re-verify
  integrity* on an exhibit records the outcome now.
* A log shortened before this date, and added to since, cannot be told apart from a whole one by
  this change. Compare it with the end of the log printed on an earlier certificate or package.
* Certificates already issued are not redrawn. One issued earlier may read "Integrity verified"
  beside a check that failed; the custody register shows the detail.
* The verifier page changed, so its published SHA-256 did too. A copy downloaded earlier shows a
  `log_gap` entry in the log but does not fail it.

## What this does not do

Someone who can write to the database can still move the recorded end to match a shortened log, or
rebuild the whole log. The anchors outside it are the end of the log printed on each certificate and
carried in each signed package. The package's own wording for an exhibit that could not be checked
(audit no. 4) is unchanged and still wrong: it says the file did not match.

## Tests

`backend/evidence/tests_audit_dec28.py`, 18 tests. Against the code as it was, 14 fail; the other
four hold behaviour that was already right. The audit's own reproductions for 1, 2 and 3 pass.
The shared cases on which the Python and JavaScript verifiers must agree are now 21. Three browser
tests cover 7. For 9, a bundle was built from a copy with dummy keys, a trust list and database files
planted: none was in the archive, and a build whose page loaded an outside stylesheet was refused.
The backup commands for 10 were run on throwaway volumes.
