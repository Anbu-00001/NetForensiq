# 173 — The other 58 findings, 15 improvements, and what was left from earlier reviews

Dated 29 Dec 2026. The audit of 28 Dec (made by an AI agent, kept outside the repository) reported
65 faults. Seven were fixed the same day ([172](172_INTACT_WHEN_IT_WAS_NOT.md)). This note covers
the other 58, the 15 improvements it proposed, and the older findings that could be closed with
them. No person other than the author has reviewed any of it.

## The 58

| Area | Audit no. | What it does now |
|---|---|---|
| Exhibits and keys | 5, 54, 55, 56, 61 | A wrong key is "not checked", never "altered". Every status change has a custody entry. Encryption switched off no longer hides the key from readers. Temporary names cannot meet an exhibit's. Exhibit numbers are looked up exactly |
| Certificates and letters | 21, 22, 39, 40, 41, 59, 60 | The forwarding letter describes only examinations on record. A report over an unfinished capture says so and claims nothing. A complete certificate cannot be signed again. A missing document is a 409, not a new document. Reading a letter as a viewer writes nothing. A removed officer is named by badge |
| Packages and verifiers | 4, 8, 44, 45 | An exhibit that was not checked is reported as not checked. Both verifiers read the same strict table of shapes and are compared on 114 packages. The page clears the last verdict before reading the next file, and its address is no longer cached for a year |
| Reading captures | 11, 12, 13, 24, 25, 26, 30, 57, 62 | What could not be read is counted and printed on every output. The end that opened a connection is recorded, not guessed from the order of the addresses. Repeated SYNs count once. A ClientHello in several segments is read. PostgreSQL accepts what SQLite does, and paging has a fixed order |
| Rules | 27, 28, 29, 49, 52, 58 | The scan finding counts refused probes. The exfiltration rule needs the bytes to leave. A mistyped monitored network is refused. A feed row that names a shared host or a whole public suffix is not matched against everybody. Dismissed findings do not describe a host |
| Decisions on findings | 16, 17 | A decision follows its own finding only, and survives a live window unless the severity rises |
| Live capture | 20, 35, 36, 37, 38 | A capture can be recorded and sealed. States, alerts and counts are right after a crash or a stop. Each window adds rows instead of rewriting them. Hashing and encrypting happen outside the write lock |
| APK engine 2.1 | 14, 15 | A manifest too large to read in full is reported as partly read, and such an app cannot be called clean. Only the newest signature scheme's certificate says who signed |
| Interface | 18, 31, 32, 33, 34, 64 | The examiner countersigns, and nobody is shown a form that must fail. Lists are paged and searched. A lost answer after an upload is looked up. The session renews itself. Failures are shown |
| Accounts and input | 42, 43, 53 | Withdrawn accounts read nothing. The audit log names who approved. Malformed requests get a 400 |
| Deployment and integrations | 19, 23, 46, 47, 48, 50, 51, 63 | Threads and time-outs keep idle connections from stopping the server. An update is applied whole or not at all. The offline PostgreSQL route needs no network. SIEM records survive control characters, and Wazuh levels follow the severity. Deletions in `/admin/` are audited |
| Documents | 65 | README, RUN_OFFLINE, SECURITY and the verifier's README corrected |

## The improvements

1. CI jobs for PostgreSQL, the browser tests and the verifier's own browser test.
2. Browser tests as examiner and viewer, and for refused, failed and lost answers.
3. The placeholder `SECRET_KEY` is refused.
4. One strict package schema, shared vectors.
5. "What was not read" on every capture.
6. Paging and search.
7. The complete APK report is kept and can be opened by every role that may read the exhibit.
8. `backup_lab`, `restore_lab`, `reset_lab`.
9. A warning when the same bytes are sealed twice, and a field for the hash noted at the scene. A
   file that does not match that hash is refused.
10. Dismissed findings are left out of summaries and exports, and listed in the report.
11. Database triggers on the custody log; the log's end printed on what leaves the laboratory.
12. A newer version of a feed retires the older one.
13. Live and phone captures can be sealed.
14. A page for cases, with their officers.
15. `CASE_ACCESS=assigned`.

## From the earlier reviews

| Finding | What it does now |
|---|---|
| F-04, F-06 | Nothing is ticked on the form that nobody declared. Only an administrator can make a non-examiner the expert on a case, and clearance changes are audited |
| F-07 (part) | An origin *Produced*, for what a provider or a bank hands over |
| F-08 | Gujarati and Hindi print, joined, in all three PDFs. What cannot be printed is written as its code |
| F-09 | Every analysis is a custody entry with the version, the rule table's hash and a digest of the findings. The report prints it, and says so if the findings differ from it |
| F-11 (part) | Contradictory times are pointed out. Numbers carry the date in India. The screen says IST |
| F-12 | A replaced certificate document is not signed for in a package. Computed rows cannot be edited in `/admin/` |
| F-13 | Hand-overs are entries, and a received exhibit's log can name the end of the sender's, from the signed package |
| F-14, F-24 (part) | Badges use English letters and digits, cannot differ from another only by case or punctuation, and are not given out again once in a custody log |
| F-15 | The sealed file and its name are flushed to disk; SQLite runs with `synchronous=FULL` |
| F-20 | Working copies are locked while in use, and ones left by a killed process are deleted at start and before each import |
| F-21 | `createsuperuser` makes an administrator who can sign in |
| L2, L5, L8 | Case edits keep the old values in the audit log. A file carrying our own encryption header is refused while encryption is off. `tools/merge_baselines.py` exists |

## Why HarfBuzz is called directly

ReportLab prints Gujarati letters one after another unless the `uharfbuzz` package is installed, and
joined letters then come out in pieces. `uharfbuzz` is Apache-2.0. The web process also loads scapy,
which is GPL-2.0-only, and this project keeps those two licences in separate processes. HarfBuzz is
MIT, and a copy is inside the Pillow wheel ReportLab already needs, so `evidence/pdf_text.py` calls
that copy through `ctypes`. The output was compared by eye with the same words in Chromium. On a
machine with no HarfBuzz the letters print unjoined.

## Measured again

**Network rules.** The changes to how captures are read and to four rules make the September rates
wrong, so all 91 captures (44 ordinary, 47 attacks) were run again on 29 Dec 2026 with
`scripts/measure_rule_base_rates.py`. Captures it fired on, before and after:

| Rule | 22 ordinary | 8 attacks | all 44 ordinary | all 47 attacks |
|---|---:|---:|---:|---:|
| `RECON_PORT_SCAN` | 2 → 0 | 4 → 4 | 5 → 3 | 4 → 4 |
| `ICMP_TUNNEL_OVERSIZED` | 2 → 0 | 1 → 0 | 2 → 0 | 3 → 0 |
| `EXFIL_VOLUME_ASYMMETRY` | 8 → 7 | 1 → 0 | 17 → 13 | 16 → 14 |
| `C2_BEACON_PERIODIC` | 4 → 5 | 0 → 0 | 7 → 8 | 8 → 10 |
| `ANOMALY_STATISTICAL` | 22 → 21 | 4 → 4 | 41 → 40 | 29 → 29 |

The other rules did not move. The differences on the first 30 captures were checked by counting packets
directly, without the engine:

* The two scan findings were wrong. In CTU-Normal-32 the host failed on 181 host and port pairs, not
  the 619 reported; in CTU-Normal-28 on 104, not 250. The threshold for an internal host is 250.
* The ICMP findings were error messages (types 3 and 11), in both ordinary captures and in the Mirai one.
  The rule has now fired on no capture at all. Only constructed packets show that it works.
* The exfiltration finding in the wrccdc exercise was between two internal addresses. In that capture
  184,113 of 399,964 frames repeat the one before; its flows fell from 117,498 to 58,788, against
  56,471 TCP connections counted directly.

**What the engine does with this.** A rule that fires on no ordinary capture may count towards the
CRITICAL finding. By the first 22 captures alone the scan rule would now qualify, and on the 44 it does
not. So the table carries both counts, and the larger one can take that vote away but never give it. A
rule that has fired on nothing has no vote either, except the feed lookup. No rule gained a vote.
`EXFIL_VOLUME_ASYMMETRY` is now shown at LOW, by the existing rule for one that fires on ordinary
traffic and on none of the 8 attacks. On the larger set it fires on 30% of both.

**APK engine 2.1.0.** Two of the fixes change what the APK engine says, and the published detection figure came
from 2.0.0. So the held-out, blind and fresh legitimate sets were examined again on 29 Dec 2026, in the
same container with no network. All 300 verdicts were the same: 116 of 200 malicious samples reached a
tier, and 0 of 89 examined legitimate apps. One of the 11 apps that could not be examined ran into the
15-minute limit this time instead of the engine's own. The 200 samples the rules were written from were
not run again.

## What to do on an existing installation

* Back up first, then run `manage.py migrate`.
* Set `SECRET_KEY` if it still holds the placeholder. The server will not start with it.
* Captures imported earlier keep their stored ends and counts. Import the exhibit into a new session
  to have it read by the new code.
* Exhibits taken in earlier keep the device type *computer*, which was a default nobody chose.
* Findings made earlier have no analysis entry. The report says so until the rules are run again.
* A signed package holding an unchecked exhibit reads as a failure on a verifier page from before
  this date. Give the recipient the current page.

## Not done

F-19 (disposal and retention), F-23 (large exhibits decrypted whole on every check; other file types
only from the command line), the rest of F-07, F-11 and F-24, M5 (keys beside the data unless they
are set in the environment), M10 (an uploaded APK is parsed outside the container used for the
corpus), M6 to M9 (stated in the README's limitations).

## Tests

On 29 Dec 2026, on the author's laptop:

* Backend on SQLite: 1146 tests pass, 1 of them skipped (it only runs to regenerate fixtures).
* Backend on PostgreSQL 16: 1135 pass. The 11 tests added after that run are 9 for live recording, feeds
  and dismissed findings, which pass there on their own, and 2 for the rate table, which were run on
  SQLite only.
* Browser: 87 tests, 86 pass and 1 is skipped. Verifier: 29 tests, 28 pass and 1 is skipped.
* CI on GitHub, first run on 30 Dec 2026: backend, PostgreSQL, verifier and offline bundle passed. The
  browser job did not start its tests: Vite listened on another address than the one they waited for,
  now pinned. The informational dependency job lists CVE-2026-137940 in Pillow, which has no fixed
  release; it needs `ImageMath`, which nothing here calls.
