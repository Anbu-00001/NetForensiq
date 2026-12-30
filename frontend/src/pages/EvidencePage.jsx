// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Box, Typography, Chip, Button, CircularProgress, Alert, Collapse, MenuItem, TextField,
} from '@mui/material';
import Sidebar from '../components/layout/Sidebar';
import ClassificationBanner, { BANNER_HEIGHT } from '../components/layout/ClassificationBanner';
import TopBar from '../components/layout/TopBar';
import ListControls from '../components/common/ListControls';
import HandoverPanel from '../components/evidence/HandoverPanel';
import {
  listEvidence, getEvidence, getCustodyChain, verifyEvidence, unwrap, formatBytes,
  downloadCasePackage,
  listCertificatesFor, issueCertificate, signCertificatePartB, downloadCertificatePdf,
} from '../services/forensics';
import { useCurrentUser, canActOnEvidence } from '../services/session';
import { describeError } from '../services/api';
import { GUJARATI } from '../i18n/gujarati';
import { ist } from '../utils/time';
import { visible } from '../utils/visible';

const STATUS_STYLE = {
  // Not "hash verified": the status does not say when the hash was last checked.
  // The line under the exhibit number does.
  sealed: { color: '#1B6E3C', label: 'Sealed' },
  tampered: { color: '#B3261E', label: 'INTEGRITY FAILED' },
  archived: { color: '#5F656D', label: 'Archived' },
};

/**
 * What to tell the officer about a check they just asked for. `verified` has
 * three values, and null (not checked) must never look like a pass.
 */
function describeCheck(result) {
  if (result.verified === true) {
    return result.status === 'tampered'
      ? { severity: 'warning', text: 'The stored copy matches its sealed SHA-256 now, but an earlier check failed, so the exhibit stays marked.' }
      : { severity: 'success', text: 'Checked just now: the stored copy matches its sealed SHA-256.' };
  }
  if (result.verified === false) {
    return { severity: 'error', text: 'The stored copy does NOT match its sealed SHA-256.' };
  }
  return {
    severity: 'warning',
    text: `Not checked: ${result.unchecked_reason || 'the stored copy could not be read'}. This is not a pass.`,
  };
}

function Hash({ label, value }) {
  return (
    <Box sx={{ mb: 0.8 }}>
      <Typography sx={{ fontSize: 10.5, textTransform: 'uppercase', letterSpacing: 0.6,
        color: '#5A6068' }}>
        {label}
      </Typography>
      <Typography sx={{ fontSize: 11.5, fontFamily: 'monospace', color: '#111315',
        wordBreak: 'break-all' }}>
        {value || '—'}
      </Typography>
    </Box>
  );
}

/**
 * Certificates under BSA s.63(4)(c) for one exhibit.
 *
 * The two parts are deliberately separate actions. s.63(4) requires the person
 * in charge of the device AND an expert, so a certificate signed by one
 * account is incomplete and is shown as a draft until countersigned.
 */
function CertificatePanel({ record, certificates, onChanged, onRefused, canAct, user }) {
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [expert, setExpert] = useState({ name: '', designation: '', qualification: '' });
  const [partA, setPartA] = useState({ name: '', designation: '', organisation: '', relationship: '' });
  const [showPartA, setShowPartA] = useState(false);

  const mine = (certificates ?? []).filter((c) => c.evidence === record.id);

  const run = async (key, fn) => {
    setBusy(key);
    setError('');
    try {
      await fn();
      await onChanged();
    } catch (e) {
      setError(describeError(e, 'The request did not complete.'));
      // A refusal can mean the integrity check failed and the exhibit is now
      // marked altered; without this the card would go on saying "Sealed".
      await onRefused();
    } finally {
      setBusy('');
    }
  };

  return (
    <Box sx={{ mt: 2, pt: 1.5, borderTop: '1px solid #E2E5E9' }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1, flexWrap: 'wrap' }}>
        <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: '#111315' }}>
          Section 63 certificates
        </Typography>
        <Box sx={{ flexGrow: 1 }} />
        {canAct ? (
          <Button
            size="small" variant="outlined" disabled={busy === 'issue'}
            onClick={() => setShowPartA((v) => !v)}
            sx={{ fontSize: 11.5, borderColor: 'rgba(27,110,60,0.4)', color: '#1B6E3C' }}
          >
            {showPartA ? 'Cancel' : 'Issue certificate (Part A)'}
          </Button>
        ) : (
          <Typography sx={{ fontSize: 11.5, color: '#5A6068' }}>
            Issuing a certificate requires Investigator clearance
          </Typography>
        )}
      </Box>

      {/*
        Part A is a statutory declaration. It used to be issued by a single
        click sending an empty body, which recorded the officer as having
        solemnly affirmed something they were never shown and never filled in.
        The declaration is now displayed and the Schedule's fields collected
        before anything is signed.
      */}
      <Collapse in={showPartA}>
        <Box sx={{
          p: 1.5, mb: 1.5, borderRadius: 1.5,
          backgroundColor: '#ECEEF1',
          border: '1px solid rgba(27,110,60,0.25)',
        }}>
          <Typography sx={{
            fontSize: 11.5, lineHeight: 1.6, color: '#2B3138', mb: 1.2,
          }}>
            You are about to affirm, under THE SCHEDULE to the Bharatiya Sakshya
            Adhiniyam 2023, that you produced this electronic record from a device
            under your lawful control, that it was working properly, and that the
            hash values recorded are those of the record produced. Your name is
            printed on Part A of the certificate.
          </Typography>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
            {['name', 'designation', 'organisation'].map((field) => (
              <TextField
                key={field} size="small"
                placeholder={`Your ${field}`}
                value={partA[field]}
                onChange={(e) => setPartA({ ...partA, [field]: e.target.value })}
                sx={{
                  flexGrow: 1, minWidth: 130,
                  '& .MuiInputBase-input': { fontSize: 12, color: '#111315' },
                  '& .MuiOutlinedInput-notchedOutline': {
                    borderColor: '#C7CCD2',
                  },
                }}
              />
            ))}
            <TextField
              select size="small" value={partA.relationship}
              onChange={(ev) => setPartA({ ...partA, relationship: ev.target.value })}
              slotProps={{
                select: { displayEmpty: true, 'aria-label': 'The device was, by you' },
              }}
              sx={{ minWidth: 190, '& .MuiInputBase-input': { fontSize: 12, color: '#111315' } }}
            >
              <MenuItem value="" sx={{ fontSize: 12 }}>The device was… (tick by hand)</MenuItem>
              {['owned', 'maintained', 'managed', 'operated'].map((value) => (
                <MenuItem key={value} value={value} sx={{ fontSize: 12 }}>{`${value} by me`}</MenuItem>
              ))}
            </TextField>
            <Button
              size="small" variant="outlined"
              disabled={busy === 'issue' || !partA.name.trim()}
              onClick={() => run('issue', async () => {
                await issueCertificate(record.id, {
                  part_a_name: partA.name,
                  part_a_designation: partA.designation,
                  part_a_organisation: partA.organisation,
                  part_a_relationship: partA.relationship,
                });
                setShowPartA(false);
              })}
              sx={{ fontSize: 11.5, borderColor: 'rgba(27,110,60,0.5)', color: '#1B6E3C' }}
            >
              {busy === 'issue' ? 'Signing…' : 'Affirm and sign Part A'}
            </Button>
          </Box>
        </Box>
      </Collapse>

      {error && <Alert severity="error" sx={{ mb: 1.5, fontSize: 12 }}>{error}</Alert>}

      {certificates === null ? (
        <Typography sx={{ fontSize: 12, color: '#8A6100' }}>
          The certificates could not be read, so it is not known whether any was issued.
        </Typography>
      ) : !mine.length ? (
        <Typography sx={{ fontSize: 12, color: '#5A6068' }}>
          None issued. Issuing re-verifies the hash first and refuses if it no longer matches.
        </Typography>
      ) : mine.map((c) => (
        <Box key={c.id} sx={{
          p: 1.5, mb: 1, borderRadius: 1.5,
          backgroundColor: '#ECEEF1',
          border: '1px solid #E2E5E9',
        }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2, flexWrap: 'wrap' }}>
            <Typography sx={{ fontSize: 12.5, fontFamily: 'monospace', color: '#111315' }}>
              {c.reference}
            </Typography>
            <Chip
              label={c.is_complete ? 'Both parts signed' : 'DRAFT — Part B unsigned'}
              size="small"
              sx={{
                fontSize: 10.5,
                backgroundColor: c.is_complete ? 'rgba(27,110,60,0.15)' : 'rgba(138,97,0,0.15)',
                color: c.is_complete ? '#1B6E3C' : '#8A6100',
              }}
            />
            <Box sx={{ flexGrow: 1 }} />
            <Button
              size="small" disabled={busy === `pdf${c.id}`}
              onClick={() => run(`pdf${c.id}`, () => downloadCertificatePdf(c.id, c.reference))}
              sx={{ fontSize: 11.5, color: '#076E7C' }}
            >
              Download PDF
            </Button>
          </Box>

          {!c.is_complete && !c.may_countersign && c.part_a_user !== user?.id && (
            <Typography sx={{ fontSize: 11.5, color: '#5A6068', mt: 0.8 }}>
              Part B is signed by the FSL examiner.
            </Typography>
          )}
          {!c.is_complete && c.part_a_user === user?.id && (
            <Typography sx={{ fontSize: 11.5, color: '#5A6068', mt: 0.8 }}>
              You signed Part A. Part B is signed by the FSL examiner: section 63(4) requires
              a different person.
            </Typography>
          )}
          {!c.is_complete && c.may_countersign && (
            <Box sx={{ mt: 1.2, display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
              {['name', 'designation', 'qualification'].map((field) => (
                <TextField
                  key={field} size="small"
                  placeholder={`Expert ${field}`}
                  value={expert[field]}
                  onChange={(e) => setExpert({ ...expert, [field]: e.target.value })}
                  sx={{
                    flexGrow: 1, minWidth: 130,
                    '& .MuiInputBase-input': { fontSize: 12, color: '#111315' },
                    '& .MuiOutlinedInput-notchedOutline': {
                      borderColor: '#C7CCD2',
                    },
                  }}
                />
              ))}
              <Button
                size="small" variant="outlined" disabled={busy === `sign${c.id}`}
                onClick={() => run(`sign${c.id}`, () => signCertificatePartB(c.id, {
                  part_b_name: expert.name,
                  part_b_designation: expert.designation,
                  part_b_qualification: expert.qualification,
                }))}
                sx={{ fontSize: 11.5, borderColor: 'rgba(138,97,0,0.5)', color: '#8A6100' }}
              >
                Countersign Part B
              </Button>
            </Box>
          )}
        </Box>
      ))}
    </Box>
  );
}

function ExhibitCard({ record, onUpdated, certificates, onCertificatesChanged, canAct, user }) {
  const [chain, setChain] = useState(null);
  const [chainError, setChainError] = useState('');
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [check, setCheck] = useState(null);
  // Falling back to STATUS_STYLE.archived labelled an unrecognised integrity
  // state with the definite word "Archived". Mislabelling an exhibit's
  // integrity is the one thing this page must never do quietly.
  const style = STATUS_STYLE[record.status] ?? {
    label: `Unrecognised status: ${record.status ?? 'none'}`,
    color: '#8A6100',
  };

  const toggle = async () => {
    const next = !open;
    setOpen(next);
    if (next && !chain) {
      setChainError('');
      try {
        setChain(await getCustodyChain(record.id));
      } catch (err) {
        setChainError(describeError(err, 'The chain of custody could not be read.'));
      }
    }
  };

  const runVerify = async () => {
    setBusy(true);
    setCheck(null);
    try {
      const result = await verifyEvidence(record.id);
      onUpdated({
        ...record, status: result.status, last_verified_at: result.last_verified_at,
      });
      setCheck(describeCheck(result));
    } catch (err) {
      setCheck({
        severity: 'error',
        text: `The check did not complete, so nothing is known about this exhibit's integrity now. ${describeError(err)}`,
      });
      setBusy(false);
      return;
    }
    try {
      setChain(await getCustodyChain(record.id));
    } catch {
      // The check itself succeeded and is shown. Drop the stale log so that
      // opening it fetches it again.
      setChain(null);
    } finally {
      setBusy(false);
    }
  };

  const reloadChain = async () => {
    try {
      setChain(await getCustodyChain(record.id));
    } catch (err) {
      setChainError(describeError(err, 'The chain of custody could not be read.'));
    }
  };

  const refreshRecord = async () => {
    try {
      onUpdated(await getEvidence(record.id));
    } catch {
      setCheck({
        severity: 'warning',
        text: 'This exhibit\'s current status could not be read. Reload the page before relying on it.',
      });
    }
  };

  // The signing key's fingerprint, shown beside the download: it is what the
  // recipient compares against, so it must not only live inside the package.
  const [exported, setExported] = useState('');
  const [exportError, setExportError] = useState('');
  const runExport = async () => {
    setBusy(true);
    setExportError('');
    try {
      setExported(await downloadCasePackage(record.id, record.exhibit_number));
      // The export is itself a custody entry, so the chain has moved on.
      if (open) setChain(await getCustodyChain(record.id));
    } catch (err) {
      setExportError(describeError(err, 'The package could not be exported.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box sx={{
      mb: 2, borderRadius: 2, overflow: 'hidden',
      border: '1px solid #E2E5E9',
      backgroundColor: '#F4F5F7',
      borderLeft: `3px solid ${style.color}`,
    }}>
      <Box sx={{ p: 2 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1.5, flexWrap: 'wrap' }}>
          <Typography sx={{ fontSize: 15, fontWeight: 700, color: '#111315',
            fontFamily: 'monospace' }}>
            {record.exhibit_number}
          </Typography>
          <Chip label={style.label} size="small" sx={{
            backgroundColor: `${style.color}22`, color: style.color,
            fontSize: 11, fontWeight: 600,
          }} />
          <Box sx={{ flexGrow: 1 }} />
          {canAct && (
            <Button size="small" variant="outlined" disabled={busy} onClick={runVerify}
              sx={{ fontSize: 11.5, borderColor: 'rgba(7,110,124,0.45)', color: '#076E7C' }}>
              {busy ? 'Working…' : 'Re-verify integrity'}
            </Button>
          )}
          {canAct && (
            <Button size="small" variant="outlined" disabled={busy} onClick={runExport}
              sx={{ fontSize: 11.5, borderColor: 'rgba(7,110,124,0.45)', color: '#076E7C' }}>
              Export signed package
            </Button>
          )}
          <Button size="small" onClick={toggle}
            sx={{ fontSize: 11.5, color: '#5A6068' }}>
            {open ? 'Hide' : 'Show'} chain of custody
          </Button>
        </Box>

        {check && <Alert severity={check.severity} sx={{ mb: 1.5, fontSize: 12 }}>{check.text}</Alert>}
        {exportError && <Alert severity="error" sx={{ mb: 1.5, fontSize: 12 }}>{exportError}</Alert>}
        {exported && (
          <Alert severity="info" sx={{ mb: 1.5, fontSize: 12 }}>
            Package saved and recorded in the custody log. Signed with key{' '}
            <Box component="span" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
              {exported.match(/.{1,8}/g)?.join(' ')}
            </Box>
            . Give the recipient this fingerprint by another route — a printed certificate
            or a phone call — so they can confirm who signed it. They check the file with{' '}
            <a href="/nfverify.html" target="_blank" rel="noreferrer">the offline verifier</a>.
          </Alert>
        )}

        <Typography sx={{ fontSize: 12.5, color: '#5A6068', mb: 1.5 }}>
          {visible(record.original_filename)} · {formatBytes(record.file_size_bytes)}
          {record.case_number ? ` · case ${record.case_number}`
            : record.case_reference ? ` · case ${record.case_reference}` : ''}
          {record.status === 'sealed' && (record.last_verified_at
            ? ` · hash last matched ${ist(record.last_verified_at)}`
            : ' · no hash check recorded')}
        </Typography>

        {/*
          Where the bytes came from. A generated capture and a seized one are
          byte-identical once sealed — same hash, same custody chain, same
          certificate — so the register has to say which it is holding or the
          two are indistinguishable to anyone reading it.
        */}
        <Box sx={{
          mb: 1.5, px: 1.2, py: 0.9, borderRadius: 1.2,
          border: `1px solid ${record.is_demonstration_only ? '#B3261E55' : '#E2E5E9'}`,
          backgroundColor: record.is_demonstration_only
            ? 'rgba(179,38,30,0.10)' : '#F4F5F7',
        }}>
          <Typography sx={{
            fontSize: 11, fontWeight: 700, letterSpacing: 0.5,
            color: record.is_demonstration_only ? '#B3261E' : '#5A6068',
          }}>
            {record.is_demonstration_only
              ? 'SYNTHETIC — GENERATED FOR DEMONSTRATION, NOT EVIDENCE'
              : (record.provenance_label ?? 'Origin not recorded')}
          </Typography>
          {record.provenance_detail && (
            <Typography sx={{ fontSize: 11, color: '#5A6068', mt: 0.3 }}>
              {record.provenance_detail}
            </Typography>
          )}
        </Box>

        {record.same_file_as?.length > 0 && (
          <Alert severity="warning" sx={{ mb: 1.5, fontSize: 12 }}>
            The same file is also sealed as {record.same_file_as.join(', ')}. Say which number
            is used before either is relied on.
          </Alert>
        )}

        <Hash label="SHA-256 (primary)" value={record.sha256_hash} />
        {record.scene_digest && (
          <Typography sx={{ fontSize: 11.5, color: '#1B6E3C', mb: 0.8 }}>
            Matched the hash noted when it was seized.
          </Typography>
        )}
        <Hash label="MD5 (Schedule also lists MD5; never relied on alone)" value={record.md5_hash} />

        <CertificatePanel
          record={record}
          certificates={certificates}
          onChanged={onCertificatesChanged}
          onRefused={refreshRecord}
          canAct={canAct}
          user={user}
        />

        <Collapse in={open}>
          <Box sx={{ mt: 2 }}>
            {chainError && <Alert severity="error" sx={{ mb: 1.5, fontSize: 12 }}>{chainError}</Alert>}
            {chain && (
              <>
                <Alert
                  severity={chain.chain_intact ? 'success' : 'error'}
                  sx={{ mb: 1.5, fontSize: 12.5 }}
                >
                  {chain.chain_intact
                    ? 'Custody chain intact — every entry re-derives from its predecessor.'
                    : `Custody chain BROKEN: ${chain.problems.join('; ')}`}
                </Alert>
                {(chain.clock_notes ?? []).map((note) => (
                  <Alert key={note} severity="warning" sx={{ mb: 1.5, fontSize: 12.5 }}>{note}</Alert>
                ))}
                {chain.events.map((e) => (
                  <Box key={e.id} sx={{
                    display: 'flex', gap: 1.5, py: 1,
                    borderBottom: '1px solid #ECEEF1',
                  }}>
                    <Typography sx={{ fontSize: 11.5, color: '#5A6068',
                      minWidth: 26, fontFamily: 'monospace' }}>
                      #{e.sequence}
                    </Typography>
                    <Box sx={{ flexGrow: 1, minWidth: 0 }}>
                      <Typography sx={{ fontSize: 12.5, color: '#111315' }}>
                        {e.action}
                        {e.actor_badge ? ` · badge ${e.actor_badge}` : ''}
                      </Typography>
                      <Typography sx={{ fontSize: 11.5, color: '#5A6068',
                        wordBreak: 'break-all' }}>
                        {e.detail}
                      </Typography>
                      <Typography sx={{ fontSize: 10.5, fontFamily: 'monospace',
                        color: '#5A6068', wordBreak: 'break-all' }}>
                        {ist(e.timestamp)} · hash {e.entry_hash?.slice(0, 24)}…
                      </Typography>
                    </Box>
                  </Box>
                ))}
                {canAct && <HandoverPanel record={record} onRecorded={reloadChain} />}
              </>
            )}
          </Box>
        </Collapse>
      </Box>
    </Box>
  );
}

const PAGE_SIZE = 25;

function EvidencePage() {
  // Clearance decides which controls exist at all. An interface that renders
  // a button returning 403 is a fake affordance; the server is the guard, but
  // the officer should not be invited to press something they cannot do.
  const user = useCurrentUser();
  const canAct = canActOnEvidence(user);
  // In the address, so that a page of results can be linked to and reloaded.
  const [params, setParams] = useSearchParams();
  const search = params.get('search') ?? '';
  const page = Math.max(1, Number.parseInt(params.get('page') ?? '1', 10) || 1);
  const [records, setRecords] = useState([]);
  const [count, setCount] = useState(null);
  // null means they could not be read, which is not the same as none.
  const [certificates, setCertificates] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const show = (next) => {
    const wanted = { search, page, ...next };
    const address = {};
    if (wanted.search) address.search = wanted.search;
    if (wanted.page > 1) address.page = String(wanted.page);
    setParams(address);
  };

  const readCertificates = useCallback((ids) =>
    listCertificatesFor(ids)
      .then(setCertificates)
      .catch((err) => {
        setCertificates(null);
        setError(describeError(err, 'Could not read the certificates.'));
      }), []);

  useEffect(() => {
    let live = true;
    // Without a catch here a failed request — a 429, a stopped backend —
    // became an unhandled rejection and the page rendered an empty evidence
    // register with no explanation, which reads as "there is no evidence".
    listEvidence({ page, page_size: PAGE_SIZE, ...(search ? { search } : {}) })
      .then(async (data) => {
        if (!live) return;
        const found = unwrap(data);
        setError('');
        await readCertificates(found.map((r) => r.id));
        if (!live) return;
        setRecords(found);
        setCount(data.count ?? found.length);
      })
      .catch((err) => {
        if (!live) return;
        setRecords([]);
        setCount(null);
        setError(describeError(err, 'Could not load the evidence register.'));
      })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [page, search, readCertificates]);

  const replace = (updated) =>
    setRecords((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));

  return (
    <Box sx={{ display: 'flex', backgroundColor: '#FFFFFF', minHeight: '100vh',
      pt: `${BANNER_HEIGHT}px` }}>
      <ClassificationBanner level="restricted" fixed />
      <Sidebar />
      <Box sx={{ flexGrow: 1, minWidth: 0 }}>
        <TopBar />
        <Box sx={{ p: 2.5 }}>
          <Typography sx={{ fontSize: 20, fontWeight: 700, color: '#111315', mb: 0.5 }}>
            Evidence register
          </Typography>
          {/*
            A reading aid, not a translation. BSA/GSJA training assumes a
            Gujarati-medium judicial officer at the taluka-court level, and
            these are the terms they would look for. English stays
            authoritative; see src/i18n/gujarati.js for why the certificate PDF
            is not translated.
          */}
          <Typography lang="gu" sx={{
            fontSize: 13, color: '#5A6068', mb: 0.5,
          }}>
            {GUJARATI.evidenceRegister} · {GUJARATI.act} · {GUJARATI.section}
          </Typography>
          <Typography sx={{ fontSize: 12.5, color: '#5A6068', mb: 2.5 }}>
            Each exhibit is hashed on arrival, before any analysis reads it. The custody log is
            hash-chained, so an altered or removed entry breaks every later link.
            Certificates follow THE SCHEDULE to the Bharatiya Sakshya Adhiniyam 2023,
            referenced by s.63(4)(c).
          </Typography>

          {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

          <ListControls
            key={search}
            label="Search the evidence register"
            placeholder="Exhibit, file name, case, FIR or SHA-256"
            noun="exhibits" search={search} count={count} page={page} pageSize={PAGE_SIZE}
            onSearch={(value) => show({ search: value, page: 1 })}
            onPage={(value) => show({ page: value })}
          />

          {loading ? (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
              <CircularProgress sx={{ color: '#076E7C' }} />
            </Box>
          ) : !records.length ? (
            !error && (
              <Alert severity="info">
                {search ? `No exhibit matches “${search}”.` : 'No exhibits registered yet.'}
              </Alert>
            )
          ) : (
            records.map((r) => (
              <ExhibitCard
                key={r.id} record={r} onUpdated={replace}
                certificates={certificates}
                onCertificatesChanged={() => readCertificates(records.map((x) => x.id))}
                canAct={canAct}
                user={user}
              />
            ))
          )}
        </Box>
      </Box>
    </Box>
  );
}

export default EvidencePage;
