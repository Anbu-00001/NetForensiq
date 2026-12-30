// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Box, Button, CircularProgress, Collapse, MenuItem, TextField, Typography,
} from '@mui/material';
import Sidebar from '../components/layout/Sidebar';
import TopBar from '../components/layout/TopBar';
import ClassificationBanner, { BANNER_HEIGHT } from '../components/layout/ClassificationBanner';
import ListControls from '../components/common/ListControls';
import {
  assignOfficer, createCase, linkExhibit, listCases, listEvidence, unassignOfficer,
  unlinkExhibit, unwrap,
} from '../services/forensics';
import { describeError } from '../services/api';
import { useCurrentUser, canActOnEvidence } from '../services/session';
import {
  CRITICAL, CYAN, GREY, INK, INK_SOFT, MONO, PANEL, PAPER, RULE,
} from '../theme/tokens';
import { visible } from '../utils/visible';

/**
 * Cases, and the exhibits filed under each.
 *
 * Filing an exhibit under a case, and taking one off again, are both entries in
 * that exhibit's custody log. Taking one off needs a reason, because the log
 * keeps both entries and somebody will ask.
 */

const PAGE_SIZE = 25;

const small = { fontSize: 11.5, borderColor: `${CYAN}66`, color: CYAN };

function Exhibits({ caseId, mayEdit, onChanged }) {
  const [exhibits, setExhibits] = useState(null);
  const [count, setCount] = useState(0);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [number, setNumber] = useState('');
  const [removing, setRemoving] = useState(null);
  const [reason, setReason] = useState('');

  const read = useCallback(() =>
    listEvidence({ case: caseId, page_size: 500 })
      .then((data) => { setExhibits(unwrap(data)); setCount(data.count); })
      .catch((err) => setError(describeError(err, 'The exhibits could not be listed.'))),
  [caseId]);

  useEffect(() => { read(); }, [read]);

  const run = async (act) => {
    setBusy(true);
    setError('');
    try {
      await act();
      await read();
      onChanged();
    } catch (err) {
      setError(err.told ?? describeError(err, 'The change was not made.'));
    } finally {
      setBusy(false);
    }
  };

  const file = () => run(async () => {
    const wanted = number.trim();
    const found = unwrap(await listEvidence({ search: wanted, page_size: 500 }))
      .find((r) => r.exhibit_number.toLowerCase() === wanted.toLowerCase());
    if (!found) throw Object.assign(new Error(), { told: `There is no exhibit numbered ${wanted}.` });
    await linkExhibit(caseId, found.id);
    setNumber('');
  });

  const remove = () => run(async () => {
    await unlinkExhibit(caseId, removing.id, reason.trim());
    setRemoving(null);
    setReason('');
  });

  return (
    <Box sx={{ mt: 1.2 }}>
      {error && <Alert severity="error" sx={{ mb: 1, fontSize: 12 }}>{error}</Alert>}
      {exhibits?.length === 0 && (
        <Typography sx={{ fontSize: 12, color: GREY, mb: 1 }}>No exhibits are filed under this case.</Typography>
      )}
      {exhibits?.map((r) => (
        <Box key={r.id} sx={{ borderTop: `1px solid ${RULE}`, py: 0.7 }}>
          <Box sx={{ display: 'flex', gap: 1.5, alignItems: 'baseline', flexWrap: 'wrap' }}>
            <Typography sx={{ fontFamily: MONO, fontSize: 12, color: INK, minWidth: 130 }}>
              {r.exhibit_number}
            </Typography>
            <Typography sx={{ fontSize: 12, color: INK_SOFT, flex: 1, minWidth: 180, wordBreak: 'break-all' }}>
              {visible(r.original_filename)}
              {r.status === 'tampered' && (
                <Box component="span" sx={{ color: CRITICAL, fontWeight: 700 }}> · integrity failed</Box>
              )}
            </Typography>
            {mayEdit && removing?.id !== r.id && (
              <Button size="small" onClick={() => { setRemoving(r); setReason(''); }}
                aria-label={`Take ${r.exhibit_number} off this case`}
                sx={{ fontSize: 11.5, py: 0, color: GREY }}>
                Take off this case
              </Button>
            )}
          </Box>
          {removing?.id === r.id && (
            <Box sx={{ display: 'flex', gap: 1, mt: 0.8, flexWrap: 'wrap' }}>
              <TextField
                size="small" autoFocus value={reason} placeholder="Reason, for the custody log"
                onChange={(e) => setReason(e.target.value)}
                slotProps={{ htmlInput: { 'aria-label': 'Reason', maxLength: 500 } }}
                sx={{ flexGrow: 1, minWidth: 220, backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
              />
              <Button size="small" variant="outlined" disabled={busy || !reason.trim()} onClick={remove}
                sx={{ fontSize: 11.5, borderColor: `${CRITICAL}66`, color: CRITICAL }}>
                Take off and record
              </Button>
              <Button size="small" onClick={() => setRemoving(null)} sx={{ fontSize: 11.5, color: GREY }}>
                Cancel
              </Button>
            </Box>
          )}
        </Box>
      ))}
      {exhibits && count > exhibits.length && (
        <Typography sx={{ fontSize: 11.5, color: GREY }}>
          The newest {exhibits.length} of {count} are listed.
        </Typography>
      )}
      {mayEdit && (
        <Box component="form" onSubmit={(e) => { e.preventDefault(); file(); }}
          sx={{ display: 'flex', gap: 1, mt: 1.2, flexWrap: 'wrap' }}>
          <TextField
            size="small" value={number} placeholder="Exhibit number"
            onChange={(e) => setNumber(e.target.value)}
            slotProps={{ htmlInput: { 'aria-label': 'Exhibit number', maxLength: 60 } }}
            sx={{ minWidth: 220, backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
          />
          <Button type="submit" size="small" variant="outlined" disabled={busy || !number.trim()} sx={small}>
            File under this case
          </Button>
        </Box>
      )}
    </Box>
  );
}

const CAPACITIES = [
  ['io', 'Investigating officer'], ['supervisor', 'Supervising officer'],
  ['expert', 'FSL / Examiner'], ['observer', 'Observer'],
];

/** Who is on the case, and in what capacity. */
function Officers({ investigation, mayEdit, onChanged }) {
  const [username, setUsername] = useState('');
  const [role, setRole] = useState('io');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const run = async (act) => {
    setBusy(true);
    setError('');
    try {
      await act();
      setUsername('');
      await onChanged();
    } catch (err) {
      setError(describeError(err, 'The change was not made.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box sx={{ mt: 1.2 }}>
      <Typography sx={{ fontSize: 11.5, fontWeight: 700, color: INK_SOFT, mb: 0.4 }}>Officers</Typography>
      {error && <Alert severity="error" sx={{ mb: 1, fontSize: 12 }}>{error}</Alert>}
      {investigation.assignments.length === 0 && (
        <Typography sx={{ fontSize: 12, color: GREY }}>Nobody is assigned to this case.</Typography>
      )}
      {investigation.assignments.map((a) => (
        <Box key={a.id} sx={{ display: 'flex', gap: 1.5, alignItems: 'baseline', py: 0.3 }}>
          <Typography sx={{ fontSize: 12, color: INK, minWidth: 130 }}>{a.officer_username}</Typography>
          <Typography sx={{ fontSize: 12, color: INK_SOFT, flex: 1 }}>{a.role_display}</Typography>
          {mayEdit && (
            <Button size="small" disabled={busy} aria-label={`Take ${a.officer_username} off this case`}
              onClick={() => run(() => unassignOfficer(investigation.id, a.id))}
              sx={{ fontSize: 11.5, py: 0, color: GREY }}>
              Take off
            </Button>
          )}
        </Box>
      ))}
      {mayEdit && (
        <Box component="form"
          onSubmit={(e) => { e.preventDefault(); run(() => assignOfficer(investigation.id, username.trim(), role)); }}
          sx={{ display: 'flex', gap: 1, mt: 0.8, flexWrap: 'wrap' }}>
          <TextField
            size="small" value={username} placeholder="Username"
            onChange={(e) => setUsername(e.target.value)}
            slotProps={{ htmlInput: { 'aria-label': 'Username', maxLength: 150 } }}
            sx={{ minWidth: 220, backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
          />
          <TextField
            select size="small" value={role} onChange={(e) => setRole(e.target.value)}
            slotProps={{ select: { 'aria-label': 'Capacity' } }}
            sx={{ minWidth: 190, backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
          >
            {CAPACITIES.map(([value, label]) => (
              <MenuItem key={value} value={value} sx={{ fontSize: 12.5 }}>{label}</MenuItem>
            ))}
          </TextField>
          <Button type="submit" size="small" variant="outlined" disabled={busy || !username.trim()} sx={small}>
            Add to this case
          </Button>
        </Box>
      )}
    </Box>
  );
}

const BLANK = {
  case_number: '', title: '', fir_number: '', police_station: '', offence_sections: '', opened_on: '',
};

function NewCase({ onCreated }) {
  const [open, setOpen] = useState(false);
  const [fields, setFields] = useState(BLANK);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const save = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await createCase(fields);
      setFields(BLANK);
      setOpen(false);
      onCreated();
    } catch (err) {
      setError(describeError(err, 'The case was not created.'));
    } finally {
      setBusy(false);
    }
  };

  const ready = fields.case_number.trim() && fields.title.trim()
    && fields.police_station.trim() && fields.opened_on;

  return (
    <Box sx={{ mb: 2 }}>
      <Button size="small" variant="outlined" onClick={() => setOpen(!open)} aria-expanded={open} sx={small}>
        {open ? 'Cancel' : 'Register a case'}
      </Button>
      <Collapse in={open} unmountOnExit>
        <Box component="form" onSubmit={save} sx={{
          mt: 1.2, p: 2, backgroundColor: PANEL, border: `1px solid ${RULE}`, borderRadius: 1,
          display: 'grid', gap: 1.5, gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
        }}>
          {[
            ['case_number', 'Case number', 60, true],
            ['title', 'Title', 200, true],
            ['fir_number', 'FIR number', 60, false],
            ['police_station', 'Police station', 200, true],
            ['offence_sections', 'Sections', 300, false],
          ].map(([key, label, maxLength, required]) => (
            <TextField
              key={key} size="small" label={label} required={required} value={fields[key]}
              onChange={(e) => setFields({ ...fields, [key]: e.target.value })}
              slotProps={{ htmlInput: { maxLength } }}
              sx={{ backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
            />
          ))}
          <TextField
            size="small" type="date" label="Opened on" required value={fields.opened_on}
            onChange={(e) => setFields({ ...fields, opened_on: e.target.value })}
            slotProps={{ inputLabel: { shrink: true } }}
            sx={{ backgroundColor: PAPER, '& .MuiInputBase-input': { fontSize: 12.5 } }}
          />
          {error && <Alert severity="error" sx={{ gridColumn: '1 / -1', fontSize: 12 }}>{error}</Alert>}
          <Box sx={{ gridColumn: '1 / -1' }}>
            <Button type="submit" size="small" variant="outlined" disabled={busy || !ready} sx={small}>
              Register
            </Button>
          </Box>
        </Box>
      </Collapse>
    </Box>
  );
}

function CasesPage() {
  const mayEdit = canActOnEvidence(useCurrentUser());
  const [query, setQuery] = useState({ search: '', page: 1 });
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [openCase, setOpenCase] = useState(null);

  const read = useCallback(() =>
    listCases({ page: query.page, page_size: PAGE_SIZE, ...(query.search ? { search: query.search } : {}) })
      .then((answer) => { setData(answer); setError(''); })
      .catch((err) => { setData(null); setError(describeError(err, 'The cases could not be listed.')); }),
  [query]);

  useEffect(() => { read(); }, [read]);

  return (
    <Box sx={{ display: 'flex', backgroundColor: PAPER, minHeight: '100vh', pt: `${BANNER_HEIGHT}px` }}>
      <ClassificationBanner level="restricted" fixed />
      <Sidebar />
      <Box sx={{ flexGrow: 1, minWidth: 0 }}>
        <TopBar />
        <Box sx={{ p: 2.5 }}>
          <Typography sx={{ fontSize: 20, fontWeight: 700, color: INK, mb: 0.5 }}>Cases</Typography>
          <Typography sx={{ fontSize: 12.5, color: GREY, mb: 2 }}>
            Which exhibits belong to which investigation. Filing an exhibit and taking it off
            again are both recorded in its custody log.
          </Typography>

          {mayEdit && <NewCase onCreated={read} />}
          <ListControls
            key={query.search}
            label="Search the cases" placeholder="Case number, title, FIR or police station"
            noun="cases" search={query.search} count={data?.count ?? null}
            page={query.page} pageSize={PAGE_SIZE}
            onSearch={(search) => setQuery({ search, page: 1 })}
            onPage={(page) => setQuery({ ...query, page })}
          />

          {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
          {!data && !error && (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
              <CircularProgress sx={{ color: CYAN }} />
            </Box>
          )}
          {data?.results.map((c) => {
            const open = openCase === c.id;
            return (
              <Box key={c.id} data-testid="case" sx={{
                mb: 1.5, p: 2, border: `1px solid ${RULE}`, borderRadius: 1, backgroundColor: PANEL,
              }}>
                <Box sx={{ display: 'flex', gap: 1.5, alignItems: 'baseline', flexWrap: 'wrap' }}>
                  <Typography sx={{ fontFamily: MONO, fontSize: 13.5, fontWeight: 700, color: INK }}>
                    {c.case_number}
                  </Typography>
                  <Typography sx={{ fontSize: 13, color: INK_SOFT, flex: 1, minWidth: 180 }}>{c.title}</Typography>
                  <Button size="small" aria-expanded={open} onClick={() => setOpenCase(open ? null : c.id)}
                    sx={{ fontSize: 11.5, color: CYAN }}>
                    {open ? 'Hide' : `Exhibits (${c.exhibit_count}) and officers`}
                  </Button>
                </Box>
                <Typography sx={{ fontSize: 12, color: GREY }}>
                  {[c.fir_number && `FIR ${c.fir_number}`, c.police_station, c.status_display,
                    `opened ${c.opened_on}`].filter(Boolean).join(' · ')}
                </Typography>
                {open && <Exhibits caseId={c.id} mayEdit={mayEdit} onChanged={read} />}
                {open && <Officers investigation={c} mayEdit={mayEdit} onChanged={read} />}
              </Box>
            );
          })}
        </Box>
      </Box>
    </Box>
  );
}

export default CasesPage;
