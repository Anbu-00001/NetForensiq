// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { useState } from 'react';
import { Alert, Box, Button, TextField, Typography } from '@mui/material';
import { recordHandover, recordReceipt } from '../../services/forensics';
import { describeError } from '../../services/api';

const EMPTY = { to: '', reason: '', reference: '' };
const SMALL = { sx: { fontSize: 12.5 } };

/** Where the exhibit went, and where it came from: two entries for its custody log. */
export default function HandoverPanel({ record, onRecorded }) {
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const save = async (action, failure) => {
    setBusy(true);
    setError('');
    try {
      await action();
      setForm(EMPTY);
      onRecorded();
    } catch (err) {
      setError(describeError(err, failure));
    } finally {
      setBusy(false);
    }
  };

  const field = (name, label) => (
    <TextField size="small" label={label} value={form[name]} sx={{ flex: '1 1 180px' }}
      slotProps={{ input: SMALL, inputLabel: SMALL }}
      onChange={(e) => setForm({ ...form, [name]: e.target.value })} />
  );

  return (
    <Box sx={{ mt: 2 }}>
      <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: '#111315', mb: 1 }}>
        Handed over or received
      </Typography>
      {error && <Alert severity="error" sx={{ mb: 1, fontSize: 12 }}>{error}</Alert>}
      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 1 }}>
        {field('to', 'Handed over to')}
        {field('reason', 'Purpose')}
        {field('reference', 'Letter or receipt number')}
        <Button size="small" variant="outlined" sx={{ fontSize: 11.5 }}
          disabled={busy || !form.to.trim() || !form.reason.trim()}
          onClick={() => save(() => recordHandover(record.id, form),
            'The hand-over was not recorded.')}>
          Record hand-over
        </Button>
      </Box>
      <Typography sx={{ fontSize: 12, color: '#5A6068' }}>
        If this file came from another NetForensiq laboratory, add the signed package they
        sent with it. This log then names where theirs ended.{' '}
        <Button component="label" size="small" disabled={busy} sx={{ fontSize: 11.5 }}>
          Add their package
          <input type="file" hidden accept=".json,application/json"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = '';
              if (file) save(() => recordReceipt(record.id, file), 'The package was not accepted.');
            }} />
        </Button>
      </Typography>
    </Box>
  );
}
