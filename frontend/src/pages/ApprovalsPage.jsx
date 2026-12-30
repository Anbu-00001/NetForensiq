// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { useEffect, useState } from 'react';
import {
  Box, Typography, Button, Chip, CircularProgress, Alert,
} from '@mui/material';
import Sidebar from '../components/layout/Sidebar';
import ClassificationBanner, { BANNER_HEIGHT } from '../components/layout/ClassificationBanner';
import TopBar from '../components/layout/TopBar';
import { listPendingAccounts, decideAccount } from '../services/forensics';
import { describeError } from '../services/api';
import { useCurrentUser } from '../services/session';

/**
 * The approval queue.
 *
 * Every other consequential act in this system is recorded, attributed and
 * visible in the application. Approving an officer — the act that decides who
 * may touch evidence at all — was the exception: it required the Django admin.
 *
 * The audit entry is written by a signal on the User model, so a decision made
 * here and a decision made in the admin are recorded identically. This page
 * adds a place to make the decision, not a second version of the truth.
 */
function ApprovalsPage() {
  const user = useCurrentUser();
  const isAdmin = user?.is_superuser || user?.role === 'admin';

  const [queue, setQueue] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  const load = () =>
    listPendingAccounts()
      .then((data) => { setQueue(data); setError(''); })
      .catch((err) => {
        // Not an empty queue: "No applications waiting" stood beside the error.
        setQueue('unread');
        setError(describeError(err, 'Could not load the approval queue.'));
      });

  useEffect(() => { if (isAdmin) load(); }, [isAdmin]);

  const decide = async (username, decision) => {
    setBusy(username);
    try {
      await decideAccount(username, decision);
      await load();
    } catch (err) {
      setError(describeError(err, `Could not ${decision} ${username}.`));
    } finally {
      setBusy('');
    }
  };

  return (
    <Box sx={{ display: 'flex', backgroundColor: '#FFFFFF', minHeight: '100vh',
      pt: `${BANNER_HEIGHT}px` }}>
      <ClassificationBanner level="restricted" fixed />
      <Sidebar />
      <Box sx={{ flexGrow: 1, minWidth: 0 }}>
        <TopBar />
        <Box sx={{ p: 2.5 }}>
          <Typography sx={{ fontSize: 20, fontWeight: 700, color: '#111315' }}>
            Account approvals
          </Typography>
          <Typography sx={{ fontSize: 12.5, color: '#5A6068', mb: 2.5 }}>
            An account holds no access until it is approved here. Every decision is
            attributed to the officer who made it and written to the audit log.
          </Typography>

          {!isAdmin ? (
            <Alert severity="info">
              Approving accounts requires Administrator clearance.
              {user ? ` Your account holds ${user.role}.` : ''}
            </Alert>
          ) : (
            <>
              {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

              {queue === null ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
                  <CircularProgress sx={{ color: '#076E7C' }} />
                </Box>
              ) : queue === 'unread' ? (
                <Button size="small" variant="outlined" onClick={load}
                  sx={{ fontSize: 11.5, borderColor: 'rgba(7,110,124,0.45)', color: '#076E7C' }}>
                  Try again
                </Button>
              ) : queue.pending.length === 0 ? (
                <Alert severity="success">
                  No applications waiting.
                  {queue.approved_count != null
                    && ` ${queue.approved_count} account(s) currently approved.`}
                </Alert>
              ) : (
                queue.pending.map((account) => (
                  <Box key={account.username} sx={{
                    mb: 1.5, p: 2, borderRadius: 2,
                    border: '1px solid #E2E5E9',
                    backgroundColor: '#F4F5F7',
                    display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap',
                  }}>
                    <Box sx={{ minWidth: 0 }}>
                      <Typography sx={{ fontSize: 14, color: '#111315' }}>
                        {account.username}
                      </Typography>
                      <Typography sx={{ fontSize: 12, color: '#5A6068' }}>
                        {account.department || '—'} · badge {account.badge_id || '—'}
                      </Typography>
                    </Box>
                    <Chip label={`requested: ${account.role}`} size="small" sx={{
                      backgroundColor: 'rgba(7,110,124,0.16)', color: '#076E7C', fontSize: 11,
                    }} />
                    <Box sx={{ flexGrow: 1 }} />
                    <Button
                      size="small" variant="outlined" disabled={busy === account.username}
                      onClick={() => decide(account.username, 'approve')}
                      sx={{ fontSize: 11.5, borderColor: 'rgba(27,110,60,0.5)', color: '#1B6E3C' }}
                    >
                      Approve
                    </Button>
                    <Button
                      size="small" variant="outlined" disabled={busy === account.username}
                      onClick={() => decide(account.username, 'reject')}
                      sx={{ fontSize: 11.5, borderColor: 'rgba(179,38,30,0.5)', color: '#B3261E' }}
                    >
                      Reject
                    </Button>
                  </Box>
                ))
              )}
            </>
          )}
        </Box>
      </Box>
    </Box>
  );
}

export default ApprovalsPage;
