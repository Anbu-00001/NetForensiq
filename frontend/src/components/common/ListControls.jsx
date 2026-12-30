// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { useState } from 'react';
import { Box, Button, TextField, Typography } from '@mui/material';
import { CYAN, GREY, PAPER } from '../../theme/tokens';

/**
 * Search and paging for a list the server holds.
 *
 * The register showed the newest fifty exhibits and gave no sign that there
 * were more. The total is therefore always stated, whether or not it fits.
 */
export default function ListControls({
  label, placeholder, search, onSearch, count, page, pageSize, onPage, noun,
}) {
  const [typed, setTyped] = useState(search);
  const pages = Math.max(1, Math.ceil((count ?? 0) / pageSize));
  const first = count ? (page - 1) * pageSize + 1 : 0;
  const last = Math.min(page * pageSize, count ?? 0);

  return (
    <Box
      component="form"
      onSubmit={(e) => { e.preventDefault(); onSearch(typed.trim()); }}
      sx={{ display: 'flex', alignItems: 'center', gap: 1.2, mb: 2, flexWrap: 'wrap' }}
    >
      <TextField
        size="small" value={typed} placeholder={placeholder}
        onChange={(e) => setTyped(e.target.value)}
        slotProps={{ htmlInput: { 'aria-label': label, maxLength: 200 } }}
        sx={{ flexGrow: 1, minWidth: 220, maxWidth: 420, '& .MuiInputBase-input': { fontSize: 12.5 }, backgroundColor: PAPER }}
      />
      <Button type="submit" size="small" variant="outlined"
        sx={{ fontSize: 11.5, borderColor: `${CYAN}66`, color: CYAN }}>
        Search
      </Button>
      {search && (
        <Button size="small" onClick={() => { setTyped(''); onSearch(''); }}
          sx={{ fontSize: 11.5, color: GREY }}>
          Clear
        </Button>
      )}
      <Box sx={{ flexGrow: 1 }} />
      {count != null && (
        <Typography sx={{ fontSize: 12, color: GREY }} data-testid="list-position">
          {count === 0 ? `No ${noun}` : `${first}–${last} of ${count} ${noun}`}
          {search ? ` matching “${search}”` : ''}
        </Typography>
      )}
      {pages > 1 && (
        <>
          <Button size="small" disabled={page <= 1} onClick={() => onPage(page - 1)}
            sx={{ fontSize: 11.5, minWidth: 0, color: CYAN }}>
            Newer
          </Button>
          <Button size="small" disabled={page >= pages} onClick={() => onPage(page + 1)}
            sx={{ fontSize: 11.5, minWidth: 0, color: CYAN }}>
            Older
          </Button>
        </>
      )}
    </Box>
  );
}
