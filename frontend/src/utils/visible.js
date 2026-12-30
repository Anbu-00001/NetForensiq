// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)

/*
 * A name from someone else's device, with its invisible characters written out.
 * One of them reverses the reading order, so `photo[U+202E]gnp.pcap` used to
 * show here as "photopacp.png" and in the printed documents as something else.
 * evidence/pdf_text.py and the package verifier write them the same way. The
 * two joiners are left alone: Gujarati and Hindi spelling uses them.
 */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

export function visible(name) {
  return String(name ?? '').replace(HIDDEN, (c) => (
    c === '\u200c' || c === '\u200d'
      ? c : `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`));
}
