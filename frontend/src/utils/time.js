// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)

/*
 * Every time on screen is Indian Standard Time and says so, like the printed
 * documents. They used to be in the browser's own zone with nothing to show it.
 */
const FORMAT = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Kolkata', hourCycle: 'h23',
  year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', second: '2-digit',
});
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** { date: '2026-12-29', short: '29 Dec', time: '14:05:09' } in India, or null. */
export function istParts(value) {
  const moment = new Date(value ?? NaN);
  if (Number.isNaN(moment.getTime())) return null;
  const p = Object.fromEntries(FORMAT.formatToParts(moment).map((x) => [x.type, x.value]));
  return {
    date: `${p.year}-${p.month}-${p.day}`,
    short: `${p.day} ${MONTHS[Number(p.month) - 1]}`,
    time: `${p.hour}:${p.minute}:${p.second}`,
  };
}

/** '2026-12-29 14:05:09 IST', or the value as it came when it is not a time. */
export function ist(value) {
  const p = istParts(value);
  return p ? `${p.date} ${p.time} IST` : String(value ?? '');
}
