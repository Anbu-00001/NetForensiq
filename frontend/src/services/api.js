// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import axios from 'axios';

import { API_BASE } from './apiBase';

const api = axios.create({
  baseURL: API_BASE,
  headers: { 'Content-Type': 'application/json' },
});

// Attach access token to every outgoing request
api.interceptors.request.use((config) => {
  const token = sessionStorage.getItem('access_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }

  // A file upload is not JSON.
  //
  // The instance default above sets Content-Type: application/json on every
  // request, which is right for all but one of them. On a FormData body it is
  // actively wrong: the browser has to write
  // `multipart/form-data; boundary=…`, and a header set by hand has no
  // boundary token, so the server receives a body it cannot split. Django
  // answered 415 "Unsupported media type" and the officer was told their
  // capture was the wrong sort of file when it was the request that was
  // malformed.
  //
  // Deleting the header rather than naming the type: only the browser knows
  // the boundary it is about to generate.
  if (typeof FormData !== 'undefined' && config.data instanceof FormData) {
    delete config.headers['Content-Type'];
  }
  return config;
});

/**
 * One renewal at a time, shared by every request that needs it.
 *
 * The refresh token works once. A page sends several requests together, so when
 * the access token ran out each of them spent the same refresh token: the first
 * succeeded and the rest were refused and signed the officer out, every thirty
 * minutes (audit of 28 Dec 2026, bug 34).
 */
let renewal = null;

function renewAccess() {
  if (!renewal) {
    renewal = axios.post(`${API_BASE}/auth/login/refresh/`, {
      refresh: sessionStorage.getItem('refresh_token'),
    }).then((res) => {
      // Signed out while the answer was on its way: do not sign back in.
      if (!sessionStorage.getItem('refresh_token')) throw new Error('Signed out.');
      sessionStorage.setItem('access_token', res.data.access);
      if (res.data.refresh) sessionStorage.setItem('refresh_token', res.data.refresh);
      return res.data.access;
    }).finally(() => { renewal = null; });
  }
  return renewal;
}

function signOut() {
  sessionStorage.clear();
  window.location.href = '/login';
}

/**
 * A download is requested as a blob, and then a refusal arrives as one too: the
 * server's explanation was there and the page said "Request failed".
 */
async function readRefusal(response) {
  if (!(response?.data instanceof Blob)) return;
  try {
    response.data = JSON.parse(await response.data.text());
  } catch {
    response.data = {};
  }
}

// Auto-refresh expired access tokens
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;

    // Never auto-redirect on auth endpoints — let the page show its own error
    const isAuthEndpoint =
      original?.url?.includes('/auth/login') ||
      original?.url?.includes('/auth/register');

    if (error.response?.status === 401 && original && !original._retry && !isAuthEndpoint) {
      original._retry = true;
      if (!sessionStorage.getItem('refresh_token')) {
        signOut();
        return Promise.reject(error);
      }
      const current = sessionStorage.getItem('access_token');
      const alreadyRenewed = current
        && original.headers?.Authorization !== `Bearer ${current}`;
      try {
        const access = alreadyRenewed ? current : await renewAccess();
        original.headers.Authorization = `Bearer ${access}`;
      } catch (refused) {
        // Only a refusal ends the session. A server that is restarting, or
        // that is rate limiting this address, has said nothing about it.
        if (refused.response?.status === 401) {
          signOut();
        } else {
          error.friendlyMessage = 'Your session could not be renewed just now. '
            + 'You are still signed in: try again in a moment.';
        }
        return Promise.reject(error);
      }
      return api(original);
    }

    await readRefusal(error.response);

    // Rate limiting is a real answer, not a failure to answer. Without this a
    // 429 reached the page as a bare AxiosError and every caller rendered
    // "Request failed" — or, where a caller forgot to catch, nothing at all.
    if (error.response?.status === 429) {
      const retry = error.response.headers?.['retry-after'];
      error.friendlyMessage =
        'Too many requests — this endpoint is rate limited.'
        + (retry ? ` Try again in about ${Math.ceil(Number(retry) / 60)} minute(s).` : '');
    }

    return Promise.reject(error);
  }
);

/** Django's per-field refusals, {field: ["why"]}, as one sentence. */
function fieldErrors(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  const parts = Object.entries(data)
    .filter(([, why]) => Array.isArray(why) && why.every((w) => typeof w === 'string'))
    .map(([field, why]) => (field === 'non_field_errors'
      ? why.join(' ') : `${field.replaceAll('_', ' ')}: ${why.join(' ')}`));
  return parts.length ? parts.join(' ') : null;
}

/** The clearest thing we can say about a failed request. */
export function describeError(error, fallback = 'Request failed.') {
  return (
    error?.friendlyMessage
    ?? error?.response?.data?.detail
    ?? fieldErrors(error?.response?.data)
    ?? (error?.message === 'Network Error'
      ? 'Could not reach the API. Is the backend running?'
      : null)
    ?? fallback
  );
}

/**
 * What to say when something that seals a file did not succeed.
 *
 * With no answer, or an answer that explains nothing, the file may or may not
 * be in the register. Saying it is not there led to the same file being sealed
 * twice under two numbers (bug 33).
 */
export function describeSealingError(error, filename) {
  const explained = error?.friendlyMessage ?? error?.response?.data?.detail
    ?? fieldErrors(error?.response?.data);
  if (error?.response && explained) return explained;
  return (error?.response
    ? `The server reported an error (${error.response.status}) without explaining it. `
    : 'The server\'s answer did not arrive. ')
    + `It is not known whether ${filename || 'the file'} was taken into evidence. `
    + 'Search the evidence register for its name before sending it again.';
}

export default api;
