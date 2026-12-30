// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import { test, expect, API_BASE, apiGet, apiPost, tokensFor } from './fixtures';

/**
 * What the pages say when the server says no, or says nothing.
 *
 * Every case here is one where the interface once told an officer something the
 * server had not said (audit of 28 Dec 2026, bugs 18 and 31 to 34, 64). The
 * failures are made in the browser, by answering a request in the server's
 * place, so nothing here has to break the API to be tested.
 */

const failing = (page, pattern, status = 500, body = 'x') =>
  page.route(pattern, (route) => route.fulfill({ status, body }));

/** A certificate signed in Part A only, on the newest exhibit. */
async function draftCertificate(page) {
  const exhibit = (await apiGet(page, 'evidence/?page_size=1')).results[0];
  const made = await apiPost(page, `evidence/${exhibit.id}/certificate/`, {
    part_a_name: 'R. Patel', part_a_designation: 'Inspector', part_a_organisation: 'Cyber Crime PS',
  });
  const { results } = await apiGet(page, `certificates/?evidence=${exhibit.id}`);
  const draft = results.find((c) => !c.is_complete);
  expect(draft, `no draft certificate: ${JSON.stringify(made).slice(0, 300)}`).toBeTruthy();
  return { exhibit, draft };
}

/** The bordered block of one certificate on the register. */
const certificateBlock = (page, reference) => page.locator('div')
  .filter({ has: page.getByText(reference, { exact: true }) })
  .filter({ has: page.getByRole('button', { name: 'Download PDF' }) }).last().locator('..');

test.describe('the two halves of a section 63 certificate', () => {
  test('the examiner is offered Part B, and can sign it', async ({ page, examinerPage }) => {
    const { exhibit, draft } = await draftCertificate(page);

    await page.goto(`/evidence?search=${encodeURIComponent(exhibit.exhibit_number)}`);
    await expect(page.getByText(draft.reference)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Countersign Part B' })).toHaveCount(0);
    await expect(page.getByText(/Part B is signed by the FSL examiner/).first()).toBeVisible();

    await examinerPage.goto(`/evidence?search=${encodeURIComponent(exhibit.exhibit_number)}`);
    const block = certificateBlock(examinerPage, draft.reference);
    await block.getByPlaceholder('Expert name').fill('Dr M. Shah');
    await block.getByPlaceholder('Expert designation').fill('Scientific Officer');
    await block.getByPlaceholder('Expert qualification').fill('M.Sc. Forensic Science');
    await block.getByRole('button', { name: 'Countersign Part B' }).click();
    await expect(block.getByText('Both parts signed')).toBeVisible();

    const after = await apiGet(page, `certificates/${draft.id}/`);
    expect(after.is_complete).toBe(true);
  });

  test('a refused download gives the server\'s reason', async ({ page }) => {
    const exhibit = (await apiGet(page, 'certificates/?page_size=1')).results[0];
    const reason = 'The stored certificate no longer matches the hash recorded when it was issued.';
    await page.route('**/certificates/*/pdf/', (route) => route.fulfill({
      status: 409, contentType: 'application/json', body: JSON.stringify({ detail: reason }),
    }));
    await page.goto(`/evidence?search=${encodeURIComponent(exhibit.exhibit_number)}`);
    await page.getByRole('button', { name: 'Download PDF' }).first().click();
    await expect(page.getByText(reason)).toBeVisible();
  });
});

test.describe('the evidence register', () => {
  test('says how many exhibits there are, and finds one by its number', async ({ page }) => {
    const all = await apiGet(page, 'evidence/?page_size=500');
    await page.goto('/evidence');
    await expect(page.getByTestId('list-position')).toContainText(`of ${all.count} exhibits`);

    const oldest = all.results.at(-1);
    await page.getByRole('textbox', { name: 'Search the evidence register' }).fill(oldest.sha256_hash);
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText(oldest.exhibit_number, { exact: true }).first()).toBeVisible();
    await expect(page).toHaveURL(/search=/);
  });

  test('a check that did not run is not shown as a result', async ({ page }) => {
    await failing(page, '**/evidence/*/verify/');
    await page.goto('/evidence');
    await page.getByRole('button', { name: 'Re-verify integrity' }).first().click();
    await expect(page.getByText(/The check did not complete, so nothing is known/)).toBeVisible();
  });

  test('certificates that could not be read are not "none issued"', async ({ page }) => {
    await failing(page, '**/certificates/?*');
    await page.goto('/evidence');
    await expect(page.getByText(/it is not known whether any was issued/).first()).toBeVisible();
    await expect(page.getByText(/^None issued/)).toHaveCount(0);
  });
});

test.describe('sealing a file', () => {
  test('a lost answer is not reported as a refusal', async ({ page }) => {
    await failing(page, '**/capture/upload/', 504, '<html>Gateway Time-out</html>');
    await page.goto('/import');
    await page.locator('input[type=file]').setInputFiles({
      name: 'lost-answer.pcap', mimeType: 'application/octet-stream', buffer: Buffer.alloc(24, 1),
    });
    await page.getByRole('combobox').first().click();
    await page.getByRole('option', { name: /Reference/ }).click();
    await page.getByRole('button', { name: 'Seal and analyse' }).click();
    await expect(page.getByText(/It is not known whether lost-answer\.pcap was taken into evidence/))
      .toBeVisible();
  });
});

test.describe('the dashboard', () => {
  test('names what in the capture was not read', async ({ page }) => {
    await page.route('**/sessions/*/summary/', async (route) => {
      const answer = await route.fetch();
      const body = await answer.json();
      body.session.unread = [
        { code: 'cut', count: 1, level: 'gap', text: 'The file ends in the middle of a packet.' },
        { code: 'not_ip', count: 18, level: 'note', text: '18 frames are not IP traffic.' },
      ];
      await route.fulfill({ response: answer, json: body });
    });
    await page.goto('/dashboard');
    await expect(page.getByText('Not everything in this capture was read.')).toBeVisible();
    await expect(page.getByText('The file ends in the middle of a packet.')).toBeVisible();
    await expect(page.getByText('18 frames are not IP traffic.')).toBeVisible();
  });

  test('a diagram and a sequence that failed to load say so', async ({ page }) => {
    await failing(page, /\/api\/sessions\/\d+\/graph\//);
    await failing(page, /\/api\/sessions\/\d+\/scenario\//);
    await page.goto('/dashboard');
    await expect(page.getByText(/The diagram could not be loaded/)).toBeVisible();
    await expect(page.getByText(/The sequence could not be loaded/)).toBeVisible();
    // The figures did arrive and stay on the page.
    await expect(page.getByText('Packets', { exact: true }).first()).toBeVisible();
  });

  test('a link opens the capture it names, however old', async ({ page }) => {
    const { results } = await apiGet(page, 'sessions/?page_size=100');
    const asked = results.at(-1);
    test.skip(results.length < 2, 'needs two captures');
    // The list as it is when the capture asked for is beyond its first page.
    await page.route('**/api/sessions/?*', (route) => route.fulfill({
      json: { count: 200, next: 'more', previous: null, results: results.slice(0, 1) },
    }));
    await page.goto(`/dashboard?session=${asked.id}`);
    await expect(page.getByRole('combobox').first()).toContainText(`#${asked.id} · ${asked.name}`);
    await expect(page.getByRole('button', { name: /List older captures \(200 in all\)/ })).toBeVisible();
  });

  test('a capture that does not exist is said not to exist', async ({ page }) => {
    await page.goto('/dashboard?session=99999999');
    await expect(page.getByText(/There is no capture #99999999\. The newest one is shown\./)).toBeVisible();
  });

  test('a viewer is not offered the live watch', async ({ viewerPage }) => {
    await viewerPage.goto('/dashboard');
    await expect(viewerPage.getByText('Packets seen')).toBeVisible();
    await expect(viewerPage.getByRole('button', { name: 'Start watching' })).toHaveCount(0);
  });
});

test.describe('accounts and sessions', () => {
  test('an approval queue that could not be read is not an empty one', async ({ adminPage }) => {
    await failing(adminPage, '**/auth/accounts/pending/');
    await adminPage.goto('/approvals');
    await expect(adminPage.getByRole('button', { name: 'Try again' })).toBeVisible();
    await expect(adminPage.getByText(/No applications waiting/)).toHaveCount(0);

    await adminPage.unroute('**/auth/accounts/pending/');
    await adminPage.getByRole('button', { name: 'Try again' }).click();
    await expect(adminPage.getByRole('button', { name: 'Try again' })).toHaveCount(0);
  });

  // Signed in by hand: the fixture puts the tokens back at every navigation,
  // which would hide the page throwing them away.
  const signInByHand = async (page, access) => {
    await page.goto('/login');
    await page.evaluate((token) => {
      sessionStorage.setItem('access_token', token);
      sessionStorage.setItem('refresh_token', 'works-once');
    }, access);
  };

  test('one renewal serves every request that needs it', async ({ anonymousPage }) => {
    let renewals = 0;
    await anonymousPage.route('**/auth/login/refresh/', async (route) => {
      renewals += 1;
      const first = renewals === 1;
      await new Promise((done) => { setTimeout(done, 300); });
      await route.fulfill({
        status: first ? 200 : 401,
        json: first ? { access: tokensFor('investigator').access, refresh: 'next' } : { detail: 'spent' },
      });
    });
    await signInByHand(anonymousPage, 'expired.expired.expired');
    await anonymousPage.goto('/evidence');
    await expect(anonymousPage.getByText('SHA-256 (primary)').first()).toBeVisible();
    await expect(anonymousPage).toHaveURL(/\/evidence/);
    expect(renewals).toBe(1);
  });

  test('a server that is restarting does not sign the officer out', async ({ anonymousPage }) => {
    await failing(anonymousPage, '**/auth/login/refresh/', 503, 'restarting');
    await signInByHand(anonymousPage, 'expired.expired.expired');
    await anonymousPage.goto('/evidence');
    await expect(anonymousPage.getByText(/You are still signed in/).first()).toBeVisible();
    await expect(anonymousPage).toHaveURL(/\/evidence/);
    expect(await anonymousPage.evaluate(() => sessionStorage.getItem('refresh_token'))).toBe('works-once');
  });
});

/** An exhibit under no case: one that is there, or a capture of one packet sealed for this. */
async function unfiledExhibit(page) {
  const free = async () =>
    (await apiGet(page, 'evidence/?page_size=500')).results.find((r) => !r.case);
  const existing = await free();
  if (existing) return existing;
  const packet = Buffer.concat([Buffer.alloc(12, 2), Buffer.from('0800', 'hex'), Buffer.alloc(46)]);
  const head = Buffer.alloc(40);
  [[0xa1b2c3d4, 0], [65535, 16], [1, 20], [1_700_000_000, 24], [packet.length, 32], [packet.length, 36]]
    .forEach(([value, at]) => head.writeUInt32LE(value, at));
  head.writeUInt16LE(2, 4);
  head.writeUInt16LE(4, 6);
  const answer = await page.request.post(`${API_BASE}/capture/upload/`, {
    headers: { Authorization: `Bearer ${tokensFor('investigator').access}` },
    multipart: {
      file: { name: 'one-packet.pcap', mimeType: 'application/octet-stream', buffer: Buffer.concat([head, packet]) },
      provenance: 'synthetic',
    },
  });
  expect(answer.ok(), await answer.text()).toBeTruthy();
  return free();
}

test.describe('cases', () => {
  test('an exhibit is filed under a case and taken off with a reason', async ({ page }) => {
    const number = `E2E/${Date.now()}`;
    const exhibit = await unfiledExhibit(page);

    await page.goto('/cases');
    await page.getByRole('button', { name: 'Register a case' }).click();
    await page.getByLabel(/^Case number/).fill(number);
    await page.getByLabel(/^Title/).fill('Browser test');
    await page.getByLabel(/^Police station/).fill('Test station');
    await page.getByLabel(/^Opened on/).fill('2026-12-01');
    await page.getByRole('button', { name: 'Register', exact: true }).click();

    const card = page.getByTestId('case').filter({ hasText: number });
    await card.getByRole('button', { name: 'Exhibits (0) and officers' }).click();
    await card.getByRole('textbox', { name: 'Exhibit number' }).fill('NO-SUCH-EXHIBIT');
    await card.getByRole('button', { name: 'File under this case' }).click();
    await expect(card.getByText('There is no exhibit numbered NO-SUCH-EXHIBIT.')).toBeVisible();

    await card.getByRole('textbox', { name: 'Exhibit number' }).fill(exhibit.exhibit_number);
    await card.getByRole('button', { name: 'File under this case' }).click();
    await card.getByRole('button', { name: `Take ${exhibit.exhibit_number} off this case` }).click();
    await expect(card.getByRole('button', { name: 'Take off and record' })).toBeDisabled();
    await card.getByRole('textbox', { name: 'Reason' }).fill('Filed under the wrong number');
    await card.getByRole('button', { name: 'Take off and record' }).click();
    await expect(card.getByText('No exhibits are filed under this case.')).toBeVisible();

    // An investigator may add an examiner, and not make an expert of anybody else.
    await card.getByRole('textbox', { name: 'Username' }).fill('viewer');
    await card.getByRole('combobox').click();
    await page.getByRole('option', { name: 'FSL / Examiner' }).click();
    await card.getByRole('button', { name: 'Add to this case' }).click();
    await expect(card.getByText(/viewer does not hold FSL \/ Examiner clearance/)).toBeVisible();
    await card.getByRole('textbox', { name: 'Username' }).fill('expert');
    await card.getByRole('button', { name: 'Add to this case' }).click();
    await card.getByRole('button', { name: 'Take expert off this case' }).click();
    await expect(card.getByText('Nobody is assigned to this case.')).toBeVisible();

    const chain = await apiGet(page, `evidence/${exhibit.id}/custody/`);
    expect(chain.chain_intact).toBe(true);
    expect(chain.events.at(-1).detail).toContain('Filed under the wrong number');
  });

  test('a viewer reads the cases and changes none', async ({ viewerPage }) => {
    await viewerPage.goto('/cases');
    await expect(viewerPage.getByTestId('list-position')).toBeVisible();
    await expect(viewerPage.getByRole('button', { name: 'Register a case' })).toHaveCount(0);
  });
});

test.describe('samples', () => {
  test('a viewer can list the examinations and is not offered a new one', async ({ viewerPage }) => {
    const answer = await viewerPage.request.get(`${API_BASE}/samples/examinations/`, {
      headers: { Authorization: `Bearer ${tokensFor('viewer').access}` },
    });
    expect(answer.status()).toBe(200);
    await viewerPage.goto('/samples');
    await expect(viewerPage.getByText('Examinations already made', { exact: true })).toBeVisible();
    await expect(viewerPage.locator('input[type=file]')).toHaveCount(0);
  });
});

test.describe('an exhibit changes hands', () => {
  test('a hand-over goes into the custody log, and a viewer is not offered it', async ({
    page, viewerPage,
  }) => {
    const exhibit = (await apiGet(page, 'evidence/?page_size=1')).results[0];
    const address = `/evidence?search=${encodeURIComponent(exhibit.exhibit_number)}`;
    const letter = `FSL/${Date.now()}`;

    await page.goto(address);
    await page.getByRole('button', { name: /Show chain of custody/ }).first().click();
    const record = page.getByRole('button', { name: 'Record hand-over' });
    await expect(record).toBeDisabled();
    await page.getByLabel('Handed over to').fill('State FSL, Gandhinagar');
    await page.getByLabel('Purpose').fill('Examination');
    await page.getByLabel('Letter or receipt number').fill(letter);
    await record.click();
    await expect(page.getByText(new RegExp(`Handed over to: State FSL.*${letter}`))).toBeVisible();
    await expect(page.getByText(/Custody chain intact/)).toBeVisible();
    await expect(page.getByText(/\d{4}-\d\d-\d\d \d\d:\d\d:\d\d IST/).first()).toBeVisible();

    // A package that is not one is refused in words, and nothing is entered.
    const before = await apiGet(page, `evidence/${exhibit.id}/custody/`);
    await page.locator('input[type=file][accept*=json]').setInputFiles({
      name: 'x.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
    });
    await expect(page.getByText(/That package cannot be relied on/)).toBeVisible();
    const after = await apiGet(page, `evidence/${exhibit.id}/custody/`);
    expect(after.events.length).toBe(before.events.length);

    await viewerPage.goto(address);
    await viewerPage.getByRole('button', { name: /Show chain of custody/ }).first().click();
    await expect(viewerPage.getByText(/Custody chain intact/)).toBeVisible();
    await expect(viewerPage.getByRole('button', { name: 'Record hand-over' })).toHaveCount(0);
  });
});
