// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
/*
 * NetForensiq case package verifier — the checks, with no DOM.
 *
 * Written as a classic script, not an ES module: a module cannot be loaded from
 * a file:// page in Chrome, and this page is meant to be opened from a USB
 * stick. The same file runs in Node for the tests and the command-line tool.
 *
 * It mirrors evidence/case_package.py:verify_package. Two implementations that
 * must agree catch what one cannot; verifier/test/ builds packages with the
 * Python one and verifies them with this one, and runs the tamper cases through
 * both.
 *
 * What a pass means, and does not, is in verifier/README.md and on the page.
 */
(function (root, factory) {
  'use strict';
  var api = { create: factory };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  else { root.NFVerify = api; }
})(typeof self !== 'undefined' ? self : this, function (noble) {
  'use strict';

  var FORMAT = 'netforensiq.case-package/1';
  var MANIFEST_SCHEMA = 'netforensiq.case-manifest/1';
  // Prepended to what is signed, so a signature over a case package cannot be
  // replayed as one over a different document type.
  var CONTEXT = 'netforensiq.case-package/1\n';
  var HEX64 = /^[0-9a-f]{64}$/;
  var CHUNK = 4 * 1024 * 1024;

  var encoder = new TextEncoder();

  function utf8(text) { return encoder.encode(text); }

  function toHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
  }

  // Strict: padding and alphabet checked, because atob() is lenient about both.
  function fromBase64(text) {
    if (typeof text !== 'string' || text.length % 4 !== 0 ||
        !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) { return null; }
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) { bytes[i] = binary.charCodeAt(i); }
    return bytes;
  }

  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }

  function normaliseFingerprint(text) {
    return String(text || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  }

  function displayFingerprint(hex) {
    var groups = [];
    for (var i = 0; i < hex.length; i += 8) { groups.push(hex.slice(i, i + 8)); }
    return groups.join(' ');
  }

  // sha256 over the UTF-8 of: evidence_id|sequence|action|actor_badge|actor_ip|
  // detail|timestamp|previous_hash — the strings exactly as the package gives
  // them. The timestamp is never reformatted here: Python's isoformat() drops
  // the fractional part when it is zero, and a verifier that formats dates
  // itself would report tampering on exactly those entries.
  function entryHash(evidenceId, entry) {
    var payload = [
      String(evidenceId), String(entry.sequence), entry.action, entry.actor_badge,
      entry.actor_ip, entry.detail, entry.timestamp, entry.previous_hash
    ].join('|');
    return toHex(noble.sha256(utf8(payload)));
  }

  // Fields that must not contain '|'. With these free of it the hashed text has
  // one reading; a package where one holds '|' could have had its fields
  // re-split without changing any hash. Mirrors NO_PIPE_FIELDS in case_package.py.
  var NO_PIPE_FIELDS = ['action', 'actor_badge', 'actor_ip', 'timestamp', 'previous_hash'];

  function chainProblems(evidenceId, custody) {
    var events = (custody && custody.events) || [];
    var problems = [];
    if (!events.length) { return ['the custody log is empty']; }
    var previous = '';
    for (var i = 0; i < events.length; i++) {
      var entry = events[i];
      var n = entry.sequence;
      if (n !== i + 1) {
        problems.push('entry ' + (i + 1) + ' is numbered ' + n +
          ': an entry is missing or reordered');
      }
      if (entry.previous_hash !== previous) {
        problems.push('entry #' + n + ': previous_hash does not match the entry before it');
      }
      for (var f = 0; f < NO_PIPE_FIELDS.length; f++) {
        if (String(entry[NO_PIPE_FIELDS[f]] || '').indexOf('|') !== -1) {
          problems.push('entry #' + n + ': ' + NO_PIPE_FIELDS[f] + " contains '|', so the " +
            "entry's hash does not fix which text belongs to which field");
        }
      }
      // Written by NetForensiq when it found the log did not end where it should.
      if (entry.action === 'log_gap') {
        problems.push('entry #' + n + ' records a break in this log: ' + entry.detail);
      }
      if (!HEX64.test(String(entry.entry_hash))) {
        problems.push('entry #' + n + ': entry_hash is not a SHA-256 digest');
      } else if (entryHash(evidenceId, entry) !== entry.entry_hash) {
        problems.push('entry #' + n + ': content has been altered');
      }
      previous = entry.entry_hash;
    }
    if (custody.event_count !== events.length) {
      problems.push('the package says ' + custody.event_count + ' entries, it carries ' +
        events.length);
    }
    if (custody.head_hash !== previous) {
      problems.push("the package head_hash is not the last entry's hash");
    }
    return problems;
  }

  // Entries dated before the one they follow. A wrong clock is not an altered
  // log, so these are told to the reader and never fail the package.
  function clockProblems(custody) {
    var events = (custody && custody.events) || [];
    var notes = [];
    var utc = /\+00:00$/;
    for (var i = 1; i < events.length; i++) {
      var before = events[i - 1].timestamp, now = events[i].timestamp;
      // ISO 8601 text in one zone sorts in time order; other zones are left alone.
      if (utc.test(now) && utc.test(before) && now < before) {
        notes.push('entry #' + events[i].sequence + ' is dated ' + now + ', earlier than the ' +
          "entry before it (" + before + "): the laboratory's clock was changed, or was wrong, " +
          'between them');
      }
    }
    return notes;
  }

  // ── reading, strictly ──
  //
  // A verifier that guesses what a malformed field was meant to say will, sooner
  // or later, guess differently from another verifier. So the shape is checked
  // before anything in it is used, and whatever is not as expected fails. The
  // table, the order and the wording are the same in evidence/case_package.py.
  var MAX_DEPTH = 64;
  var SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/;
  var FAMILY = /^(netforensiq\.case-(?:package|manifest)\/)([1-9][0-9]{0,8})$/;

  var ENTRY = [
    ['sequence', 'whole'], ['action', 'text'], ['actor_badge', 'text'], ['actor_ip', 'text'],
    ['detail', 'text'], ['timestamp', 'text'], ['previous_hash', 'text'], ['entry_hash', 'text']
  ];
  var CUSTODY = [['event_count', 'whole'], ['head_hash', 'text'], ['events', ENTRY]];
  var CERTIFICATE = [
    ['reference', 'text'], ['certified_sha256', 'text'],
    ['is_complete', 'flag?'], ['pdf_sha256', 'text?']
  ];
  var EXHIBIT = [
    ['evidence_id', 'whole'], ['exhibit_number', 'text'], ['sha256', 'text'],
    ['sha1', 'text?'], ['md5', 'text?'], ['file_size_bytes', 'whole?'],
    ['original_filename', 'text?'], ['provenance_label', 'text?'],
    ['is_demonstration_only', 'flag?'], ['sealed_at', 'text?'],
    ['fir_number', 'text?'], ['police_station', 'text?'],
    ['acquisition?', [['seized_from', 'text?']]],
    ['content_check', [['intact', 'flag?'], ['reason', 'text?'], ['computed_sha256', 'text?']]],
    ['custody', CUSTODY],
    ['certificates', CERTIFICATE]
  ];
  var MANIFEST = [
    ['case?', [['case_number', 'text?'], ['title', 'text?'],
               ['fir_number', 'text?'], ['police_station', 'text?']]],
    ['tool?', [['name', 'text?'], ['version', 'text?'], ['apk_engine_version', 'text?'],
               ['rule_base_rates_sha256', 'text?']]],
    ['exhibits', EXHIBIT]
  ];
  var LISTS = ['events', 'certificates', 'exhibits'];

  function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  // An own field, or null when it is absent.
  function field(object, name) {
    var own = Object.prototype.hasOwnProperty.call(object, name) ? object[name] : null;
    return own === undefined ? null : own;
  }

  // The first thing in `value` that is not as the table says, or ''.
  function shapeProblem(value, fields, path) {
    if (!isObject(value)) { return (path || 'the manifest') + ' is not an object'; }
    for (var i = 0; i < fields.length; i++) {
      var name = fields[i][0], kind = fields[i][1];
      var optional = /\?$/.test(name) || (typeof kind === 'string' && /\?$/.test(kind));
      name = name.replace(/\?$/, '');
      var where = path ? path + '.' + name : name;
      var item = field(value, name);
      var problem;
      if (item === null) {
        if (optional) { continue; }
        return where + ' is missing';
      }
      if (LISTS.indexOf(name) !== -1) {
        if (!Array.isArray(item)) { return where + ' is not a list'; }
        for (var j = 0; j < item.length; j++) {
          problem = shapeProblem(item[j], kind, where + '[' + j + ']');
          if (problem) { return problem; }
        }
      } else if (Array.isArray(kind)) {
        problem = shapeProblem(item, kind, where);
        if (problem) { return problem; }
      } else if (kind.indexOf('text') === 0 && typeof item !== 'string') {
        return where + ' is not text';
      } else if (kind.indexOf('whole') === 0 && !Number.isSafeInteger(item)) {
        return where + ' is not a whole number';
      } else if (kind.indexOf('flag') === 0 && typeof item !== 'boolean') {
        return where + ' is not true or false';
      }
    }
    return '';
  }

  // { value, refused }: refused is '' or why the text was not accepted.
  function readJson(text) {
    var unreadable = 'not readable as JSON (damaged, or nested far deeper than a package is)';
    var value;
    try { value = JSON.parse(text); }
    catch (e) { return { value: null, refused: unreadable }; }
    var waiting = [[value, 1]];
    var notText = false;
    while (waiting.length) {
      var next = waiting.pop(), item = next[0], depth = next[1];
      if (typeof item === 'string') {
        notText = notText || SURROGATE.test(item);
      } else if (item !== null && typeof item === 'object') {
        if (depth > MAX_DEPTH) { return { value: null, refused: unreadable }; }
        var keys = Object.keys(item);
        for (var i = 0; i < keys.length; i++) {
          if (!Array.isArray(item)) { waiting.push([keys[i], depth + 1]); }
          waiting.push([item[keys[i]], depth + 1]);
        }
      }
    }
    if (notText) { return { value: null, refused: 'it holds a character that is not valid text' }; }
    return { value: value, refused: '' };
  }

  // Whether `stated` names a later version of the format `mine`.
  function newer(stated, mine) {
    var theirs = typeof stated === 'string' ? FAMILY.exec(stated) : null;
    var ours = FAMILY.exec(mine);
    return Boolean(theirs) && theirs[1] === ours[1] && Number(theirs[2]) > Number(ours[2]);
  }

  function newerText(stated, mine) {
    return 'this package is in a newer format (' + stated + ') than this verifier reads (' + mine +
      '). It has not been checked, and nothing here says anything is wrong with it. ' +
      'Use a newer verifier.';
  }

  function littleEndian(bytes) {
    var hex = '';
    for (var i = bytes.length - 1; i >= 0; i--) {
      hex += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return BigInt('0x' + hex);
  }

  // noble's strict mode (zip215: false) refuses keys of small order and numbers
  // written in more than one way, but it checks the equation multiplied by 8,
  // which lets through an R with a small-order part added. OpenSSL, on the
  // Python side, computes R and compares the bytes. This does both, so the two
  // accept exactly the same signatures (audit of 28 Dec 2026, bug 44).
  function validSignature(value, message, publicKey) {
    if (publicKey.length !== 32 || value.length !== 64) { return false; }
    try {
      if (!noble.ed25519.verify(value, message, publicKey, { zip215: false })) { return false; }
      var Point = noble.ed25519.Point;
      var r = value.slice(0, 32);
      var k = littleEndian(noble.sha512(concat(concat(r, publicKey), message))) % Point.Fn.ORDER;
      var expected = Point.BASE.multiplyUnsafe(littleEndian(value.slice(32)))
        .subtract(Point.fromBytes(publicKey).multiplyUnsafe(k));
      return toHex(expected.toBytes()) === toHex(r);
    } catch (e) { return false; }
  }

  // [level, sentence] for what the laboratory said about its own copy.
  function contentResult(exhibit) {
    var check = exhibit.content_check;
    var intact = field(check, 'intact');
    var reason = field(check, 'reason') || '';
    var computed = field(check, 'computed_sha256');
    if (intact === null) {
      return ['info', 'the laboratory could NOT check its stored copy when it made this package' +
        (reason ? ' (' + reason + ')' : '') + '. That does not mean the copy was altered, ' +
        'and it does not mean it was not. Hash your own copy to check it.'];
    }
    if (intact) {
      if (computed !== null && computed !== exhibit.sha256) {
        return ['fail', 'the package says the stored file matched, but the digest it gives is ' +
          'not the sealed SHA-256'];
      }
      return ['info', 'the laboratory re-hashed the stored file at export and it matched. This is ' +
        "the laboratory's statement; hash your own copy to check it yourself."];
    }
    if (computed !== null) {
      return ['fail', 'the stored file did NOT match its sealed hash when the package was made'];
    }
    if (reason) {
      return ['fail', 'the stored file failed its check when the package was made: ' + reason];
    }
    return ['fail', 'the laboratory did not confirm its stored copy when the package was made. ' +
      'Packages made before 29 December 2026 said this both when the copy failed the ' +
      'check and when it could not be checked; ask the laboratory which it was'];
  }

  /*
   * Verify a package. Returns { ok, checks, fingerprint, manifest }.
   * `checks` is [{ id, level: 'pass'|'fail'|'info', text }]. A package whose
   * signature does not verify, or whose signed contents do not have the expected
   * shape, returns no manifest: its contents are not shown as though they could
   * be trusted. It never throws: a package that broke the checks used to leave
   * the previous package's verdict on the page (bug 8).
   */
  function verifyPackage(text, expectedFingerprint) {
    try { return verify(text, expectedFingerprint); }
    catch (e) {
      return { ok: false, fingerprint: null, manifest: null, checks: [{
        id: 'envelope', level: 'fail', text: 'this package is malformed and could not be checked' }] };
    }
  }

  function verify(text, expectedFingerprint) {
    var checks = [];
    function add(id, level, message) { checks.push({ id: id, level: level, text: message }); }
    var result = { ok: false, checks: checks, fingerprint: null, manifest: null };

    var read = readJson(text);
    if (read.refused) { add('envelope', 'fail', read.refused); return result; }
    var envelope = read.value;
    var stated = isObject(envelope) ? field(envelope, 'format') : null;
    if (newer(stated, FORMAT)) { add('newer', 'fail', newerText(stated, FORMAT)); return result; }
    if (stated !== FORMAT) {
      add('envelope', 'fail', 'not a ' + FORMAT + ' file');
      return result;
    }
    add('envelope', 'pass', 'format ' + FORMAT);

    var sig = field(envelope, 'signature');
    var manifestJson = field(envelope, 'manifest_json');
    if (!isObject(sig) || field(sig, 'algorithm') !== 'ed25519' || typeof manifestJson !== 'string') {
      add('signature', 'fail', 'unsupported or missing signature');
      return result;
    }
    var publicKey = fromBase64(field(sig, 'public_key'));
    var value = fromBase64(field(sig, 'value'));
    if (!publicKey || !value) {
      add('signature', 'fail', 'the signature or public key is not valid base64');
      return result;
    }

    var fingerprint = toHex(noble.sha256(publicKey));
    result.fingerprint = fingerprint;

    if (!validSignature(value, concat(utf8(CONTEXT), utf8(manifestJson)), publicKey)) {
      add('signature', 'fail',
        'the signature does not match the manifest: the file has been altered since it ' +
        'was signed, or was not signed by this key');
      return result;
    }
    add('signature', 'pass', 'the manifest is exactly as it was signed');

    var written = field(sig, 'key_fingerprint');
    if (written !== null && written !== '' && written !== fingerprint) {
      add('fingerprint', 'fail',
        'the fingerprint written in the file is not the fingerprint of its key');
    } else if (expectedFingerprint) {
      if (normaliseFingerprint(expectedFingerprint) === fingerprint) {
        add('fingerprint', 'pass', 'the signing key matches the fingerprint you supplied');
      } else {
        add('fingerprint', 'fail', 'the signing key does NOT match the fingerprint you supplied');
      }
    } else {
      add('fingerprint', 'info',
        'signed by key ' + displayFingerprint(fingerprint) + '. A valid signature shows the ' +
        "file is unaltered and came from the holder of this key; it does not show the key is " +
        "the laboratory's. Compare the fingerprint with one you obtained separately.");
    }

    read = readJson(manifestJson);
    if (read.refused) {
      add('manifest', 'fail', 'the signed manifest cannot be read: ' + read.refused);
      return result;
    }
    var manifest = read.value;
    var schema = isObject(manifest) ? field(manifest, 'schema') : null;
    if (newer(schema, MANIFEST_SCHEMA)) {
      add('newer', 'fail', newerText(schema, MANIFEST_SCHEMA));
      return result;
    }
    if (schema !== MANIFEST_SCHEMA) {
      add('manifest', 'fail', 'the signed manifest is not a ' + MANIFEST_SCHEMA);
      return result;
    }
    var problem = shapeProblem(manifest, MANIFEST, '');
    if (!problem && !manifest.exhibits.length) { problem = 'it describes no exhibit'; }
    if (problem) {
      add('manifest', 'fail', 'the signed manifest is malformed: ' + problem);
      return result;
    }
    result.manifest = manifest;

    manifest.exhibits.forEach(function (exhibit) {
      var number = exhibit.exhibit_number || '?';
      var problems = chainProblems(exhibit.evidence_id, exhibit.custody);
      if (problems.length) {
        problems.forEach(function (p) { add('chain:' + number, 'fail', number + ': ' + p); });
      } else {
        add('chain:' + number, 'pass', number + ': custody chain intact (' +
          exhibit.custody.event_count + ' entries, every hash recomputed)');
      }
      clockProblems(exhibit.custody).forEach(function (note) {
        add('clock:' + number, 'info', number + ': ' + note);
      });
      if (!HEX64.test(exhibit.sha256)) {
        add('hash:' + number, 'fail', number + ': sha256 is not a SHA-256 digest');
      }
      var content = contentResult(exhibit);
      add('content:' + number, content[0], number + ': ' + content[1]);
      exhibit.certificates.forEach(function (cert) {
        if (cert.certified_sha256 !== exhibit.sha256) {
          add('certificate:' + cert.reference, 'fail', 'certificate ' + cert.reference +
            ' certifies a different hash from the exhibit it is filed against');
        }
      });
    });

    result.ok = !checks.some(function (c) { return c.level === 'fail'; });
    return result;
  }

  /*
   * Hash a file in 4 MB pieces, all three digests in one pass. `file` needs only
   * `size` and `slice(start, end).arrayBuffer()` (a browser File, or a small
   * adapter in Node). WebCrypto cannot hash incrementally, so a 500 MB capture
   * would have to be held in memory whole; the pure-JS hashes can stream.
   * SHA-256 is the decisive digest. SHA-1 and MD5 are computed because the
   * statutory schedule names them, and are never relied upon.
   */
  async function hashFile(file, onProgress) {
    var h256 = noble.sha256.create();
    var h1 = noble.sha1.create();
    var h5 = noble.md5.create();
    for (var offset = 0; offset < file.size; offset += CHUNK) {
      var buffer = await file.slice(offset, Math.min(offset + CHUNK, file.size)).arrayBuffer();
      var bytes = new Uint8Array(buffer);
      h256.update(bytes); h1.update(bytes); h5.update(bytes);
      if (onProgress) { onProgress(Math.min(offset + CHUNK, file.size), file.size); }
    }
    return {
      size: file.size,
      sha256: toHex(h256.digest()),
      sha1: toHex(h1.digest()),
      md5: toHex(h5.digest())
    };
  }

  // Which exhibit, or which certificate PDF, does a file with these digests belong to?
  function matchFile(manifest, digests) {
    var exhibits = (manifest && manifest.exhibits) || [];
    for (var i = 0; i < exhibits.length; i++) {
      var exhibit = exhibits[i];
      if (exhibit.sha256 === digests.sha256) {
        return {
          kind: 'exhibit', exhibit: exhibit,
          sizeMatches: exhibit.file_size_bytes === digests.size,
          sha1Matches: !exhibit.sha1 || exhibit.sha1 === digests.sha1,
          md5Matches: !exhibit.md5 || exhibit.md5 === digests.md5
        };
      }
      var certs = exhibit.certificates || [];
      for (var j = 0; j < certs.length; j++) {
        if (certs[j].pdf_sha256 && certs[j].pdf_sha256 === digests.sha256) {
          return { kind: 'certificate', exhibit: exhibit, certificate: certs[j] };
        }
      }
    }
    return null;
  }

  return {
    FORMAT: FORMAT, MANIFEST_SCHEMA: MANIFEST_SCHEMA,
    verifyPackage: verifyPackage, hashFile: hashFile, matchFile: matchFile,
    chainProblems: chainProblems, entryHash: entryHash,
    displayFingerprint: displayFingerprint, normaliseFingerprint: normaliseFingerprint
  };
});
