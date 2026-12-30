# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
A copy of the whole laboratory, checked when it is made and again when it is
used: the database, the evidence store, the applied updates, and the keys.

    manage.py backup_lab  DIR --keys-to OTHER_DIR
    manage.py restore_lab DIR --keys-from OTHER_DIR
    manage.py reset_lab   --backup DIR

The keys go somewhere else. The store is encrypted so that a stolen disk is not
a stolen case, and a backup holding the store beside its key would undo that. A
backup without the keys anywhere is as bad: every exhibit in it is unreadable.
So `backup_lab` insists on being told which of the two is wanted.

DIR holds:
    manifest.json     what is here: every file's size and SHA-256, the exhibits
                      with their sealed hashes, and which keys open them
    database.sqlite3  or database.dump, made by pg_dump
    store/  updates/
"""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from django.conf import settings
from django.db import connection, connections
from django.utils import timezone

from netforensiq_backend.version import get_version

from . import crypto, signing

FORMAT = 'netforensiq-backup/1'
MANIFEST = 'manifest.json'
KEYS = {'evidence': 'evidence.key', 'signing': 'signing.key'}
SPARE = 64 * 1024 * 1024        # room to leave on the destination


class BackupError(Exception):
    """Something that has to be put right first. The message says what."""


# ── files ───────────────────────────────────────────────────────────────────

def _digest(path):
    digest, size = hashlib.sha256(), 0
    with open(path, 'rb') as fh:
        while block := fh.read(1024 * 1024):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def _files_below(root):
    """Regular files and links below `root`, as relative paths, in a fixed order."""
    root = Path(root)
    for folder, _dirs, names in os.walk(root):
        links = [d for d in _dirs if (Path(folder) / d).is_symlink()]
        for name in sorted(names + links):
            yield (Path(folder) / name).relative_to(root)


def _copy_tree(source, target, area, listed):
    """Copy `source` to `target`, noting each file as `area/relative` in `listed`."""
    source, target = Path(source), Path(target)
    target.mkdir(parents=True, exist_ok=True)
    if not source.exists():
        return
    for relative in _files_below(source):
        here, there = source / relative, target / relative
        there.parent.mkdir(parents=True, exist_ok=True)
        name = f'{area}/{relative.as_posix()}'
        if here.is_symlink():
            link = os.readlink(here)
            if os.path.isabs(link):
                link = os.path.relpath(link, here.parent)
            os.symlink(link, there)
            listed[name] = {'link': link}
            continue
        shutil.copy2(here, there)
        size, digest = _digest(there)
        listed[name] = {'size': size, 'sha256': digest}


def _size_below(root):
    root = Path(root)
    return sum((root / f).lstat().st_size for f in _files_below(root)) if root.exists() else 0


# ── the database ────────────────────────────────────────────────────────────

def _postgres(tool, *arguments):
    """Run pg_dump or pg_restore against the configured database."""
    config = connection.settings_dict
    program = shutil.which(tool)
    if program is None:
        raise BackupError(
            f'{tool} is not installed here. Install the PostgreSQL client, of the server\'s '
            f'version or newer.')
    command = [program, '--host', str(config['HOST'] or 'localhost'), '--port',
               str(config['PORT'] or 5432), '--username', config['USER'], '--no-password',
               '--dbname', config['NAME'], *arguments]
    done = subprocess.run(command, env={**os.environ, 'PGPASSWORD': config['PASSWORD'] or ''},
                          capture_output=True, text=True)
    if done.returncode:
        raise BackupError(f'{tool} failed: {done.stderr.strip()[-600:]}')


def _dump_database(folder):
    if connection.vendor == 'sqlite':
        target = folder / 'database.sqlite3'
        connection.ensure_connection()
        with closing(sqlite3.connect(target)) as out:
            # SQLite's own online copy: consistent while others go on writing.
            connection.connection.backup(out)
        return target
    if connection.vendor == 'postgresql':
        target = folder / 'database.dump'
        _postgres('pg_dump', '--format=custom', '--no-owner', '--file', str(target))
        return target
    raise BackupError(f'No backup is written for {connection.vendor}.')


def _tables():
    with connection.cursor() as cursor:
        return set(connection.introspection.table_names(cursor))


def _in_use():
    """What this installation already holds, in words, or ''."""
    from accounts.models import User

    from .models import EvidenceRecord

    tables, held = _tables(), []
    for model, noun in ((EvidenceRecord, 'exhibit'), (User, 'account')):
        if model._meta.db_table in tables:
            count = model.objects.count()
            if count:
                held.append(f'{count} {noun}{"" if count == 1 else "s"}')
    for root, where in ((settings.MEDIA_ROOT, 'the evidence store'),
                        (settings.UPDATES_ROOT, 'the applied updates')):
        files = sum(1 for _ in _files_below(root))
        if files:
            held.append(f'{files} file{"" if files == 1 else "s"} in {where}')
    return ', '.join(held)


# ── the keys ────────────────────────────────────────────────────────────────

def _key_ids():
    """Public identifiers of the configured keys. Never the keys."""
    evidence = crypto.load_key(create=False)
    private = signing.load_private_key(create=False)
    return {
        'evidence': crypto.key_id(evidence) if evidence else '',
        'signing': signing.fingerprint(signing.public_key_bytes(private)) if private else '',
    }


def _key_paths():
    return {'evidence': crypto._key_file(), 'signing': signing._key_file()}


def _inside(path, folder):
    path, folder = Path(path).resolve(), Path(folder).resolve()
    return path == folder or folder in path.parents


def _copy_keys(folder):
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    copied, elsewhere = [], []
    for kind, path in _key_paths().items():
        if path.exists():
            if not crypto.write_key_file(folder / KEYS[kind], path.read_text()):
                if (folder / KEYS[kind]).read_text().strip() != path.read_text().strip():
                    raise BackupError(
                        f'{folder / KEYS[kind]} already holds a different key. It was left alone.')
            copied.append(kind)
        elif _key_ids()[kind]:
            elsewhere.append(kind)
    return copied, elsewhere


# ── backup ──────────────────────────────────────────────────────────────────

def backup(folder, keys_to=None):
    """Write a backup into the new directory `folder`; return its manifest."""
    from .models import EvidenceRecord, Section63Certificate

    folder = Path(folder)
    if folder.exists() and any(folder.iterdir()):
        raise BackupError(f'{folder} is not empty. A backup goes into a directory of its own.')
    for source in (settings.MEDIA_ROOT, settings.UPDATES_ROOT):
        if _inside(folder, source):
            raise BackupError(f'{folder} is inside {source}, which is being copied.')
    if keys_to is not None and (_inside(keys_to, folder) or _inside(folder, keys_to)):
        raise BackupError(
            'The keys cannot go inside the backup, or the backup beside them: whoever has '
            'both can read every exhibit. Give --keys-to another place.')

    nearest = folder
    while not nearest.exists():
        nearest = nearest.parent
    needed = _size_below(settings.MEDIA_ROOT) + _size_below(settings.UPDATES_ROOT) + SPARE
    if connection.vendor == 'sqlite':
        needed += Path(connection.settings_dict['NAME']).stat().st_size if Path(
            connection.settings_dict['NAME']).exists() else 0
    free = shutil.disk_usage(nearest).free
    if free < needed:
        raise BackupError(f'{nearest} has {free:,} bytes free and about {needed:,} are needed.')

    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)

    exhibits = [
        {'exhibit_number': r.exhibit_number, 'sha256': r.sha256_hash,
         'stored': _relative(r.stored_path), 'custody_entries': r.custody_events.count(),
         'key_id': r.encryption_key_id}
        for r in EvidenceRecord.objects.order_by('id')]
    documents = {_relative(c.pdf_path): c.pdf_sha256
                 for c in Section63Certificate.objects.exclude(pdf_path='').exclude(pdf_sha256='')}

    listed = {}
    database = _dump_database(folder)
    size, digest = _digest(database)
    listed[database.name] = {'size': size, 'sha256': digest}
    _copy_tree(settings.MEDIA_ROOT, folder / 'store', 'store', listed)
    _copy_tree(settings.UPDATES_ROOT, folder / 'updates', 'updates', listed)

    missing = [e['exhibit_number'] for e in exhibits if f"store/{e['stored']}" not in listed]
    changed = [name for name, digest in documents.items()
               if f'store/{name}' in listed and listed[f'store/{name}'].get('sha256') != digest]

    manifest = {
        'format': FORMAT, 'made_at': timezone.now().isoformat(), 'version': get_version(),
        'database': connection.vendor, 'store_was_at': str(Path(settings.MEDIA_ROOT).resolve()),
        'keys': _key_ids(), 'exhibits': exhibits, 'files': listed,
        # Said here and by the command. The backup is still worth keeping.
        'exhibits_without_a_file': missing, 'documents_changed': changed,
    }
    if keys_to is not None:
        manifest['keys_copied'], manifest['keys_elsewhere'] = _copy_keys(Path(keys_to))
    else:
        manifest['keys_copied'] = []
        manifest['keys_elsewhere'] = [k for k, v in manifest['keys'].items() if v]
    text = json.dumps(manifest, indent=1, sort_keys=True)
    (folder / MANIFEST).write_text(text)
    return manifest, hashlib.sha256(text.encode()).hexdigest()


def _relative(path):
    """A stored path relative to the store, or as it is when outside it."""
    if not path:
        return ''
    try:
        return Path(path).resolve().relative_to(Path(settings.MEDIA_ROOT).resolve()).as_posix()
    except ValueError:
        return str(path)


# ── check ───────────────────────────────────────────────────────────────────

def check(folder):
    """The manifest of a backup every byte of which is as it was written."""
    folder = Path(folder)
    try:
        manifest = json.loads((folder / MANIFEST).read_text())
    except (OSError, ValueError) as exc:
        raise BackupError(f'{folder} is not a finished backup: {exc}') from None
    if not isinstance(manifest, dict) or manifest.get('format') != FORMAT:
        raise BackupError(f'{folder / MANIFEST} is not a {FORMAT} manifest.')

    problems = []
    for name, was in manifest['files'].items():
        path = folder / name
        if not _inside(path.parent, folder):
            raise BackupError(f'The manifest names a file outside the backup: {name}')
        if 'link' in was:
            if not path.is_symlink() or os.readlink(path) != was['link']:
                problems.append(f'{name}: the link is missing or points elsewhere')
        elif path.is_symlink() or not path.is_file():
            problems.append(f'{name}: missing')
        elif _digest(path) != (was['size'], was['sha256']):
            problems.append(f'{name}: changed since the backup was made')
    there = {f.as_posix() for f in _files_below(folder)} - {MANIFEST}
    problems += [f'{name}: not listed in the manifest'
                 for name in sorted(there - set(manifest['files']))]
    if problems:
        more = f' and {len(problems) - 8} more' if len(problems) > 8 else ''
        raise BackupError('This backup is damaged. ' + '; '.join(problems[:8]) + more)
    return manifest


# ── restore ─────────────────────────────────────────────────────────────────

def _check_keys(manifest, keys_from):
    """The key files to put in place, by kind, after seeing that they are the right ones."""
    found = {}
    for kind, wanted in manifest['keys'].items():
        if not wanted:
            continue
        given = Path(keys_from) / KEYS[kind] if keys_from else None
        if given is not None and given.exists():
            seed = given.read_text()
            if _identify(kind, seed) != wanted:
                raise BackupError(f'{given} is not the {kind} key this backup was made with.')
            found[kind] = seed
        elif _key_ids()[kind] != wanted:
            raise BackupError(
                f'The {kind} key of this backup is not here. Give the directory it was copied '
                f'to with --keys-from, or configure it. Without it '
                + ('no exhibit can be read.' if kind == 'evidence'
                   else 'new packages would carry a fingerprint nobody has been given.'))
    for kind, path in _key_paths().items():
        if kind in found and path.exists() and path.read_text().strip() != found[kind].strip():
            raise BackupError(f'{path} already holds a different {kind} key. It was left alone.')
    return found


def _identify(kind, text):
    import base64
    raw = base64.b64decode(text.strip())
    if kind == 'evidence':
        return crypto.key_id(raw)
    return signing.fingerprint(signing.public_key_bytes(signing._from_seed(raw, 'the key file')))


def restore(folder, keys_from=None):
    """Put a checked backup into this empty installation; return what was verified."""
    folder = Path(folder)
    manifest = check(folder)
    if manifest['database'] != connection.vendor:
        raise BackupError(f"The backup is of a {manifest['database']} database and this "
                          f'installation uses {connection.vendor}.')
    held = _in_use()
    if held:
        raise BackupError(f'This installation is not empty: {held}. Restoring would overwrite '
                          f'it. Restore into a new installation.')
    keys = _check_keys(manifest, keys_from)

    # Files first: if the disk fills up here there is no database yet that
    # speaks of exhibits it does not have.
    for area, root in (('store', settings.MEDIA_ROOT), ('updates', settings.UPDATES_ROOT)):
        shutil.copytree(folder / area, root, symlinks=True, dirs_exist_ok=True)
    for kind, text in keys.items():
        crypto.write_key_file(_key_paths()[kind], text.strip())

    if connection.vendor == 'sqlite':
        target = Path(connection.settings_dict['NAME'])
        connections.close_all()
        for suffix in ('', '-wal', '-shm'):
            Path(f'{target}{suffix}').unlink(missing_ok=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(folder / 'database.sqlite3', target)
        os.chmod(target, 0o600)
    else:
        with connection.cursor() as cursor:
            cursor.execute('DROP SCHEMA public CASCADE; CREATE SCHEMA public')
        connections.close_all()
        _postgres('pg_restore', '--no-owner', '--exit-on-error', str(folder / 'database.dump'))

    from django.core.management import call_command
    call_command('migrate', interactive=False, verbosity=0)
    _move_paths(manifest['store_was_at'])
    return verify_everything(manifest)


def _move_paths(was):
    """Rows hold absolute paths; the store may be somewhere else now."""
    from capture.models import ThirdPartyReport

    from .models import EvidenceRecord, Section63Certificate

    now = Path(settings.MEDIA_ROOT).resolve()
    if str(now) == was:
        return
    for model, field in ((EvidenceRecord, 'stored_path'), (Section63Certificate, 'pdf_path'),
                         (ThirdPartyReport, 'stored_path')):
        for pk, path in model.objects.values_list('pk', field):
            try:
                inside = Path(path).relative_to(was)
            except ValueError:
                continue
            model.objects.filter(pk=pk).update(**{field: str(now / inside)})


def verify_everything(manifest):
    """Check every exhibit and custody log, and compare them with the manifest."""
    from .models import EvidenceRecord
    from .service import verify_custody_chain

    result = {'exhibits': 0, 'problems': []}
    listed = {e['exhibit_number']: e for e in manifest['exhibits']}
    for record in EvidenceRecord.objects.order_by('id'):
        result['exhibits'] += 1
        number = record.exhibit_number
        ok, _computed = record.verify()
        if not ok:
            result['problems'].append(
                f'{number}: ' + (record.unchecked_reason or 'does not match its sealed hash'))
        intact, problems = verify_custody_chain(record)
        if not intact:
            result['problems'].append(f'{number}: custody log: {"; ".join(problems)}')
        was = listed.pop(number, None)
        if was is None or was['sha256'] != record.sha256_hash:
            result['problems'].append(f'{number}: not as the manifest lists it')
    result['problems'] += [f'{number}: in the manifest and not in the database' for number in listed]
    return result


# ── reset ───────────────────────────────────────────────────────────────────

def reset(folder):
    """
    Empty this installation, given a backup that holds everything in it.

    The keys stay: they open the backup, and a new exhibit under the same key
    does no harm.
    """
    from django.core.management import call_command

    from . import log_guard
    from .models import EvidenceRecord

    manifest = check(folder)
    ids = _key_ids()
    if manifest['keys'] != ids:
        raise BackupError('The backup was made with other keys than the ones configured now.')
    saved = {(e['exhibit_number'], e['sha256'], e['custody_entries']) for e in manifest['exhibits']
             if f"store/{e['stored']}" in manifest['files']}
    lost = [r.exhibit_number for r in EvidenceRecord.objects.order_by('id')
            if (r.exhibit_number, r.sha256_hash, r.custody_events.count()) not in saved]
    if lost:
        raise BackupError(f'The backup does not hold {len(lost)} exhibit(s) as they are now, '
                          f'the first being {lost[0]}. Make a new one.')

    log_guard.remove()
    call_command('flush', interactive=False, verbosity=0)
    for name in ('pcaps', 'certificates', 'third_party'):
        shutil.rmtree(Path(settings.MEDIA_ROOT) / name, ignore_errors=True)
    shutil.rmtree(settings.UPDATES_ROOT, ignore_errors=True)
    if settings.CUSTODY_LOG_GUARD:
        log_guard.install()
    return len(saved)
