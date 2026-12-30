# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Database triggers that refuse to change or remove a custody entry.

The hash chain says afterwards that an entry was altered. These stop the
ordinary ways of altering one: an UPDATE or DELETE typed into a database
client, a script, a cascade from a deleted exhibit. What they do not stop is a
person who may change the schema, since that person can drop a trigger first.
The chain, and the end of the log printed on the documents that leave the lab,
remain the check on that person.

Two changes are still let through, because the application makes them:
  * the entry's own hash, once, from empty (the row has to exist before its
    timestamp, which the hash covers, is known);
  * the actor becoming NULL when that account is deleted. The badge in the row
    is what the hash covers, and it stays.

They are created after every `migrate` rather than by one migration: SQLite
rebuilds a table to alter it, and a trigger does not survive that.
"""

from django.conf import settings
from django.db import connections

TABLE = 'evidence_custodyevent'
REFUSED = 'custody entries are never changed or removed'

# Every column but actor_id and entry_hash, which have their own rule.
FIXED = ('id', 'evidence_id', 'sequence', 'action', 'actor_badge', 'actor_ip',
         'detail', 'timestamp', 'previous_hash')


def _altered(differs):
    fixed = [f'NEW."{c}" {differs} OLD."{c}"' for c in FIXED]
    return ' OR '.join(fixed + [
        f'(NEW."actor_id" {differs} OLD."actor_id" AND NEW."actor_id" IS NOT NULL)',
        f'(NEW."entry_hash" {differs} OLD."entry_hash" AND OLD."entry_hash" <> \'\')',
    ])


SQLITE = (
    f'CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON "{TABLE}" '
    f"WHEN {_altered('IS NOT')} BEGIN SELECT RAISE(ABORT, '{REFUSED}'); END",
    f'CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON "{TABLE}" '
    f"BEGIN SELECT RAISE(ABORT, '{REFUSED}'); END",
)
SQLITE_REMOVE = ('DROP TRIGGER IF EXISTS custody_no_update',
                 'DROP TRIGGER IF EXISTS custody_no_delete')

POSTGRES = (
    'CREATE OR REPLACE FUNCTION custody_refuse() RETURNS trigger LANGUAGE plpgsql AS '
    f"$$ BEGIN RAISE EXCEPTION '{REFUSED}' USING ERRCODE = 'integrity_constraint_violation'; END $$",
    f'CREATE OR REPLACE TRIGGER custody_no_update BEFORE UPDATE ON "{TABLE}" FOR EACH ROW '
    f"WHEN ({_altered('IS DISTINCT FROM')}) EXECUTE FUNCTION custody_refuse()",
    f'CREATE OR REPLACE TRIGGER custody_no_delete BEFORE DELETE ON "{TABLE}" FOR EACH ROW '
    'EXECUTE FUNCTION custody_refuse()',
    f'CREATE OR REPLACE TRIGGER custody_no_truncate BEFORE TRUNCATE ON "{TABLE}" '
    'FOR EACH STATEMENT EXECUTE FUNCTION custody_refuse()',
)
POSTGRES_REMOVE = tuple(f'DROP TRIGGER IF EXISTS {name} ON "{TABLE}"' for name in
                        ('custody_no_update', 'custody_no_delete', 'custody_no_truncate'))


def _run(alias, sqlite, postgres):
    connection = connections[alias]
    statements = {'sqlite': sqlite, 'postgresql': postgres}.get(connection.vendor, ())
    with connection.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


def _table_exists(alias):
    connection = connections[alias]
    with connection.cursor() as cursor:
        return TABLE in connection.introspection.table_names(cursor)


def install(alias='default'):
    if _table_exists(alias):
        _run(alias, SQLITE, POSTGRES)


def remove(alias='default'):
    if _table_exists(alias):
        _run(alias, SQLITE_REMOVE, POSTGRES_REMOVE)


def in_place(alias='default'):
    """Whether both triggers exist now. A person may have dropped them."""
    connection = connections[alias]
    query = {
        'sqlite': "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = %s "
                  "AND name IN ('custody_no_update', 'custody_no_delete')",
        'postgresql': "SELECT count(*) FROM pg_trigger WHERE tgrelid = %s::regclass "
                      "AND tgname IN ('custody_no_update', 'custody_no_delete') AND tgenabled <> 'D'",
    }.get(connection.vendor)
    if query is None:
        return False
    with connection.cursor() as cursor:
        cursor.execute(query, [TABLE])
        return cursor.fetchone()[0] == 2


def before_migrate(sender, using, plan=(), **kwargs):
    # A migration may have to rewrite rows, and SQLite copies the whole table.
    if plan:
        remove(using)


def after_migrate(sender, using, **kwargs):
    if settings.CUSTODY_LOG_GUARD:
        install(using)
