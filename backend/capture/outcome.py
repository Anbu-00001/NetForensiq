# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
What an examination of a capture did and did not cover, in sentences.

One place, because the same two facts have to be on the screen, the report, the
FSL letter and the certificate: whether the examination finished, and which part
of the file was never read. Without the first, a failed import read as "no
findings"; without the second, a capture cut short read as a whole one (audit of
28 Dec 2026, bugs 11, 21 and 22).

Nothing here imports the models module at import time, so both apps can use it.
"""


def unfinished(session):
    """'' if the examination finished, or a sentence saying that it did not."""
    state = session.State
    if session.state == state.RUNNING:
        return ('The examination of this capture had not finished when this document was '
                'made, so what follows is incomplete.')
    if session.state == state.FAILED:
        reason = (session.error_message or '').strip().rstrip('.')
        return ('The examination of this capture did not finish'
                + (f': {reason}' if reason else '')
                + '. What follows is incomplete.')
    return ''


def not_read(session):
    """
    What of the file was not read.

    Returns None if this import predates the record, [] if everything was read,
    or a list of sentences.
    """
    if session.unread is None:
        return None
    return [item['text'] for item in session.unread]


def coverage_statement(session):
    """The one line every page and document prints about a capture."""
    items = not_read(session)
    if session.state == session.State.RUNNING:
        return 'Still being read.'
    if items is None:
        return ('Not recorded: this capture was imported before NetForensiq kept a record '
                'of what it could not read. Import it again to find out.')
    if not items:
        return 'Every packet in the capture was read.'
    return ' '.join(items)
