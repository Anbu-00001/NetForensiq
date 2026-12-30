# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
The fields an officer fills in when a file is taken into evidence.

Read in one place, because three forms ask for them (a capture, a sample, a live
watch that is to be sealed) and each had its own unchecked copy.
"""

from rest_framework.exceptions import ValidationError

from evidence.models import DeviceType, EvidenceRecord
from netforensiq_backend.request_data import choice, text

FIELDS = ('case_reference', 'fir_number', 'police_station', 'seized_from',
          'exhibit_number', 'scene_digest', 'device_make_model', 'device_serial',
          'device_identifier')


def _limit(name):
    return EvidenceRecord._meta.get_field(name).max_length


def provenance(data, what):
    """
    Where the file came from, as declared. Required, never defaulted.

    A default here would mean the system deciding, on an officer's behalf, what
    a file is, and the only safe default is the one that makes the feature
    useless. The officer states what they are handing over, and that statement
    is what gets recorded.
    """
    value = text(data, 'provenance')
    valid = {c for c, _ in EvidenceRecord.Provenance.choices}
    valid.discard(EvidenceRecord.Provenance.UNATTESTED)
    if value not in valid:
        raise ValidationError(
            {'detail': f'Declare where this {what} came from: {", ".join(sorted(valid))}.'})
    return value


def declared(data):
    """The remaining fields, checked, ready for evidence.service.ingest_evidence."""
    fields = {name: text(data, name, limit=_limit(name)) for name in FIELDS}
    fields['exhibit_number'] = fields['exhibit_number'] or None
    fields['acquisition_notes'] = text(data, 'acquisition_notes', limit=4000)
    # The Schedule's tick-list. Not stated means not ticked.
    fields['device_type'] = choice(data, 'device_type', DeviceType.values)
    return fields


def sealed_twice(record):
    """Exhibit numbers under which the same bytes were already sealed."""
    return list(getattr(record, 'same_file_as', None) or [])
