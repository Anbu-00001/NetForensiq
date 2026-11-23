# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Record which key each encrypted exhibit is sealed under (field audit, F-02).

Existing exhibits are stamped with the configured key's identifier only when the
first chunk of the stored copy authenticates under that key: proof it was sealed
under it. One that does not open, or with no key configured, is left blank; a
later successful check fills it in. At most one chunk (1 MiB) is read per exhibit.
"""

from django.db import migrations, models


def record_sealing_keys(apps, schema_editor):
    from evidence import crypto

    EvidenceRecord = apps.get_model('evidence', 'EvidenceRecord')
    sealed = EvidenceRecord.objects.filter(encrypted_at_rest=True, encryption_key_id='')
    if not sealed.exists():
        return
    try:
        key = crypto.load_key(create=False)
    except (ValueError, OSError):
        return
    if key is None:
        return
    identifier = crypto.key_id(key)
    for record in sealed.iterator():
        try:
            opens = crypto.opens_with(record.stored_path, key)
        except OSError:
            continue
        if opens:
            record.encryption_key_id = identifier
            record.save(update_fields=['encryption_key_id'])


class Migration(migrations.Migration):

    dependencies = [
        ('evidence', '0012_custody_head'),
    ]

    operations = [
        migrations.AddField(
            model_name='evidencerecord',
            name='encryption_key_id',
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AlterField(
            model_name='custodyevent',
            name='action',
            field=models.CharField(choices=[('acquired', 'Acquired / Seized'), ('hashed', 'Hash computed'), ('verified', 'Integrity verified'), ('analysed', 'Analysed'), ('viewed', 'Viewed'), ('exported', 'Exported'), ('transferred', 'Custody transferred'), ('certificate', 'Section 63 certificate issued'), ('part_b_signed', 'Section 63 Part B countersigned by expert'), ('case_linked', 'Linked to case'), ('encrypted', 'Encrypted at rest'), ('key_replaced', 'Store key replaced'), ('report_attached', 'Third-party report attached')], max_length=16),
        ),
        migrations.RunPython(record_sealing_keys, migrations.RunPython.noop),
    ]
