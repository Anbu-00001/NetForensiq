# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Reading values out of a request, so that a malformed one is answered with 400.

Views read `request.data.get('note')` and passed whatever came back to the
database. A list where text was expected, a null, a word where a number was
expected, or a body that was not an object at all became an exception and an
HTTP 500: eighteen such requests were found by the audit of 28 Dec 2026
(bug 53). Everything here raises DRF's ValidationError instead, naming the
field.
"""
import ipaddress

from rest_framework.exceptions import ValidationError


def body(request):
    """The request body as a mapping; 400 if it is a list, a string or a number."""
    data = request.data
    if not hasattr(data, 'get'):
        raise ValidationError({'detail': 'The request body must be an object with named fields.'})
    return data


def text(data, name, limit=None, required=False):
    """A text field, stripped. Missing or null is ''."""
    value = data.get(name)
    if value is None:
        value = ''
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValidationError({'detail': f'{name} must be text.'})
    value = str(value).strip()
    if '\x00' in value:
        raise ValidationError({'detail': f'{name} contains a character that cannot be stored.'})
    if limit and len(value) > limit:
        raise ValidationError(
            {'detail': f'{name} is {len(value)} characters long; the limit is {limit}.'})
    if required and not value:
        raise ValidationError({'detail': f'{name} is required.'})
    return value


def number(data, name, default=None, low=None, high=None, required=False):
    """A whole number. Missing or blank is `default`; anything else must parse."""
    value = data.get(name)
    if value is None or value == '':
        if required:
            raise ValidationError({'detail': f'{name} is required.'})
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValidationError({'detail': f'{name} must be a whole number.'}) from None
    if (low is not None and value < low) or (high is not None and value > high):
        raise ValidationError({'detail': f'{name} is out of range.'})
    return value


# The largest value a primary key can hold; SQLite raises OverflowError past it.
MAX_ID = 2 ** 63 - 1


def choice(data, name, allowed):
    """One of a fixed list of values, or '' when absent."""
    value = text(data, name)
    if value and value not in allowed:
        raise ValidationError({'detail': f'{name} must be one of: {", ".join(allowed)}.'})
    return value


def identifier(data, name, required=False):
    """A primary key given by a client."""
    return number(data, name, low=1, high=MAX_ID, required=required)


def address(data, name):
    """An IP address, or '' when absent."""
    value = text(data, name)
    if not value:
        return ''
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValidationError({'detail': f'{name} is not an IP address.'}) from None


def ordering(params, allowed, default):
    """The `ordering` parameter, from a fixed list of column names."""
    value = text(params, 'ordering') or default
    if value.lstrip('-') not in allowed or value.startswith('--'):
        raise ValidationError(
            {'detail': f'ordering must be one of: {", ".join(sorted(allowed))} '
                       f'(with a leading - for descending).'})
    return value
