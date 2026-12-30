# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Lists that can be read to the end and searched.

The register, the certificates and the captures were paged fifty at a time, and
the pages in the browser asked for the first fifty and no more: exhibit
fifty-one could not be reached (audit of 28 Dec 2026, bug 32).
"""

from django.db.models import Q
from rest_framework.pagination import PageNumberPagination

from .request_data import text


class LargePageAllowed(PageNumberPagination):
    """
    Default page of 50, up to 500 on request.

    The findings list is read whole — an officer triaging a capture needs all
    of it, and the page counts "awaiting review" across the set. At 50 per page
    that was seven sequential requests for one capture, which is slow and
    spends the hourly request budget for no benefit. The cap stays, because an
    unbounded page_size is a denial-of-service parameter.
    """

    page_size_query_param = 'page_size'
    max_page_size = 500


class SearchableList:
    """`?search=` over the fields a view names in `search_in`; any may match."""

    pagination_class = LargePageAllowed
    search_in = ()

    def filter_queryset(self, queryset):
        queryset = super().filter_queryset(queryset)
        if self.action != 'list':
            return queryset
        wanted = text(self.request.query_params, 'search', limit=200).strip()
        if not wanted:
            return queryset
        matches = Q()
        for field in self.search_in:
            matches |= Q(**{f'{field}__icontains': wanted})
        return queryset.filter(matches)
