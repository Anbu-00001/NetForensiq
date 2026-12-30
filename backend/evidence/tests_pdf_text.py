# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Gujarati and Hindi in the printed documents (field audit of 9 Nov 2026, F-08)."""

from io import BytesIO
from unittest import mock

from django.test import SimpleTestCase, TestCase
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import SimpleDocTemplate

from . import pdf_text
from .pdf_text import Paragraph
from .service import issue_certificate
from .tests_cases import CaseFixtureMixin

LATIN = ParagraphStyle('latin', fontName='Helvetica', fontSize=10)
BOLD = ParagraphStyle('bold', fontName='Helvetica-Bold', fontSize=10)
NAME = 'રમેશભાઈ પટેલ'


def runs(text, style=LATIN):
    return [(f.fontName, f.text) for f in Paragraph(text, style).frags]


class PrintingTests(SimpleTestCase):
    def test_each_script_gets_a_font_that_has_it(self):
        self.assertEqual([font for font, _ in runs(f'I, {NAME} and निरीक्षक')], [
            'Helvetica', 'NotoSansGujarati-Regular', 'Helvetica', 'NotoSansGujarati-Regular',
            'Helvetica', 'NotoSansDevanagari-Regular'])
        self.assertIn('NotoSansGujarati-Bold', dict(runs(NAME, BOLD)))
        self.assertIn('NotoSansGujarati-Bold', dict(runs(f'<b>{NAME}</b>')))

    def test_no_letter_is_lost(self):
        text = f'FIR-ગુજરાત/2026 (સ્થળ: અમદાવાદ) ₹500 — प्रार्थना। {NAME}'
        self.assertEqual(''.join(t for _, t in runs(text)), text)

    def test_latin_text_is_left_exactly_as_it_was(self):
        for text in ('Exhibit NF-1 — “sealed” at 10:00', 'Müller & Søn'.replace('&', '&amp;')):
            paragraph = Paragraph(text, LATIN)
            self.assertIs(paragraph.style, LATIN)
            self.assertEqual({f.fontName for f in paragraph.frags}, {'Helvetica'})

    def test_what_cannot_be_printed_is_written_out(self):
        self.assertEqual(runs('photo\u202egnp.pcap'), [('Helvetica', 'photo[U+202E]gnp.pcap')])
        for text, shown in (('த', '[U+0BA4]'), ('a\u200bb', 'a[U+200B]b'), ('\x01', '[U+0001]'),
                            ('\ue000', '[U+E000]'), ('a\u200db', 'a[U+200D]b')):
            self.assertEqual(''.join(t for _, t in runs(text)), shown)

    def test_letters_are_joined(self):
        self.assertTrue(pdf_text.shaping_available())
        font = pdf_text._font('NotoSansGujarati-Regular')
        # KA + VIRAMA + SSA is one letter, and the sign I is drawn before its consonant.
        joined, width = font.shape('ક્ષ')
        self.assertEqual(len(joined), 1)
        self.assertLess(width, sum(font.face.charWidths[ord(c)] for c in 'કષ'))
        self.assertEqual(font.shape('તિ')[0][-1], 'ત')

    def test_joined_letters_are_measured_as_drawn(self):
        paragraph = Paragraph('ક્ષ', LATIN)
        paragraph.wrap(500, 500)
        _, width = pdf_text._font('NotoSansGujarati-Regular').shape('ક્ષ')
        self.assertAlmostEqual(500 - paragraph.blPara.lines[0].extraSpace, width / 100, places=3)
        self.assertNotAlmostEqual(width / 100, stringWidth('ક્ષ', 'NotoSansGujarati-Regular', 10),
                                  places=1)

    def test_without_harfbuzz_the_letters_still_print(self):
        with mock.patch.object(pdf_text, '_harfbuzz', return_value=None):
            paragraph = Paragraph(NAME, LATIN)
            fonts = {f.fontName for f in paragraph.frags}
            paragraph.wrap(500, 500)
        self.assertIn('NotoSansGujarati-Regular', fonts)

    def test_a_long_paragraph_splits_across_pages(self):
        text = f'Name: <b>{NAME}</b> (ક્ષિતિજ) ' * 30
        whole = Paragraph(text, LATIN)
        whole.wrap(150, 9999)
        broken = Paragraph(text, LATIN)
        broken.wrap(150, 60)
        parts = broken.split(150, 60)
        for part in parts:
            part.wrap(150, 9999)
        self.assertEqual(len(parts), 2)
        self.assertEqual(sum(len(p.blPara.lines) for p in parts), len(whole.blPara.lines))
        out = BytesIO()
        SimpleDocTemplate(out, pagesize=(300, 280)).build([Paragraph(text, LATIN)])
        self.assertGreater(out.getvalue().count(b'/Type /Page\n'), 1)


class CertificateTests(CaseFixtureMixin, TestCase):
    def test_a_certificate_prints_the_officers_name(self):
        record = self._ingest(exhibit_number='EX-G', collected_by=self.io)
        certificate = issue_certificate(
            record, part_a_user=self.io, part_a_name=NAME, part_a_designation='પોલીસ નિરીક્ષક',
            part_a_organisation='साइबर क्राइम', part_a_address='અમદાવાદ')
        with open(certificate.pdf_path, 'rb') as handle:
            data = handle.read()
        for font in (b'NotoSansGujarati', b'NotoSansDevanagari'):
            self.assertIn(font, data)

    def test_nothing_the_documents_say_themselves_is_unprintable(self):
        """Their own wording must not rely on a character the fonts lack."""
        from . import certificate_pdf, fsl_forwarding, investigation_report
        for module in (certificate_pdf, fsl_forwarding, investigation_report):
            with open(module.__file__, encoding='utf-8') as handle:
                characters = {c for c in handle.read() if not c.isascii()} - set('☐☑')   # in a comment
            shown = ''.join(t for _, t in runs(' '.join(sorted(characters))))
            self.assertNotIn('[U+', shown, module.__name__)
