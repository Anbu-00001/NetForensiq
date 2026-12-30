# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Text in the PDFs, in the script it was written in.

The built-in PDF fonts hold Latin letters only. An officer's name typed in
Gujarati, or the place of seizure typed in Hindi, printed as black squares on
the certificate (field audit of 9 Nov 2026, F-08). `Paragraph` here is
ReportLab's, with two differences:

* Gujarati and Devanagari print in Noto Sans, bundled in evidence/fonts, with
  the letters joined and ordered by HarfBuzz as those scripts require.
* A character no bundled font can print is written out as its code, for
  example [U+202E], and never as a square. That covers the invisible
  characters that reverse the reading order of a file name: a name holding one
  used to read differently here and on a screen.

HarfBuzz (MIT) is called through ctypes, from the copy inside the Pillow wheel
or the system's. ReportLab would use the `uharfbuzz` package, which is
Apache-2.0; this process also loads scapy, which is GPL-2.0-only, and the two
are kept apart in this project (THIRD_PARTY_NOTICES.md).
"""
import ctypes
import ctypes.util
import threading
from functools import lru_cache
from pathlib import Path

from reportlab.pdfbase import pdfmetrics, ttfonts
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import paragraph as _rl
from reportlab.platypus import Paragraph as _Paragraph

FONTS = Path(__file__).resolve().parent / 'fonts'
SCRIPTS = ('NotoSansGujarati', 'NotoSansDevanagari')
_SPACES = frozenset(' \t\n\r\x0b\x0c\xa0')
_JOINERS = frozenset('\u200c\u200d')
_lock = threading.RLock()


# ── HarfBuzz ──────────────────────────────────────────────────────────────

class _Info(ctypes.Structure):
    _fields_ = [('codepoint', ctypes.c_uint32), ('mask', ctypes.c_uint32),
                ('cluster', ctypes.c_uint32), ('var1', ctypes.c_uint32), ('var2', ctypes.c_uint32)]


class _Position(ctypes.Structure):
    _fields_ = [('x_advance', ctypes.c_int32), ('y_advance', ctypes.c_int32),
                ('x_offset', ctypes.c_int32), ('y_offset', ctypes.c_int32), ('var', ctypes.c_uint32)]


def _candidates():
    try:
        import PIL
        yield from sorted((Path(PIL.__file__).resolve().parent.parent / 'pillow.libs').glob('libharfbuzz-*.so*'))
    except ImportError:
        pass
    found = ctypes.util.find_library('harfbuzz')
    if found:
        yield found


@lru_cache(maxsize=1)
def _harfbuzz():
    """The HarfBuzz library, or None when this machine has none."""
    try:
        # Loads the libraries the wheel's HarfBuzz itself depends on.
        from PIL import _imagingft  # noqa: F401
    except ImportError:
        pass
    pointer, uint = ctypes.c_void_p, ctypes.c_uint
    signatures = {
        'hb_blob_create': (pointer, [ctypes.c_char_p, uint, ctypes.c_int, pointer, pointer]),
        'hb_face_create': (pointer, [pointer, uint]),
        'hb_font_create': (pointer, [pointer]),
        'hb_buffer_create': (pointer, []),
        'hb_buffer_destroy': (None, [pointer]),
        'hb_buffer_add_utf32': (None, [pointer, pointer, ctypes.c_int, uint, ctypes.c_int]),
        'hb_buffer_guess_segment_properties': (None, [pointer]),
        'hb_buffer_set_cluster_level': (None, [pointer, ctypes.c_int]),
        'hb_shape': (None, [pointer, pointer, pointer, uint]),
        'hb_buffer_get_glyph_infos': (ctypes.POINTER(_Info), [pointer, ctypes.POINTER(uint)]),
        'hb_buffer_get_glyph_positions': (ctypes.POINTER(_Position), [pointer, ctypes.POINTER(uint)]),
    }
    for name in _candidates():
        try:
            library = ctypes.CDLL(str(name))
            for function, (result, arguments) in signatures.items():
                getattr(library, function).restype = result
                getattr(library, function).argtypes = arguments
            return library
        except (OSError, AttributeError):
            continue
    return None


def shaping_available():
    return _harfbuzz() is not None


class _Font:
    """One bundled font: what it can print, and how HarfBuzz sees it."""

    def __init__(self, name):
        self.name = name
        font = ttfonts.TTFont(name, str(FONTS / f'{name}.ttf'))
        pdfmetrics.registerFont(font)
        self.face = font.face
        # Taken before shaping adds private codes for the joined forms.
        self.covers = frozenset(chr(code) for code in font.face.charToGlyph)
        self._data = (FONTS / f'{name}.ttf').read_bytes()   # HarfBuzz reads this for as long as the font lives
        self._private = {}
        self._hb = None
        library = _harfbuzz()
        if library is not None:
            blob = library.hb_blob_create(self._data, len(self._data), 1, None, None)
            self._hb = library.hb_font_create(library.hb_face_create(blob, 0))
            font._shapable = True

    def _character(self, glyph, advance):
        """The character ReportLab knows this glyph by, or a private one made for it."""
        known = self.face.glyphToChar.get(glyph)
        if known:
            return known[0]
        code = 0xE000 + len(self._private)
        while code in self.face.charToGlyph:
            code += 1
        self._private[glyph] = code
        self.face.charToGlyph[code] = glyph
        self.face.glyphToChar.setdefault(glyph, []).append(code)
        self.face.charWidths[code] = advance
        return code

    def shape(self, text):
        """`text` as (string of glyph characters with their positions, width per 1000 units)."""
        library = _harfbuzz()
        buffer = library.hb_buffer_create()
        try:
            codes = (ctypes.c_uint32 * len(text))(*map(ord, text))
            library.hb_buffer_add_utf32(buffer, codes, len(text), 0, len(text))
            library.hb_buffer_set_cluster_level(buffer, 1)      # monotone characters
            library.hb_buffer_guess_segment_properties(buffer)
            library.hb_shape(self._hb, buffer, None, 0)
            count = ctypes.c_uint()
            infos = library.hb_buffer_get_glyph_infos(buffer, ctypes.byref(count))
            positions = library.hb_buffer_get_glyph_positions(buffer, ctypes.byref(count))
            scale = self.face._pdfScale
            characters, data, width = [], [], 0
            with _lock:
                for i in range(count.value):
                    at = positions[i]
                    advance = scale(at.x_advance)
                    code = self._character(infos[i].codepoint, advance)
                    characters.append(chr(code))
                    data.append(ttfonts.ShapeData(infos[i].cluster, advance, scale(at.y_advance),
                                                  scale(at.x_offset), scale(at.y_offset),
                                                  self.face.charWidths[code]))
                    width += advance
            return ttfonts.ShapedStr(''.join(characters), shapeData=data), width
        finally:
            library.hb_buffer_destroy(buffer)


_loaded = {}


def _font(name):
    with _lock:
        if name not in _loaded:
            _loaded[name] = _Font(name)
        return _loaded[name]


def _shape_word(word):
    """ReportLab's shapeFragWord, for words that may mix Latin and Indic letters."""
    if isinstance(word, ttfonts.ShapedFragWord) or not shaping_available():
        return word
    parts, width, changed = [], word[0], False
    for part in word[1:]:
        fragment, text = part[0], part[1]
        font = _loaded.get(getattr(fragment, 'fontName', None))
        if font is None or not text or hasattr(fragment, 'cbDefn'):
            parts.append(part)
            continue
        shaped, advance = font.shape(text)
        width += (advance / 1000 * fragment.fontSize
                  - stringWidth(text, fragment.fontName, fragment.fontSize))
        parts.append((fragment, shaped))
        changed = True
    if not changed:
        return word
    result = ttfonts.makeShapedFragWord(word)(parts)
    result.insert(0, width)
    return result


# ── choosing a font for each character ────────────────────────────────────

@lru_cache(maxsize=4096)
def _builtin_prints(character, font_name):
    font = pdfmetrics.getFont(font_name)
    if font._dynamicFont:
        return ord(character) in font.face.charToGlyph
    for candidate in (font, *font.substitutionFonts):
        try:
            character.encode(candidate.encName)
            return True
        except (UnicodeEncodeError, LookupError):
            continue
    return False


def _runs(text, base):
    """Split `text` into (font name, text) runs, writing out what cannot be printed."""
    weight = 'Bold' if 'Bold' in base else 'Regular'
    runs, current = [], None
    for character in text:
        if character in _SPACES:
            name, shown = base, character
        elif current != base and current is not None and character in _font(current).covers \
                and (character in _JOINERS or not _builtin_prints(character, base)):
            name, shown = current, character
        elif character != '\xad' and character.isprintable() and _builtin_prints(character, base):
            name, shown = base, character
        else:
            name, shown = base, f'[U+{ord(character):04X}]'
            if character.isprintable():
                for script in SCRIPTS:
                    if character in _font(f'{script}-{weight}').covers:
                        name, shown = f'{script}-{weight}', character
                        break
        if runs and name == current:
            runs[-1][1] += shown
        else:
            runs.append([name, shown])
            current = name
    return runs


class Paragraph(_Paragraph):
    """ReportLab's Paragraph, printing Gujarati and Hindi, and no squares."""

    def __init__(self, text, style=None, *args, **kwargs):
        super().__init__(text, style, *args, **kwargs)
        frags, indic = [], None
        for frag in self.frags:
            text = getattr(frag, 'text', None)
            if not isinstance(text, str) or not text or hasattr(frag, 'words') or text.isascii() \
                    and text.isprintable():
                frags.append(frag)
                continue
            for name, run in _runs(text, frag.fontName):
                frags.append(frag.clone(text=run, fontName=name))
                if name in _loaded:
                    indic = name
        self.frags = frags
        if indic and shaping_available():
            # ReportLab asks the paragraph's own font whether to shape at all.
            # Every fragment names its font, so this changes nothing else.
            self.style = self.style.clone(self.style.name, fontName=indic, shaping=1)


ttfonts.uharfbuzz = ttfonts.uharfbuzz or _harfbuzz()    # what TTFont.shapable looks at
_rl.shapeFragWord = _shape_word
