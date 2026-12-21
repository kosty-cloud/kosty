"""Configuration management for Kosty.

Loads kosty.yaml from the current directory or ~/.kosty/config.yaml,
merges profile-specific overrides on top of the defaults, and validates
everything before the scan starts. Failing fast on a bad config is much
better than discovering a typo mid-scan.

Profile resolution order (highest priority first):
  1. CLI flags (--region, --max-workers, etc.)
  2. Named profile block in kosty.yaml
  3. 'default' block in kosty.yaml
  4. Hardcoded defaults in DEFAULT_CONFIG

AWS session creation lives here too (get_aws_session) because the session
configuration — role ARN, MFA serial, profile name — is part of the config.
"""

import io
import os
import re
import stat
import sys
import threading
import yaml
import boto3
import fnmatch
from pathlib import Path
from typing import Dict, Any, Optional, List, TYPE_CHECKING

from .output_formats import ALL_FORMATS

if TYPE_CHECKING:  # annotations only
    from botocore.config import Config
from .exceptions import ConfigValidationError, ConfigNotFoundError, AuthenticationError, AWSUnavailableError
from kosty.providers.aws.error_utils import session_refuses_html_pages


def _summarize_auth_error(exc: Exception) -> str:
    """Return a short, filtered description of an auth exception.

    Reports the exception class name and the first line of its message,
    truncated, so a verbose boto3/botocore stack string (which can echo
    request parameters) is not dumped wholesale into the output.
    """
    from kosty.providers.aws.error_utils import INVALID_CREDENTIAL_CHARACTER, invalid_credential_character, mask_secrets
    text = mask_secrets(exc).strip()   # URL / proxy user info never shown (lot 188)
    first_line = text.splitlines()[0] if text else ''
    if len(first_line) > 200:
        first_line = first_line[:200] + '…'
    if invalid_credential_character(exc):
        first_line += f" {INVALID_CREDENTIAL_CHARACTER}"   # the hint, never the value (lots 188, 191)
    name = type(exc).__name__
    return f"{name}: {first_line}" if first_line else name


# AWS region names follow <area>-[<qualifier>-]<direction>-<n> (us-east-1,
# us-gov-west-1, cn-north-1, eu-isoe-west-1, ap-southeast-5). AWS adds regions
# regularly, so validate the format instead of a hard-coded list that goes stale
# (the old list rejected eu-south-1, il-central-1, ap-southeast-5, ...).
REGION_PATTERN = re.compile(r'^[a-z]{2}(-[a-z]+)+-\d{1,2}$')


def is_valid_region_name(region: Any) -> bool:
    """Return True when *region* is a well-formed AWS region name: the format above, or a name
    matching the region pattern of one of botocore's partitions (the AWS European Sovereign Cloud's
    eusc-de-east-1 has a four-letter area: refused until lot 191)."""
    from kosty.providers.aws.arn_utils import is_partition_region
    # (fullmatch: `$` alone let 'us-east-1\n' through; review of lot 191)
    return isinstance(region, str) and (bool(REGION_PATTERN.fullmatch(region)) or is_partition_region(region))


# Unicode Default_Ignorable_Code_Point (DerivedCoreProperties.txt): characters rendered as
# nothing, some outside the format category (U+034F combining grapheme joiner, variation
# selectors, Hangul fillers, Khmer inherent vowels ...). unicodedata does not expose it.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
    # not default-ignorable, but drawn as an empty cell by every font: U+2800 BRAILLE PATTERN
    # BLANK (a common "invisible character" trick, `--save-to $'\u2800'` made an empty-looking folder)
    # and U+1D159 MUSICAL SYMBOL NULL NOTEHEAD (a notehead of no shape: an empty advance)
    (0x2800, 0x2800), (0x1D159, 0x1D159),
)

# Unicode Prepended_Concatenation_Mark (PropList.txt 17.0): format characters (Cf) that are
# drawn, spanning the digits after them (Arabic number sign, year sign, end of ayah, Syriac
# abbreviation mark, Kaithi number sign: The Unicode Standard 23.2, "Prepended Concatenation
# Marks", "visible"); not default-ignorable. `out/\u0601\u0662\u0660\u0662\u0666/` was refused as invisible.
_PREPENDED_CONCATENATION_MARK = (
    (0x0600, 0x0605), (0x06DD, 0x06DD), (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2),
    (0x110BD, 0x110BD), (0x110CD, 0x110CD),
)


def _invisible(char: str) -> bool:
    """A character one cannot see around a value: whitespace, the Unicode format / space /
    control characters (zero-width space and joiners, word joiner, BOM, soft hyphen, NBSP ...)
    and every default-ignorable code point (variation selectors, Hangul fillers ...), the
    blank braille pattern and the null notehead. Not the prepended concatenation marks
    (format characters, but drawn)."""
    code = ord(char)
    if any(low <= code <= high for low, high in _PREPENDED_CONCATENATION_MARK):
        return False
    if _within(char, _FORMAT) or _within(char, _SPACE_CONTROL):   # every whitespace is one of these
        return True
    return any(low <= code <= high for low, high in _DEFAULT_IGNORABLE)


def _ranges(text: str) -> tuple:
    """'A9 2194-2199' -> ((0xA9, 0xA9), (0x2194, 0x2199))."""
    pairs = []
    for item in text.split():
        low, _, high = item.partition('-')
        pairs.append((int(low, 16), int(high or low, 16)))
    return tuple(pairs)


def _within(char: str, ranges: tuple) -> bool:
    return any(low <= ord(char) <= high for low, high in ranges)


# The save_to rule judges a value the same way on every Python: Unicode 17.0 tables generated
# from the UCD 17.0 files, as the others of this module, not unicodedata (Unicode 13 on Python
# 3.10, 15.1 on 3.13: a Kawi conjoiner + ZWJ was refused on 3.10 and accepted on 3.13, an
# Egyptian hieroglyph format control the other way round).
# General_Category Cf (DerivedGeneralCategory.txt 17.0; UnicodeData.txt agrees).
_FORMAT = _ranges(
    "AD 600-605 61C 6DD 70F 890-891 8E2 180E 200B-200F 202A-202E 2060-2064 2066-206F FEFF "
    "FFF9-FFFB 110BD 110CD 13430-1343F 1BCA0-1BCA3 1D173-1D17A E0001 E0020-E007F")
# General_Category Zs, Zl, Zp and Cc (DerivedGeneralCategory.txt 17.0): spaces, line and
# paragraph separators, controls.
_SPACE_CONTROL = _ranges("0-20 7F-A0 1680 2000-200A 2028-2029 202F 205F 3000")
# Canonical_Combining_Class 9, Virama (DerivedCombiningClass.txt 17.0; UnicodeData.txt agrees):
# the viramas, killers and conjoiners a ZWNJ / ZWJ after selects a half form or a chillu of
# (Tulu-Tigalari U+113CE..113D0 and Gurung Khema U+1612F are Unicode 16.0).
_VIRAMA = _ranges(
    "94D 9CD A4D ACD B4D BCD C4D CCD D3B-D3C D4D DCA E3A EBA F84 1039-103A 1714-1715 1734 17D2 "
    "1A60 1B44 1BAA-1BAB 1BF2-1BF3 2D7F A806 A82C A8C4 A953 A9C0 AAF6 ABED 10A3F 11046 11070 "
    "1107F 110B9 11133-11134 111C0 11235 112EA 1134D 113CE-113D0 11442 114C2 115BF 1163F 116B6 "
    "1172B 11839 1193D-1193E 119E0 11A34 11A47 11A99 11C3F 11D44-11D45 11D97 11F41-11F42 1612F")


# Unicode Extended_Pictographic (emoji-data.txt 17.0, ranges merged; reserved code points
# included, so later emoji count): the characters VS15 / VS16 select a text or emoji
# presentation of (UTS #51, emoji-variation-sequences.txt; the keycap bases 0-9 # * take
# them only before U+20E3, which ends the value visibly). A table, not unicodedata: Python
# 3.10 knows Unicode 13 only.
_EXTENDED_PICTOGRAPHIC = _ranges(
    "A9 AE 203C 2049 2122 2139 2194-2199 21A9-21AA 231A-231B 2328 23CF 23E9-23F3 23F8-23FA 24C2 "
    "25AA-25AB 25B6 25C0 25FB-25FE 2600-2604 260E 2611 2614-2615 2618 261D 2620 2622-2623 2626 262A "
    "262E-262F 2638-263A 2640 2642 2648-2653 265F-2660 2663 2665-2666 2668 267B 267E-267F 2692-2697 "
    "2699 269B-269C 26A0-26A1 26A7 26AA-26AB 26B0-26B1 26BD-26BE 26C4-26C5 26C8 26CE-26CF 26D1 "
    "26D3-26D4 26E9-26EA 26F0-26F5 26F7-26FA 26FD 2702 2705 2708-270D 270F 2712 2714 2716 271D 2721 "
    "2728 2733-2734 2744 2747 274C 274E 2753-2755 2757 2763-2764 2795-2797 27A1 27B0 27BF 2934-2935 "
    "2B05-2B07 2B1B-2B1C 2B50 2B55 3030 303D 3297 3299 1F004 1F02C-1F02F 1F094-1F09F 1F0AF-1F0B0 "
    "1F0C0 1F0CF-1F0D0 1F0F6-1F0FF 1F170-1F171 1F17E-1F17F 1F18E 1F191-1F19A 1F1AE-1F1E5 1F201-1F20F "
    "1F21A 1F22F 1F232-1F23A 1F23C-1F23F 1F249-1F25F 1F266-1F321 1F324-1F393 1F396-1F397 1F399-1F39B "
    "1F39E-1F3F0 1F3F3-1F3F5 1F3F7-1F3FA 1F400-1F4FD 1F4FF-1F53D 1F549-1F54E 1F550-1F567 1F56F-1F570 "
    "1F573-1F57A 1F587 1F58A-1F58D 1F590 1F595-1F596 1F5A4-1F5A5 1F5A8 1F5B1-1F5B2 1F5BC 1F5C2-1F5C4 "
    "1F5D1-1F5D3 1F5DC-1F5DE 1F5E1 1F5E3 1F5E8 1F5EF 1F5F3 1F5FA-1F64F 1F680-1F6C5 1F6CB-1F6D2 "
    "1F6D5-1F6E5 1F6E9 1F6EB-1F6F0 1F6F3-1F6FF 1F7DA-1F7FF 1F80C-1F80F 1F848-1F84F 1F85A-1F85F "
    "1F888-1F88F 1F8AE-1F8AF 1F8BC-1F8BF 1F8C2-1F8CF 1F8D9-1F8FF 1F90C-1F93A 1F93C-1F945 1F947-1F9FF "
    "1FA58-1FA5F 1FA6E-1FAFF 1FC00-1FFFD")
# Unicode Unified_Ideograph (PropList.txt 17.0): the only bases of an ideographic variation
# sequence (UTS #37, 3.1) and of the CJK compatibility variation sequences (FE00..FE02,
# StandardizedVariants.txt).
_UNIFIED_IDEOGRAPH = _ranges(
    "3400-4DBF 4E00-9FFF FA0E-FA0F FA11 FA13-FA14 FA1F FA21 FA23-FA24 FA27-FA29 20000-2A6DF "
    "2A700-2B81D 2B820-2CEAD 2CEB0-2EBE0 2EBF0-2EE5D 30000-3134A 31350-33479")
# Mongolian letters (Mongolian and Mongolian Extended blocks, Todo / Sibe / Manchu / Ali Gali
# included): the bases of the free variation selectors FVS1..FVS4 (StandardizedVariants.txt).
_MONGOLIAN_LETTERS = _ranges("1820-1878 1880-18AA")
# Joining_Type Dual_Joining or Left_Joining (ArabicShaping.txt 17.0): the letters (Arabic,
# Syriac, N'Ko, Mongolian, Phags-pa, Manichaean, Adlam ...) that join to the character after
# them. A ZWJ after one is join-causing (The Unicode Standard 23.2, "Cursive Connection"): the
# letter takes its initial / medial form (U+0647 U+200D, an abbreviation: visibly not U+0647).
_JOINS_TO_NEXT = _ranges(
    "620 626 628 62A-62E 633-63F 641-647 649-64A 66E-66F 678-687 69A-6BF 6C1-6C2 6CC 6CE 6D0-6D1 "
    "6FA-6FC 6FF 712-714 71A-71D 71F-727 729 72B 72D-72E 74E-758 75C-76A 76D-770 772 775-777 "
    "77A-77F 7CA-7EA 841-845 848 84A-853 855 860 862-865 868 886 889-88D 88F 8A0-8A9 8AF-8B0 "
    "8B3-8B8 8BA-8C8 1807 1820-1878 1887-18A8 18AA A840-A872 10AC0-10AC4 10ACD 10AD3-10ADC "
    "10ADE-10AE0 10AEB-10AEE 10B80 10B82 10B86-10B88 10B8A-10B8B 10B8D 10B90 10BAD-10BAE "
    "10D00-10D21 10D23 10EC3-10EC4 10EC6-10EC7 10F30-10F32 10F34-10F44 10F51-10F53 10F70-10F73 "
    "10F76-10F81 10FB0 10FB2-10FB3 10FB8 10FBB-10FBC 10FBE-10FBF 10FC1 10FC4 10FCA-10FCB "
    "1E900-1E943")
# The combining marks of those scripts, transparent to joining (Joining_Type T: General_Category
# Mn / Me, ArabicShaping.txt 17.0, plus U+1E94B ADLAM NASALIZATION MARK, listed T): a fatha or
# a shadda between a letter and its ZWJ keeps the join (U+0647 U+064E U+200D). Unicode 17.0
# (UnicodeData.txt, Scripts.txt, ScriptExtensions.txt): the marks whose Script or
# Script_Extensions is one of the scripts of _JOINS_TO_NEXT (Arabic, Syriac, N'Ko, Mongolian,
# Mandaic, Adlam ...: U+0308 counts, it is Syriac too). Not every Joining_Type T mark: those of
# other scripts (an acute, an enclosing circle) do not belong to the letter, and some draw
# nothing (U+16FE4 KHITAN SMALL SCRIPT FILLER, U+1BC9D DUPLOYAN THICK LETTER SELECTOR); the
# default-ignorable ones (Mongolian free variation selectors) are left out. A table, not
# unicodedata: Python 3.10 knows Unicode 13 only.
_JOINING_TRANSPARENT = _ranges(
    "303-304 307-308 30A 323-325 32D-32E 330-331 610-61A 64B-65F 670 6D6-6DC 6DF-6E4 6E7-6E8 "
    "6EA-6ED 711 730-74A 7EB-7F3 7FD 859-85B 897-89F 8CA-8E1 8E3-8FF 1885-1886 18A9 1DF8 1DFA "
    "102E0 10AE5-10AE6 10D24-10D27 10EFA-10EFF 10F46-10F50 10F82-10F85 1E944-1E94B")


def _glyph_tail(value: str, end: int) -> bool:
    """True when the invisible character value[end - 1] belongs to the glyph before it
    (s3://bkt/❤️ is a valid key prefix): a selector after the character it selects a form
    of, a flag's tags after the black flag. After anything else (a letter, `/`, another
    invisible character) it is an invisible character around the value.

    Called with a visible character before value[end - 1] (the first one kept): a
    selector always has a character before it, and a run of tags stops on that one."""
    last = ord(value[end - 1])
    base = value[end - 2]
    if last in (0xFE0E, 0xFE0F):            # VS15 / VS16: text / emoji presentation
        return _within(base, _EXTENDED_PICTOGRAPHIC)
    if 0xFE00 <= last <= 0xFE02 or 0xE0100 <= last <= 0xE01EF:
        # the selectors of the CJK compatibility variation sequences (StandardizedVariants.txt
        # uses FE00..FE02 only) and the ideographic variation selectors (IVD)
        return _within(base, _UNIFIED_IDEOGRAPH)
    if last in (0x180B, 0x180C, 0x180D, 0x180F):   # Mongolian free variation selectors
        return _within(base, _MONGOLIAN_LETTERS)
    if last == 0x200D:
        # The combining marks between the letter and the ZWJ (fatha, shadda: Joining_Type T,
        # transparent, ArabicShaping.txt) do not break the join: U+0647 U+064E U+200D is the
        # joining form of the heh, as U+0647 U+200D. Only the drawn marks of the joining
        # scripts (_JOINING_TRANSPARENT); any other one stays a character around the value.
        letter = end - 2
        while letter > 0 and _within(value[letter], _JOINING_TRANSPARENT):
            letter -= 1
        if _within(value[letter], _JOINS_TO_NEXT):
            return True   # the joining form of the letter before it (U+0647 U+200D)
    if last in (0x200C, 0x200D):
        # ZWNJ / ZWJ after a virama (canonical combining class 9) selects a half form or a
        # chillu (The Unicode Standard, 12.2 "Rendering Requirements": क्‌, ന്‍), a word-final
        # form; after anything else (an emoji ZWJ sequence cut short) it shows nothing.
        return _within(base, _VIRAMA)
    if last == 0xE007F:
        # emoji tag sequence (UTS #51 ED-14a): U+1F3F4, tag_spec, cancel tag. The flags it
        # makes name a CLDR subdivision (UTS #51 Annex C, valid tag sequences: gbsct, usca):
        # tag digits E0030..E0039 and tag lowercase letters E0061..E007A only; any other tag
        # (an uppercase or punctuation tag) displays nothing, the black flag alone.
        tags = end - 1
        while 0xE0030 <= ord(value[tags - 1]) <= 0xE0039 or 0xE0061 <= ord(value[tags - 1]) <= 0xE007A:
            tags -= 1
        return tags < end - 1 and value[tags - 1] == '\U0001F3F4'
    return False


def _strip_invisible(value: str) -> str:
    """*value* without the invisible characters around it (before `s3:`: any of them)."""
    start, end = 0, len(value)
    while start < end and _invisible(value[start]):
        start += 1
    while end > start and _invisible(value[end - 1]) and not _glyph_tail(value, end):
        end -= 1
    return value[start:end]


def _hidden(char: str) -> bool:
    """An invisible or format (Cf) character, the prepended concatenation marks included:
    before `s3:` and around an S3 bucket name (lowercase letters, digits, dots and hyphens
    only: Amazon S3 User Guide, "General purpose bucket naming rules"), a drawn format
    character is no text of the URL either."""
    return _invisible(char) or _within(char, _FORMAT)


def _strip_format(text: str) -> str:
    """*text* without the _hidden characters around it."""
    start, end = 0, len(text)
    while start < end and _hidden(text[start]):
        start += 1
    while end > start and _hidden(text[end - 1]):
        end -= 1
    return text[start:end]


def blank(value: str) -> bool:
    """True when *value* shows nothing: '', spaces, or invisible characters only (a zero-width
    space, a word joiner ...). `str.strip()` keeps the zero-width ones: `--save-to $'\\u200b'`
    wrote the report to a `./<U+200B>/` directory and said "saved"."""
    return not _strip_invisible(value)


def mistyped_s3_url(value: Any) -> str:
    """Why *value* (--save-to, kosty.yaml save_to) is a mistyped S3 URL ('S3://bkt/',
    's3:/bkt/', 's3:bkt', ' s3://bkt/' with a stray space), '' when it is not one: kosty
    wrote the report to a local directory (./S3:/bkt/) and said "saved", nothing reached S3."""
    if not isinstance(value, str):
        return ''
    # Before `s3:`, any format character too: a prepended concatenation mark is drawn (kept
    # in a path segment), but `$'\u0600s3://bkt/'` is no S3 URL either (./<U+0600>s3:/bkt/).
    lead = 0
    while lead < len(value) and _hidden(value[lead]):
        lead += 1
    stripped = _strip_invisible(value[lead:])
    if stripped[:3].lower() == 's3:' and (stripped != value or not value.startswith('s3://')):
        return f"{_shown(value, quote=True)} is not an S3 URL: write s3://bucket/path (lowercase s3, two slashes, no spaces around)"
    return ''


try:   # what botocore accepts as a Bucket: a name, or an access point ARN (`...:accesspoint:ap`)
    from botocore.handlers import VALID_BUCKET as _VALID_BUCKET, VALID_S3_ARN as _VALID_S3_ARN
except ImportError:   # pragma: no cover - present in every supported botocore (1.43.1+)
    _VALID_BUCKET = re.compile(r'^[a-zA-Z0-9.\-_]{1,255}$')
    _VALID_S3_ARN = re.compile(r'^arn:(aws).*:(s3|s3-object-lambda|s3-outposts):.*accesspoint[/:]')


def save_to_problem(value: Any) -> str:
    """Why *value* (--save-to, kosty.yaml save_to) cannot be a report location, '' when it can:
    a mistyped S3 URL, or a path segment (between `/` or `\\`, local or S3) made of invisible
    characters or with one around it (`\\u200b/`, `reports\\u200b/`, `s3://bkt/\\u2060r/`): the
    report went to a folder or key that looks like another (`./reports/`) and was said "saved".
    An emoji's selector or a flag's tags ending a segment are part of it (`out/❤️/`)."""
    if isinstance(value, str) and any('\ud800' <= char <= '\udfff' for char in value):
        # Bytes that are not UTF-8 (`--save-to $'out\xff/'`) reach Python as lone surrogates
        # (PEP 383), as a "\udcff" escape in kosty.yaml does: no text a console or the report can
        # show, and `kosty audit` crashed printing the location (UnicodeEncodeError, a traceback,
        # after the credentials).
        return (f"{_shown(value, quote=True)} is not UTF-8 text (a byte that is not UTF-8, shown as \\udcXX, or a lone "
                "surrogate): write the path or S3 URL in UTF-8")
    problem = mistyped_s3_url(value)
    if problem or not isinstance(value, str):
        return problem
    bucket = value[5:].split('/', 1)[0] if value.startswith('s3://') else None
    if bucket is not None and not _strip_format(bucket):
        # s3:// or s3:///x/ (or a bucket of format characters only, s3://<U+0600>/x): refused by
        # the S3 call after the credentials ("Parameter validation failed", exit 1 or 3);
        # `s3://bkt//a/` (an empty key segment) is a valid key
        return f"{_shown(value, quote=True)} has no bucket name: write s3://bucket/path"
    if bucket is not None and _strip_format(bucket) != bucket:
        return (f"{_shown(value, quote=True)} has invisible characters around its bucket name ({_shown(bucket, quote=True)}): "
                "write s3://bucket/path")
    if bucket is not None and not (_VALID_BUCKET.search(bucket) or _VALID_S3_ARN.search(bucket)):
        # What botocore refuses as a Bucket ("Parameter validation failed": exit 1 after the
        # credentials, 3 when they were refused): a name is ASCII letters, digits, '.', '-' (and
        # '_' or upper case for legacy us-east-1 buckets; "Bucket naming rules", Amazon S3 User
        # Guide), 255 characters at most, or an access point ARN (s3://arn:aws:s3:<region>:
        # <account>:accesspoint:<name>/path, Outposts / Object Lambda too).
        return (f"{_shown(value, quote=True)} has a bucket name S3 cannot have ({_shown(bucket, quote=True)}): ASCII letters, digits, '.', '-' "
                "or '_', or an access point ARN; write s3://bucket/path")
    for segment in re.split(r'[/\\]', value):
        if _strip_invisible(segment) != segment:   # ('' between two slashes: unchanged)
            return (f"{_shown(value, quote=True)} has invisible characters around a path segment ({_shown(segment, quote=True)}): "
                    "a folder or S3 key that looks like another; remove them")
    return ''


def config_save_to_problem(value: Any) -> str:
    """Why a kosty.yaml `save_to:` *value* cannot be used, '' when it can (the whole message).

    A null (an unquoted `~`, `null`, nothing after the colon) is not "unset" here: the docs
    say `~` is the home directory, and `save_to: ~` wrote the report to the current
    directory, "saved", without a word."""
    if value is None:
        return ("'save_to' is null: YAML reads an unquoted ~ (or null, or nothing after the colon) "
                "as null, not as your home directory; write save_to: \"~\" (quoted) for your home, "
                "\".\" for the current directory, or remove the key")
    if not isinstance(value, str):
        return "'save_to' must be a path or s3:// URL (quote it in kosty.yaml)"
    if blank(value):
        return "'save_to' is empty: a path or s3:// URL (or remove the key)"
    problem = save_to_problem(value)
    return f"'save_to' {problem}" if problem else ''


def normalize_service_name(name: Any) -> str:
    """Canonical form used to compare service names from config and registry.

    kosty.yaml accepts 'public_exposure', 'publicexposure' or 'PublicExposure'
    while the registry calls the service 'PublicExposure'; comparing the
    lower-cased name without separators makes every spelling match.
    """
    return re.sub(r'[\s_-]', '', str(name)).lower()

# Valid Kosty services
VALID_SERVICES = [
    'ec2', 's3', 'rds', 'lambda', 'ebs', 'iam', 'eip',
    'lb', 'nat', 'sg', 'cloudwatch', 'dynamodb',
    'route53', 'apigateway', 'backup', 'snapshots',
    'bedrock', 'sagemaker', 'waf', 'ecs', 'sns', 'sqs',
    'kms', 'acm', 'elasticache', 'cloudtrail', 'vpc',
    'guardduty', 'config', 'secretsmanager', 'ssm',
    'publicexposure', 'public_exposure',
]
_VALID_SERVICES_NORMALIZED = {normalize_service_name(s) for s in VALID_SERVICES}

# Canonical default worker count for the scan thread pools. Referenced by the
# CLI group, common_options, ScanEngine, and DEFAULT_CONFIG so there is a single
# source of truth instead of scattered literals.
DEFAULT_MAX_WORKERS = 5

# Opt-in fail-closed plugin loading. When True, a plugin file present on disk
# but absent from plugins.sha256 is refused instead of warned-and-allowed.
DEFAULT_STRICT_PLUGINS = False

# boto3 client socket timeouts (seconds) and retries. 60s connect and 60s read
# are boto3's own defaults; DEFAULT_MAX_RETRIES counts the retries after the
# first attempt (4 attempts in all), in botocore's 'standard' retry mode unless
# AWS_RETRY_MODE or the AWS profile's retry_mode says otherwise. kosty.yaml
# tunes them for slow or degraded accounts; build_boto_config() turns them into
# the botocore Config used at client-construction time.
DEFAULT_CONNECT_TIMEOUT = 60
DEFAULT_READ_TIMEOUT = 60
DEFAULT_MAX_RETRIES = 3
# Accounts scanned at the same time in an organization scan (each one runs
# max_workers threads): a conservative default against API throttling.
DEFAULT_MAX_ACCOUNTS = 4
MAX_ACCOUNTS_LIMIT = 50

# Hardcoded defaults
DEFAULT_CONFIG = {
    'organization': False,
    'regions': ['us-east-1'],
    'max_workers': DEFAULT_MAX_WORKERS,
    'output': 'console',
    'cross_account_role': 'OrganizationAccountAccessRole',
    'org_admin_account_id': None,
    'save_to': None,
    'role_arn': None,
    'aws_profile': None,
    'mfa_serial': None,
    'duration_seconds': 3600,
    'strict_plugins': DEFAULT_STRICT_PLUGINS,
    'save_to_allow_outside': False,
    'connect_timeout': DEFAULT_CONNECT_TIMEOUT,
    'read_timeout': DEFAULT_READ_TIMEOUT,
    'max_retries': DEFAULT_MAX_RETRIES,
    'max_accounts': None,  # None: min(max_workers, DEFAULT_MAX_ACCOUNTS)
}

DEFAULT_THRESHOLDS = {
    'ec2_cpu': 20,
    'rds_cpu': 20,
    'lambda_memory': 512,
    'stopped_days': 7,
    'idle_days': 7,
    'old_snapshot_days': 30,
    'ami_days': 180,
    'ebs_iops': 1,
    'max_metrics': 50,
}

# Day counts. Without a maximum, `--days 99999999` reached timedelta()'s OverflowError: every
# check "could not run", exit 0. --days and the day thresholds accept 1 to 100 years
# (AGE_DAYS_MAX). A window read from CloudWatch metrics is clamped to METRIC_DAYS_MAX by the
# checks (cloudwatch_utils.metric_window_days): "Data points with a period of 3600 seconds (1 hour)
# are available for 455 days (15 months)" (CloudWatch User Guide, Metrics concepts, Metrics
# retention); a larger value only read no more data in 3.13.0, it is not refused.
METRIC_DAYS_MAX = 455
AGE_DAYS_MAX = 36500
THRESHOLD_MAXIMA = {
    'stopped_days': AGE_DAYS_MAX,       # aws-ec2-001: an age
    'idle_days': AGE_DAYS_MAX,          # aws-rds-001: its CloudWatch window clamped to 455 days
    'old_snapshot_days': AGE_DAYS_MAX,  # aws-snapshots-001: an age
    'ami_days': AGE_DAYS_MAX,           # aws-ec2-009: an age
}

# Older kosty.yaml files used different names for two thresholds. Read the old
# name as a fallback so existing configs keep working after the rename.
THRESHOLD_ALIASES = {
    'old_snapshot_days': 'snapshot_days',
}


def _tag_text(value: Any) -> str:
    """A tag value from kosty.yaml as AWS returns it (YAML true -> 'true')."""
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return str(value)


def resolve_threshold(kwargs: Dict[str, Any], kwarg_name: str, canonical_key: str, default: Any) -> Any:
    """Resolve a check cutoff with precedence: CLI kwarg > kosty.yaml > default.

    An explicitly forwarded CLI flag (present in kwargs) always wins. Otherwise
    the value comes from the config_manager threshold if one is set, else the
    hardcoded default.
    """
    if kwarg_name in kwargs and kwargs[kwarg_name] is not None:
        return kwargs[kwarg_name]
    config_manager = kwargs.get('config_manager')
    if config_manager is not None:
        return config_manager.get_threshold(canonical_key, default)
    return default


_RETRY_MODES = ('legacy', 'standard', 'adaptive')
_RETRY_MODE_WARNED = set()   # ignored AWS profile retry_mode warnings already printed
_RETRY_MODE_LOCK = threading.Lock()


def build_boto_config(config_manager: Optional["ConfigManager"] = None,
                      retry_mode: Optional[str] = None, aws_max_attempts: bool = False) -> "Config":
    """Build a botocore Config with the configured socket timeouts and retries.

    Reads connect_timeout, read_timeout, and max_retries from the given
    ConfigManager (falling back to the module defaults when no manager is
    supplied or a key is unset). The result is passed as `config=` when a
    service client is constructed so slow or degraded accounts can be tuned
    through kosty.yaml instead of only the AWS_DEFAULT_SOCKET_TIMEOUT env var.

    retry_mode is the ``retry_mode`` of the AWS profile in use, if any.
    aws_max_attempts: AWS_MAX_ATTEMPTS or the profile's max_attempts is set;
    it then applies unless kosty.yaml sets max_retries explicitly.
    """
    from botocore.config import Config

    if config_manager is not None:
        connect_timeout = config_manager.get('connect_timeout', DEFAULT_CONNECT_TIMEOUT)
        read_timeout = config_manager.get('read_timeout', DEFAULT_READ_TIMEOUT)
        max_retries = config_manager.get('max_retries', DEFAULT_MAX_RETRIES)
    else:
        connect_timeout = DEFAULT_CONNECT_TIMEOUT
        read_timeout = DEFAULT_READ_TIMEOUT
        max_retries = DEFAULT_MAX_RETRIES

    # max_retries counts the retries after the first attempt, hence +1.
    # Mode, as botocore resolves it: AWS_RETRY_MODE, then the profile's
    # retry_mode; when neither is set, 'standard' (retries every throttling /
    # transient error code with backoff and a retry quota) instead of
    # botocore's own older 'legacy' default.
    mode = os.environ.get('AWS_RETRY_MODE') or (retry_mode if retry_mode in _RETRY_MODES else None) or 'standard'
    retries = {'mode': mode}
    explicit = config_manager is not None and 'max_retries' in getattr(config_manager, 'file_config', {})
    if explicit or not aws_max_attempts:
        retries['total_max_attempts'] = max_retries + 1
    return Config(
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        retries=retries,
    )


def role_session_name(suffix: str) -> str:
    """A valid STS RoleSessionName: ASCII [\\w+=,.@-], at most 64 characters.

    Python's \\w is Unicode by default, so an accented profile name passed the
    old filter and AssumeRole rejected it; long names exceeded 64 characters.
    """
    safe = re.sub(r'[^\w+=,.@-]', '-', str(suffix), flags=re.ASCII)
    return f'kosty-{safe}'[:64]


_TYPED_SCALAR_TAGS = frozenset({'tag:yaml.org,2002:int', 'tag:yaml.org,2002:float', 'tag:yaml.org,2002:bool',
                                'tag:yaml.org,2002:null', 'tag:yaml.org,2002:timestamp',
                                'tag:yaml.org,2002:value'})   # `=` as a name: no constructor
_DUPLICATES_WARNED = set()

# What YAML aliases (*name) may add to kosty.yaml: values, and characters of text. An alias
# reuses its block without copying it, but every reader of the values (the validation's
# messages, str()) expands it: nine nested lists of nine aliases (a "billion laughs") made
# 3.13.0 use 8 GB of memory and print 3 GB of errors. Validation messages no longer print
# what aliases expand to (_shown), so the bounds only stop the files nothing could use: seven
# levels and more. A list of 500 ARNs reused by 1,996 profiles (999,996 values) is read.
_ALIAS_MAX_VALUES = 1_000_000
_ALIAS_MAX_CHARS = 100_000_000


class _DuplicateKeyLoader(yaml.SafeLoader):
    """SafeLoader recording duplicate mapping keys (YAML keeps the last one silently), and
    refusing aliases that expand the document beyond the bounds above, or contain themselves."""

    def __init__(self, stream):
        super().__init__(stream)
        self._expanded = {}         # id(node) -> (values, characters) of the node, aliases expanded
        self._open_anchors = set()  # anchors whose block is being composed
        self._alias_values = self._alias_chars = 0

    def compose_node(self, parent, index):
        """The node of a YAML value, counting what aliases add before anything expands them
        (composing shares the aliased node: linear in the file)."""
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            node = self.anchors.get(event.anchor)   # undefined: PyYAML's own error
            if node is not None:
                self._count_alias(event, node)
            return super().compose_node(parent, index)
        anchor = self.peek_event().anchor
        if anchor is not None:
            self._open_anchors.add(anchor)
        try:
            node = super().compose_node(parent, index)
        finally:
            self._open_anchors.discard(anchor)
        if isinstance(node, yaml.ScalarNode):
            self._expanded[id(node)] = (1, len(node.value))
        else:
            children = ([child for pair in node.value for child in pair] if isinstance(node, yaml.MappingNode)
                        else node.value)
            sizes = [self._expanded[id(child)] for child in children]
            self._expanded[id(node)] = (1 + sum(v for v, _c in sizes), sum(c for _v, c in sizes))
        return node

    def compose_document(self):
        node = super().compose_document()
        self._expanded.clear()   # needed while composing only
        return node

    def _count_alias(self, event, node) -> None:
        line = event.start_mark.line + 1
        if event.anchor in self._open_anchors:
            # `regions: &r [us-east-1, *r]`: endless once expanded (3.13.0 named it
            # "Invalid region: ['us-east-1', [...]]", or ran with it under an unknown key)
            raise ConfigValidationError(
                f"{self.name}: line {line}: the YAML alias *{_shown(event.anchor)} is inside the block it "
                f"names (a recursive alias): a configuration value cannot contain itself")
        values, chars = self._expanded[id(node)]
        self._alias_values += values
        self._alias_chars += chars
        if self._alias_values > _ALIAS_MAX_VALUES or self._alias_chars > _ALIAS_MAX_CHARS:
            amount = (f"{_ALIAS_MAX_VALUES} values" if self._alias_values > _ALIAS_MAX_VALUES
                      else f"{_ALIAS_MAX_CHARS} characters of text")
            raise ConfigValidationError(
                f"{self.name} uses YAML aliases (*{_shown(event.anchor)} ...) that expand to more than "
                f"{amount} (line {line}): write the values out, or reuse fewer aliases; exclusions shared "
                f"by every profile can go in the top-level `exclude:` (added to each profile's)")

    def construct_mapping(self, node, deep=False):
        self._record_duplicates(node, deep)   # the mapping's own keys, before merges
        self.flatten_mapping(node)   # merged rules (<<: *base) keep their text too
        for key_node, _value in node.value:
            # keys brought by a merge (an anchor not constructed yet) are names too
            if isinstance(key_node, yaml.ScalarNode) and key_node.tag in _TYPED_SCALAR_TAGS:
                key_node.tag = 'tag:yaml.org,2002:str'
        names = {k.value for k, _v in node.value if isinstance(k, yaml.ScalarNode)}
        if 'key' in names:
            # an exclude.tags rule: AWS tag keys / values are text, as written
            # (value: 1.50, 0x1F, 12:30 or a date read as numbers never matched)
            for _k, value_node in node.value:
                if isinstance(value_node, yaml.ScalarNode) and value_node.tag != 'tag:yaml.org,2002:null' \
                        and (value_node.tag in _TYPED_SCALAR_TAGS or value_node.tag == 'tag:yaml.org,2002:merge'):
                    value_node.tag = 'tag:yaml.org,2002:str'
        return super().construct_mapping(node, deep=deep)

    def _record_duplicates(self, node, deep):
        """Duplicate keys written in this mapping (a key overriding a merged
        one, `<<: *base` then `max_workers: 7`, is not a duplicate), and in
        the mappings it merges (`<<: {a: 1, a: 2}` is never constructed alone)."""
        checked = self.__dict__.setdefault('_duplicates_checked', set())
        if id(node) in checked:
            return
        checked.add(id(node))
        seen = set()
        for key_node, value in node.value:
            if key_node.tag == 'tag:yaml.org,2002:merge':
                merged = value.value if isinstance(value, yaml.SequenceNode) else [value]
                for sub_node in merged:
                    if isinstance(sub_node, yaml.MappingNode):
                        self._record_duplicates(sub_node, deep)
                continue
            if isinstance(key_node, yaml.ScalarNode) and key_node.tag in _TYPED_SCALAR_TAGS:
                # a key is a name: `012345670123:` (octal), `no:` (bool), `1.50:`
                # keep the text as written, not 1402433619 / False / 1.5
                key_node.tag = 'tag:yaml.org,2002:str'
            key = self.construct_object(key_node, deep=deep)
            try:
                hash(key)
            except TypeError:
                continue   # the base loader reports unhashable keys itself
            if key in seen:
                self.duplicates.append((key, key_node.start_mark.line + 1))
            seen.add(key)


# `=` (the YAML value type) as a plain value, e.g. `regions: [=]`: a string,
# reported by the validation of its key, not as invalid YAML
_DuplicateKeyLoader.add_constructor('tag:yaml.org,2002:value', lambda loader, node: loader.construct_scalar(node))


def _load_yaml_warning_duplicates(stream, config_path):
    """yaml.safe_load, warning about duplicate keys (the first block was dropped)."""
    loader = _DuplicateKeyLoader(stream)
    loader.duplicates = []
    try:
        data = loader.get_single_data()
    finally:
        loader.dispose()
    for key, line in loader.duplicates:
        if (str(config_path), key, line) in _DUPLICATES_WARNED:
            continue   # once per run, not once per profile (--profiles)
        _DUPLICATES_WARNED.add((str(config_path), key, line))
        print(f"⚠️  {config_path}: duplicate key '{_shown(key)}' (line {line}): the last one wins, "
              f"the earlier one is ignored", file=sys.stderr)
    return data


# kosty.yaml on a network share: the timeout of the save location's validation (10 s).
CONFIG_READ_TIMEOUT = 10


def _config_io(call, path: str):
    """call() (os.path.exists / the read of the config file *path*). On a network share (UNC,
    /Volumes, /mnt ...: StorageManager's rule, `~` and the current directory included) under
    the 10 s timeout, in a daemon thread: a kosty.yaml on a share that stopped answering hung
    kosty before it printed anything (Ctrl-C included on a hard NFS / SMB mount). A config
    error (exit 1) then. A local path: call(), as before."""
    from .storage import StorageManager   # (storage does not import this module)
    try:
        where = os.path.abspath(path)   # ./kosty.yaml in a directory on a share
    except OSError:
        where = path   # the current directory was removed: nothing there to wait for
    try:
        return StorageManager().run_blocking(call, where, CONFIG_READ_TIMEOUT)
    except TimeoutError as exc:
        raise ConfigValidationError(
            f"Config file {path}: not read, the network share does not answer ({exc})") from None


def _unsearchable_directory(path: str) -> Optional[str]:
    """The directory on the way to *path* that kosty cannot search, as the path names it
    ('' for the current directory), or None when none is found. Each entry of the path is
    lstat'ed from the outermost: the directory holding the first one refused (EACCES) is the
    one without search permission (HOME for ~/.kosty/config.yaml under a HOME without x,
    not ~/.kosty; the grandparent of --config-file, not its parent). A relative path is
    walked relative to the current directory, as the lookup itself is (`sudo -u` from a
    directory whose ancestors the user cannot search still reads ./kosty.yaml)."""
    entries = []
    head = os.path.dirname(path)
    while head and head != os.path.dirname(head):
        entries.append(head)
        head = os.path.dirname(head)
    holder = head   # '/' (an absolute path) or '' (the current directory)
    for entry in entries[::-1] + [path]:
        try:
            os.lstat(entry)
        except PermissionError:
            return holder
        except (OSError, ValueError):
            return None
        holder = entry
    return None


def _config_present(path: str, searched: bool = True, warn_only: bool = False) -> bool:
    """os.path.exists(*path*) that tells "absent" (no such file, a parent that is no
    directory, a dangling link) from "cannot be looked for" (a directory on the way kosty
    cannot search): a configuration error, not a run without the config file (its role_arn /
    regions skipped: the default credentials' own account scanned). *searched*: one of the
    places kosty looks in by itself (the error suggests --config-file). *warn_only*
    (./kosty.yaml): absent, as in 3.13.0 (cron or `sudo -u` from a directory of another
    user, which never held a kosty.yaml, still run), with a warning once per directory.

    An entry that is there (lstat answers) is present: a symbolic link kosty cannot follow
    (to a directory it cannot search, a loop) is a configuration error naming it, not the
    false "cannot search the current directory" and a run without its role_arn / regions."""
    if os.path.exists(path):
        return True
    try:
        entry = os.lstat(path)
    except PermissionError:
        where = _unsearchable_directory(path)
        if where is None:
            where = os.path.dirname(path)
        where = where or 'the current directory'
        if warn_only:
            message = f"⚠️  {path}: cannot search {where} (permission denied): no config file read from it"
            if ('unsearchable', where) not in _WARNED:
                _WARNED.add(('unsearchable', where))
                print(message, file=sys.stderr)
            return False
        raise ConfigValidationError(
            f"Config file {path}: cannot tell whether it exists ({where} cannot be searched: permission "
            f"denied){'; fix the permissions, or give --config-file' if searched else ''}") from None
    except (OSError, ValueError):
        return False   # as os.path.exists: absent
    if not stat.S_ISLNK(entry.st_mode):
        return True   # (os.path.exists said no a moment ago: the read decides)
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False   # a dangling link: absent, as os.path.exists (and 3.13.0)
    except OSError as exc:
        # EACCES: a directory on the link's way cannot be searched; ELOOP: a loop
        raise ConfigValidationError(
            f"Config file {path}: a symbolic link kosty cannot follow ({exc.strerror})") from None
    return True


def _not_utf8(text: Any) -> bool:
    """*text* holds a lone surrogate: bytes that are not UTF-8 (PEP 383, `--profile $'\\xff'`)
    or a "\\udcff" escape in kosty.yaml, no text a console or a file name can take."""
    return isinstance(text, str) and any('\ud800' <= char <= '\udfff' for char in text)


def _not_utf8_profile(name: str) -> str:
    # `audit --profiles --output json|csv|all` crashed naming the profile's report
    # (UnicodeEncodeError) after the whole scan, no report written
    pair = re.search('[\ud800-\udbff][\udc00-\udfff]', name)
    if pair:
        # "\ud83d\ude00" (JSON's way to write U+1F600): PyYAML keeps two lone surrogates
        high, low = (ord(char) for char in pair.group())
        code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        return (f"profile name {_shown(name, quote=True)} is not UTF-8 text (YAML does not join the escape pair "
                f"\\u{high:x}\\u{low:x}): write the character itself, or \\U{code:08X}")
    return (f"profile name {_shown(name, quote=True)} is not UTF-8 text (a byte that is not UTF-8, shown as \\udcXX, "
            "or a lone surrogate): write it in UTF-8")


def _read_config_text(path: str) -> str:
    with open(path, 'r', encoding='utf-8') as handle:
        return handle.read()


def _split_regions(value: Any) -> List[str]:
    """Turn 'a, b' or ['a', 'b'] into a clean list of region names."""
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(',')
    else:
        items = list(value)
    return [str(r).strip() for r in items if str(r).strip()]


def _empty_regions_block(config_manager) -> str:
    """Name of the kosty.yaml block whose `regions: []` the run would use, or ''."""
    profile = getattr(config_manager, 'profile', 'default')
    for name, block in ((f"'{profile}' profile", getattr(config_manager, 'profile_block', {}) or {}),
                        ('default', getattr(config_manager, 'default_block', {}) or {})):
        if not isinstance(block, dict):
            continue
        if _split_regions(block.get('regions')) or _split_regions(block.get('region')):
            return ''
        if 'regions' in block:
            return name
    return ''


def resolve_run_settings(config_manager: Optional["ConfigManager"],
                         cli_args: Optional[Dict[str, Any]] = None,
                         group_args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve the scan settings with one precedence rule for every command.

    Precedence, highest first:
      1. an option given on the command itself (``cli_args``)
      2. an option given on the ``kosty`` group (``group_args``)
      3. the selected profile block of kosty.yaml
      4. the ``default`` block of kosty.yaml
      5. DEFAULT_CONFIG

    A ``None`` value in ``cli_args``/``group_args`` means "not given" and never
    overrides a lower layer. This is what keeps an unset ``--organization`` or
    ``--max-workers`` from overwriting the value in kosty.yaml.

    Regions: an explicit ``--regions`` or ``--region`` (command, then group)
    beats the config; otherwise kosty.yaml ``regions:`` (or ``region:``); otherwise
    ``['us-east-1']``.

    Returns a dict with: regions, max_workers, organization, cross_account_role,
    org_admin_account_id, save_to, max_accounts (None when unset: EngineScanner
    then uses min(max_workers, DEFAULT_MAX_ACCOUNTS)).
    """
    cli_args = cli_args or {}
    group_args = group_args or {}
    file_config = getattr(config_manager, 'file_config', {}) if config_manager else {}
    config = config_manager.config if config_manager else DEFAULT_CONFIG

    regions: List[str] = []
    for layer in (cli_args, group_args):
        for key in ('regions', 'region'):
            value = layer.get(key)
            if value is not None and not _split_regions(value):
                # --regions "" (an unset shell variable): not "the configured regions"
                raise ConfigValidationError(f"--{key} is empty")
        if layer.get('regions'):
            regions = _split_regions(layer['regions'])
        elif layer.get('region'):
            regions = _split_regions(layer['region'])
        if regions:
            bad = [r for r in regions if not is_valid_region_name(r)]
            if bad:
                raise ConfigValidationError(f"Invalid region: {', '.join(bad)}")
            break
    if not regions and config_manager is not None:
        # The selected profile wins over the default block, `region:` or `regions:`.
        for block in (getattr(config_manager, 'profile_block', {}), getattr(config_manager, 'default_block', {})):
            if block.get('regions'):
                regions = _split_regions(block['regions'])
            elif block.get('region'):
                regions = _split_regions(block['region'])
            if regions:
                break
    if not regions and file_config.get('regions'):
        regions = _split_regions(file_config['regions'])
    if not regions and config_manager is not None:
        # `regions: []` where the regions would come from scanned us-east-1
        # silently; an empty list overridden by --regions or a profile is fine.
        empty = _empty_regions_block(config_manager)
        if empty:
            from .exceptions import EmptyRegionsError
            raise EmptyRegionsError(f"'regions' is empty in the {empty} block of kosty.yaml: "
                                    "list at least one region (or remove the key)")
    if not regions:
        regions = list(DEFAULT_CONFIG['regions'])
    regions = list(dict.fromkeys(regions))  # `--regions a,a` must not scan twice

    def pick(key: str) -> Any:
        for layer in (cli_args, group_args):
            if layer.get(key) is not None:
                return layer[key]
        value = config.get(key)
        return DEFAULT_CONFIG.get(key) if value is None else value

    return {
        'regions': regions,
        'max_workers': pick('max_workers') or DEFAULT_MAX_WORKERS,
        'organization': bool(pick('organization')),
        'cross_account_role': pick('cross_account_role') or DEFAULT_CONFIG['cross_account_role'],
        'org_admin_account_id': pick('org_admin_account_id'),
        'save_to': pick('save_to'),
        'max_accounts': pick('max_accounts'),
    }


def _sts_unavailable(exc) -> bool:
    """True when AssumeRole failed because STS was throttled, unreachable or
    failing (a 5xx, a TLS failure, a proxy's page: is_unavailable_error)."""
    from kosty.providers.aws.error_utils import error_code, is_unavailable_error
    from kosty.providers.aws.session_utils import _TRANSIENT_STS_CODES
    return error_code(exc) in _TRANSIENT_STS_CODES or is_unavailable_error(exc)


_MFA_PROMPT_LOCK = threading.Lock()

_OUTPUT_FORMATS = ALL_FORMATS  # single source of truth: kosty.core.output_formats
_TOP_LEVEL_KEYS = {'default', 'profiles', 'exclude', 'thresholds'}
_BLOCK_KEYS = set(DEFAULT_CONFIG) | {'region', 'exclude', 'thresholds', 'external_id'}
_EXCLUDE_KEYS = {'accounts', 'regions', 'services', 'arns', 'tags'}
_THRESHOLD_KEYS = set(DEFAULT_THRESHOLDS) | set(THRESHOLD_ALIASES.values())


# A kosty.yaml value in an error message: at most this many characters.
_SHOWN_MAX = 200
# Errors of one kind (invalid ARNs ...) listed before "… and N more".
_LISTED_MAX = 20


def _shown(value: Any, quote: bool = False) -> str:
    """*value* from kosty.yaml as an error message shows it: a list or a mapping by its size
    (its text, aliases repeated, was gigabytes of errors), a long text cut (quoted with
    *quote*, as repr)."""
    if isinstance(value, (list, set, dict)):
        kind = 'mapping' if isinstance(value, dict) else 'list'
        return f"a {kind} of {len(value)} item{'' if len(value) == 1 else 's'}"
    text = value if isinstance(value, str) else str(value)
    cut = text[:_SHOWN_MAX]
    shown = repr(cut) if quote and isinstance(value, str) else cut
    return shown if cut == text else f"{shown}… ({len(text)} characters)"


def _text_expected(value: Any) -> str:
    """A value that should be one text, as an error message shows it."""
    if isinstance(value, (list, set, dict)):
        return f"expected a string, got {_shown(value)}"
    return _shown(value)


def _listed(problems: List[str], what: str) -> List[str]:
    """The first _LISTED_MAX *problems* of one kind, then how many more (*what*: 'invalid ARNs')."""
    if len(problems) <= _LISTED_MAX:
        return problems
    return problems[:_LISTED_MAX] + [f"… and {len(problems) - _LISTED_MAX} more {what}"]


def _account_id(value: Any, where: str) -> str:
    """An AWS account id as a 12-digit string, or ConfigValidationError.

    YAML reads an unquoted id as a number, and one with a leading 0 that has
    only octal digits (012345670123) as an *octal* number (1402433619): the
    account no longer matches. Such values are refused with a hint.
    """
    if isinstance(value, (list, set, dict)):
        raise ConfigValidationError(f"{where}: expected a 12-digit account id, got {_shown(value)}")
    text = str(value)
    if isinstance(value, int) and not isinstance(value, bool) and len(text) < 12:
        raise ConfigValidationError(
            f"{where}: {value} is not a 12-digit account id; YAML reads unquoted ids with a leading 0 "
            f"as numbers: quote it ('0...')")
    if not (len(text) == 12 and text.isdigit()):
        raise ConfigValidationError(f"{where}: {_shown(value, quote=True)} is not a 12-digit AWS account id"
                                    " (quote it in kosty.yaml)")
    return text


# Configuration warnings already printed by this process.
_WARNED: set = set()


class ConfigManager:
    """Loads, merges, and validates Kosty configuration.

    Instantiate once per command invocation. The constructor loads the
    config file, applies the requested profile on top of the defaults,
    and raises ConfigValidationError immediately if anything looks wrong.
    Failing here is intentional — better than a cryptic boto3 error
    halfway through a 20-region org scan.
    """

    # The regions the command scans, set by the CLI before get_aws_session: the proxy variables
    # botocore would use for any of them are checked (boto_session.proxy_settings_problems).
    scan_regions: Optional[list] = None

    def __init__(self, config_file: Optional[str] = None, profile: str = "default",
                 multi_profile: bool = False, loaded: Optional[tuple] = None):
        self.config_file = config_file
        # (path, text) of the config file read, None without one. `audit --profiles` passes the
        # base config's to each profile's ConfigManager: the file is read once (it was read
        # again per profile, in the main thread too, without a timeout on a network share).
        self.loaded = loaded
        self.profile = profile
        # A profile of `audit --profiles`: the profile block's `output` is ignored there
        # (default: and the command line choose it), so it is not validated (a profile's
        # output: xml failed the profile, which was not scanned, after "output ignored").
        self.multi_profile = multi_profile
        self.config = {}
        self.raw_config = {}
        # Keys actually set in kosty.yaml (default block + selected profile),
        # without DEFAULT_CONFIG. Lets callers tell "the user chose regions"
        # apart from "regions is the built-in default".
        self.file_config: Dict[str, Any] = {}
        # MFA code read ahead by `audit --profiles` (in the main thread).
        self.mfa_token: Optional[str] = None
        # `audit --profiles`: its "[profile] ✗ Failed" line reports the failure;
        # the multi-line "Aborting." block interleaved between profiles.
        self.quiet_auth_errors = False

        self._load_config()
        self._validate_config()
    
    def _find_config_file(self) -> Optional[str]:
        """Walk the standard config search path and return the first match.

        Explicit --config-file always wins. Otherwise we check the working
        directory first (useful for per-project configs), then the home
        directory (useful for a global personal config).
        """
        if self.config_file is not None:
            if not str(self.config_file).strip():
                # config_file="" (an unset variable) read ./kosty.yaml instead
                raise ConfigValidationError("config_file is empty: a path to kosty.yaml (or None)")
            if _config_io(lambda: _config_present(self.config_file, searched=False), self.config_file):
                return self.config_file
            raise ConfigNotFoundError(f"Config file not found: {self.config_file}")
        
        for filename in ['kosty.yaml', 'kosty.yml', '.kosty.yaml', '.kosty.yml']:
            if _config_io(lambda: _config_present(filename, warn_only=True), filename):
                return filename

        home_config = Path.home() / '.kosty' / 'config.yaml'
        # as ./kosty.yaml: ~/.kosty that cannot be searched is a config error (Path.exists
        # raised PermissionError there, a traceback, on Python 3.10-3.13; False on 3.14)
        if _config_io(lambda: _config_present(str(home_config)), str(home_config)):
            return str(home_config)
        
        return None
    
    def _load_config(self) -> None:
        """Load and merge config layers: defaults → global → profile."""
        if _not_utf8(self.profile):
            raise ConfigValidationError(_not_utf8_profile(self.profile))
        config_path = self.loaded[0] if self.loaded else self._find_config_file()
        
        if not config_path:
            self.raw_config = {'default': {}}
            self.config = DEFAULT_CONFIG.copy()
            if self.profile != 'default':
                self._raise_unknown_profile(None)
            return
        
        try:
            if not self.loaded:
                self.loaded = (config_path, _config_io(lambda: _read_config_text(config_path), config_path))
            stream = io.StringIO(self.loaded[1])
            stream.name = config_path   # YAML errors name the file: in "kosty.yaml", line 3
            self.raw_config = _load_yaml_warning_duplicates(stream, config_path) or {}
        except ConfigValidationError:
            raise   # the share did not answer
        except yaml.YAMLError as e:
            raise ConfigValidationError(f"Invalid YAML syntax in {config_path}: {e}")
        except Exception as e:
            raise ConfigValidationError(f"Failed to load config file {config_path}: {e}")

        if not isinstance(self.raw_config, dict):
            raise ConfigValidationError(f"{config_path}: top level must be a mapping")
        if isinstance(self.raw_config.get('profiles'), dict):
            # an account id as a profile name loads as an int (123456789012:)
            self.raw_config['profiles'] = {str(k): v for k, v in self.raw_config['profiles'].items()}
            for name in self.raw_config['profiles']:
                if _not_utf8(name):
                    raise ConfigValidationError(f"{config_path}: {_not_utf8_profile(name)}")
        self._merge_profiles_default(config_path)
        self._hoist_default_sections(config_path)
        self._warn_unknown_keys(config_path)
        self._warn_mfa_without_role(config_path)
        # An empty block (`default:` / `exclude:` / a profile with no body) is
        # YAML null; treat it as an empty mapping instead of crashing later.
        for key in ('default', 'profiles', 'exclude', 'thresholds'):
            if key in self.raw_config and self.raw_config[key] is None:
                self.raw_config[key] = {}
            if key in self.raw_config and not isinstance(self.raw_config[key], dict):
                raise ConfigValidationError(f"{config_path}: '{key}' must be a mapping")
        for name, body in list(self.raw_config.get('profiles', {}).items()):
            if body is None:
                self.raw_config['profiles'][name] = {}
            elif not isinstance(body, dict):
                raise ConfigValidationError(f"{config_path}: profile '{_shown(name)}' must be a mapping")
            else:
                for key in ('exclude', 'thresholds'):
                    if key in body and body[key] is None:
                        body[key] = {}
                    if key in body and not isinstance(body[key], dict):
                        raise ConfigValidationError(
                            f"{config_path}: '{key}' of profile '{_shown(name)}' must be a mapping")
                if 'exclude' in body:
                    body['exclude'] = self._normalize_exclusions(body['exclude'])
        if 'exclude' in self.raw_config:
            self.raw_config['exclude'] = self._normalize_exclusions(self.raw_config['exclude'])
        # Kept apart so a profile's `region:` can win over the default block's
        # `regions:` (merging both into one dict lost that distinction).
        self.default_block = dict(self.raw_config.get('default') or {})
        self.profile_block = dict((self.raw_config.get('profiles') or {}).get(self.profile) or {}) \
            if self.profile != 'default' else {}

        self.config = DEFAULT_CONFIG.copy()

        if 'default' in self.raw_config:
            self.config.update(self.raw_config['default'])
            self.file_config.update(self.raw_config['default'])

        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                self.config.update(profiles[self.profile])
                self.file_config.update(profiles[self.profile])
            else:
                self._raise_unknown_profile(config_path)
    
    def _merge_profiles_default(self, config_path: str) -> None:
        """Apply a `profiles: default:` block as the default profile.

        It was silently ignored: `kosty audit` then ran with the ambient
        credentials, without the block's role_arn or regions. It is merged
        into `default:`; a key set differently in both is an error.
        """
        profiles = self.raw_config.get('profiles')
        if not isinstance(profiles, dict) or 'default' not in profiles:
            return
        block = profiles.pop('default') or {}
        if not isinstance(block, dict):
            raise ConfigValidationError(f"{config_path}: 'profiles: default:' must be a mapping")
        default = self.raw_config.get('default') or {}
        if not isinstance(default, dict):
            return  # reported by the usual `default:` validation
        for key, value in block.items():
            if key in default and default[key] != value:
                raise ConfigValidationError(
                    f"{config_path}: '{key}' is set differently in 'default:' and 'profiles: default:'; "
                    f"keep one of them")
        self.raw_config['default'] = {**default, **block}

    def _hoist_default_sections(self, config_path: str) -> None:
        """Honour `exclude:` / `thresholds:` written inside `default:`.

        Every other setting lives under `default:`, so users put these two
        there as well; they were silently ignored. They are merged with the
        top-level sections (top level wins for thresholds; exclusions add up).
        """
        default = self.raw_config.get('default')
        if not isinstance(default, dict):
            return
        for key in ('exclude', 'thresholds'):
            if key not in default:
                continue
            nested = default.pop(key) or {}
            if not isinstance(nested, dict):
                raise ConfigValidationError(f"{config_path}: 'default.{key}' must be a mapping")
            top = self.raw_config.get(key) or {}
            if not isinstance(top, dict):
                continue  # reported by the mapping check below
            if key == 'thresholds':
                self.raw_config[key] = {**nested, **top}
            else:
                merged = {k: list(v) if isinstance(v, list) else ([] if v is None else [v])
                          for k, v in nested.items()}
                for k, v in top.items():
                    merged.setdefault(k, []).extend(v if isinstance(v, list) else ([] if v is None else [v]))
                self.raw_config[key] = merged

    def _warn_mfa_without_role(self, config_path: str) -> None:
        """mfa_serial only applies to role_arn (AssumeRole with MFA): alone it does nothing."""
        blocks = [('default', self.raw_config.get('default'))]
        profiles = self.raw_config.get('profiles')
        if isinstance(profiles, dict):
            blocks += [(f"profile '{_shown(name)}'", body) for name, body in profiles.items()]
        default_role = (self.raw_config.get('default') or {}).get('role_arn') \
            if isinstance(self.raw_config.get('default'), dict) else None
        # Profiles inherit default: an mfa_serial there serves the profiles with a role_arn.
        any_role = default_role or any(isinstance(body, dict) and body.get('role_arn') for _w, body in blocks[1:])
        for where, block in blocks:
            role = any_role if where == 'default' else default_role
            if isinstance(block, dict) and block.get('mfa_serial') and not (block.get('role_arn') or role):
                message = f"⚠️  {config_path}: mfa_serial in {where} is ignored without role_arn"
                key = self._warning_key(config_path, message)
                if key not in _WARNED:
                    _WARNED.add(key)
                    print(message, file=sys.stderr)

    def _warn_unknown_keys(self, config_path: str) -> None:
        """Warn about keys kosty does not know (a typo such as max_worker is ignored)."""
        unknown = [f"'{_shown(k)}'" for k in self.raw_config if k not in _TOP_LEVEL_KEYS]
        blocks = [('default', self.raw_config.get('default'))]
        profiles = self.raw_config.get('profiles')
        blocks += [(f"profile '{_shown(name)}'", body) for name, body in (profiles.items() if isinstance(profiles, dict) else [])]
        for where, block in blocks:
            if isinstance(block, dict):
                unknown += [f"'{_shown(k)}' in {where}" for k in block if k not in _BLOCK_KEYS]
        # `exclude:` / `thresholds:` at the top level, under default: or a profile
        sections = [('', self.raw_config)] + [(f" of {where}", block) for where, block in blocks]
        for suffix, block in sections:
            if not isinstance(block, dict):
                continue
            exclude, thresholds = block.get('exclude'), block.get('thresholds')
            if isinstance(exclude, dict):
                unknown += [f"'exclude.{_shown(k)}'{suffix}" for k in exclude if k not in _EXCLUDE_KEYS]
            if isinstance(thresholds, dict):
                unknown += [f"'thresholds.{_shown(k)}'{suffix}" for k in thresholds if k not in _THRESHOLD_KEYS]
        if unknown:
            message = f"⚠️  {config_path}: unknown key(s) ignored: {', '.join(unknown)}"
            # --profiles loads the file once per profile: say it once per file
            key = self._warning_key(config_path, message)
            if key not in _WARNED:
                _WARNED.add(key)
                print(message, file=sys.stderr)

    def _warning_key(self, config_path: str, message: str) -> tuple:
        """De-duplication key of a configuration warning: absolute path + text read +
        message (two kosty.yaml in two directories, or an edited file, are warned about
        separately). Nothing asked of the file system: os.path.realpath / getmtime here
        ran untimed each time a ConfigManager was built (per profile under --profiles),
        a hung share hung kosty after its timed read (_config_io)."""
        try:
            where = os.path.abspath(config_path)   # the working directory's name only
        except OSError:
            where = config_path   # the working directory was removed
        return (where, self.loaded[1] if self.loaded else None, message)

    @staticmethod
    def _normalize_exclusions(block: Dict[str, Any]) -> Dict[str, Any]:
        """Accept a single value where a list is expected; account ids as strings.

        `services: ec2` used to be iterated letter by letter ("Unknown service:
        e"), `accounts: 123456789012` crashed (int is not iterable), and an
        unquoted account id loaded as int never matched an account.
        """
        normalized = {}
        for key, value in (block or {}).items():
            if value is None:
                value = []
            elif not isinstance(value, list):
                value = [value]
            if key == 'accounts':
                value = [_account_id(v, 'exclude.accounts') for v in value]
            normalized[key] = value
        return normalized

    def _raise_unknown_profile(self, config_path: Optional[str]) -> None:
        """Fail on a --profile that the config does not define.

        Silently falling back to 'default' scanned the wrong account/regions
        when the profile name had a typo.
        """
        known = ', '.join(map(_shown, self.get_all_profiles()))
        where = config_path or 'no config file found'
        raise ConfigValidationError(
            f"Profile '{_shown(self.profile)}' not found ({where}). Known profiles: {known}")

    def _validate_config(self) -> None:
        """Validate all config values and collect errors before raising.

        Collects every problem rather than stopping at the first one,
        so users can fix everything in one pass instead of playing
        whack-a-mole with validation errors.
        """
        errors = []
        
        regions = self.config.get('regions', [])
        if isinstance(regions, str):
            # "us-east-1,eu-west-1", as --regions (resolve_run_settings splits it too)
            regions = _split_regions(regions)

        if not isinstance(regions, list):
            errors.append("'regions' must be a list of region names")
            regions = []
        # Every value shown typed and cut (_text_expected), each kind listed up to _LISTED_MAX
        # times: `arns: [*f]` (aliased lists) printed each list's whole text, once per item.
        errors.extend(_listed([f"Invalid region: {_text_expected(region)}"
                               for region in regions if not is_valid_region_name(region)], 'invalid regions'))
        if 'region' in self.config and not is_valid_region_name(self.config['region']):
            errors.append(f"Invalid region: {_text_expected(self.config['region'])}")

        errors.extend(_listed([f"Invalid excluded region: {_text_expected(region)}"
                               for region in self.get_exclusions().get('regions', [])
                               if not is_valid_region_name(region)], 'invalid excluded regions'))

        errors.extend(_listed([f"Unknown service: {_text_expected(service)}"
                               for service in self.get_exclusions().get('services', [])
                               if isinstance(service, (list, set, dict))
                               or normalize_service_name(service) not in _VALID_SERVICES_NORMALIZED],
                              'unknown services'))

        # Any partition: arn:aws:, arn:aws-us-gov:, arn:aws-cn:, arn:aws-iso-b: ... or arn:*:
        errors.extend(_listed([f"Invalid ARN: {_text_expected(arn)}" for arn in self.get_exclusions().get('arns', [])
                               if not isinstance(arn, str) or not re.match(r'^arn:(aws(-[a-z]+)*|\*):', arn)],
                              'invalid ARNs'))

        tag_errors = []
        for tag in self.get_exclusions().get('tags', []):
            if not isinstance(tag, dict):
                tag_errors.append("Tag exclusion must be a dict with 'key' field")
            elif 'key' not in tag:
                tag_errors.append("Tag exclusion must have 'key' field")
            elif set(tag) - {'key', 'value'}:
                # `Value:` (a typo) left the rule matching every value of the key
                fields = ', '.join(sorted(map(_shown, set(tag) - {'key', 'value'})))
                tag_errors.append(f"Tag exclusion has unknown field(s) {fields}: only 'key' and 'value'")
            elif not isinstance(tag['key'], str) or not tag['key'].strip():
                tag_errors.append("Tag exclusion 'key' must be a non-empty text (a list or an empty key never matches)")
            elif tag.get('value') is not None and not isinstance(tag['value'], str):
                tag_errors.append(f"Tag exclusion value of '{_shown(tag['key'])}' must be one text: one rule per value")
        errors.extend(_listed(tag_errors, 'tag exclusion errors'))
        
        if 'organization' in self.config and not isinstance(self.config['organization'], bool):
            errors.append("'organization' must be boolean")

        if 'strict_plugins' in self.config and not isinstance(self.config['strict_plugins'], bool):
            errors.append("'strict_plugins' must be boolean")

        profile_block = getattr(self, 'profile_block', {}) or {}
        if getattr(self, 'multi_profile', False) and 'save_to_allow_outside' in profile_block:
            pass   # ignored by --profiles, as the profile's save_to ("yes" failed the profile)
        elif 'save_to_allow_outside' in self.config and not isinstance(self.config['save_to_allow_outside'], bool):
            errors.append("'save_to_allow_outside' must be boolean")
        
        if 'max_workers' in self.config:
            if (not isinstance(self.config['max_workers'], int) or isinstance(self.config['max_workers'], bool)
                    or self.config['max_workers'] <= 0):
                errors.append("'max_workers' must be positive integer")
            elif self.config['max_workers'] > 200:
                errors.append("'max_workers' must be <= 200 (AWS API rate limits)")
        
        if 'duration_seconds' in self.config:
            if (not isinstance(self.config['duration_seconds'], int) or isinstance(self.config['duration_seconds'], bool)
                    or self.config['duration_seconds'] <= 0):
                errors.append("'duration_seconds' must be positive integer")
            elif not 900 <= self.config['duration_seconds'] <= 43200:
                errors.append("'duration_seconds' must be between 900 (AWS minimum) and 43200 (12h AWS maximum)")

        for timeout_key in ('connect_timeout', 'read_timeout'):
            if timeout_key in self.config:
                value = self.config[timeout_key]
                if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 < value < float('inf'):
                    errors.append(f"'{timeout_key}' must be a positive number (seconds)")

        if 'max_retries' in self.config:
            value = self.config['max_retries']
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append("'max_retries' must be a non-negative integer")

        if self.config.get('max_accounts') is not None:
            value = self.config['max_accounts']
            if (not isinstance(value, int) or isinstance(value, bool)
                    or not 1 <= value <= MAX_ACCOUNTS_LIMIT):
                errors.append(f"'max_accounts' must be an integer between 1 and {MAX_ACCOUNTS_LIMIT}")
        
        save_to = self.config.get('save_to')
        if 'save_to' in profile_block:
            # A profile's save_to, whatever it is (null, 123, "", invisible ...), is checked
            # where it is used (cli.utils.config_save_to_or_exit): not when --save-to replaces
            # it (`save_to: 123` was refused then, `save_to: ""` was not), never by --profiles,
            # which ignores it (`save_to: 123` failed the profile).
            pass
        elif save_to is not None or 'save_to' in (getattr(self, 'default_block', {}) or {}):
            # the default block's (`save_to: ~`, YAML null, too), used or not
            problem = config_save_to_problem(save_to)
            if problem:
                errors.append(problem)
        output = self.config.get('output')
        if getattr(self, 'multi_profile', False) and 'output' in (getattr(self, 'profile_block', {}) or {}):
            pass   # ignored by --profiles (the default block's output, used, is validated)
        elif output is not None and output not in _OUTPUT_FORMATS:
            errors.append(f"'output' must be one of {', '.join(_OUTPUT_FORMATS)} (got {_shown(output, quote=True)})")
        for key in ('external_id', 'cross_account_role', 'role_arn', 'aws_profile', 'mfa_serial'):
            value = self.config.get(key)
            if value is not None and not isinstance(value, str):
                errors.append(f"'{key}' must be a string (quote it in kosty.yaml)")
            elif isinstance(value, str) and not value.strip():
                # taken as unset: `role_arn: ""` in a profile scanned the ambient
                # account instead of the role (YAML null still unsets a key)
                errors.append(f"'{key}' is empty: set a value, or null / remove the key")
        if self.config.get('org_admin_account_id') is not None:
            try:
                self.config['org_admin_account_id'] = _account_id(self.config['org_admin_account_id'],
                                                                  'org_admin_account_id')
            except ConfigValidationError as exc:
                errors.append(str(exc))

        thresholds = self.get_thresholds()
        threshold_errors = []
        for key, value in thresholds.items():
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 < value < float('inf'):
                threshold_errors.append(f"Invalid threshold '{_shown(key)}': {_shown(value)}")   # (NaN and infinity too)
            elif key in THRESHOLD_MAXIMA and value > THRESHOLD_MAXIMA[key]:
                threshold_errors.append(f"Invalid threshold '{self._threshold_name(key)}': {value} "
                                        f"(at most {THRESHOLD_MAXIMA[key]} days)")
        errors.extend(_listed(threshold_errors, 'invalid thresholds'))
        
        if errors:
            # Printed once, by the CLI (load_config_or_exit), not here as well.
            raise ConfigValidationError('\n'.join(errors))
    
    def get(self, key: str, default: Any = None) -> Any:
        """Return a config value by key, with an optional default."""
        return self.config.get(key, default)
    
    def get_thresholds(self) -> Dict[str, Any]:
        """Return thresholds with profile overrides applied on top of globals."""
        thresholds = DEFAULT_THRESHOLDS.copy()
        
        if 'thresholds' in self.raw_config:
            thresholds.update(self._canonicalize_thresholds(self.raw_config['thresholds']))
        
        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                profile_thresholds = profiles[self.profile].get('thresholds') or {}
                thresholds.update(self._canonicalize_thresholds(profile_thresholds))
        
        return thresholds

    def _threshold_name(self, key: str) -> str:
        """The name the user wrote for threshold *key*: its legacy alias (snapshot_days) when
        the block that sets it (the profile's, else the top level) has only that one."""
        legacy = THRESHOLD_ALIASES.get(key)
        if not legacy:
            return key
        blocks = [self.raw_config.get('thresholds') or {}]
        if self.profile != 'default':
            blocks.append(((self.raw_config.get('profiles') or {}).get(self.profile) or {}).get('thresholds') or {})
        for block in reversed(blocks):
            if isinstance(block, dict) and key in block:
                return key
            if isinstance(block, dict) and legacy in block:
                return legacy
        return key

    @staticmethod
    def _canonicalize_thresholds(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Map any legacy threshold key names onto their canonical names."""
        result = dict(raw or {})
        for canonical, legacy in THRESHOLD_ALIASES.items():
            if canonical not in result and legacy in result:
                result[canonical] = result[legacy]
        return result
    
    def get_threshold(self, key: str, default: Any = None) -> Any:
        """Return a single threshold value by key."""
        return self.get_thresholds().get(key, default)
    
    def get_exclusions(self) -> Dict[str, List]:
        """Return exclusions with profile additions merged in."""
        exclusions = {
            'accounts': [],
            'regions': [],
            'services': [],
            'arns': [],
            'tags': []
        }
        
        if 'exclude' in self.raw_config:
            for key in exclusions.keys():
                exclusions[key].extend(self.raw_config['exclude'].get(key) or [])

        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                profile_exclude = profiles[self.profile].get('exclude') or {}
                for key in exclusions.keys():
                    exclusions[key].extend(profile_exclude.get(key) or [])
        
        return exclusions
    
    def should_exclude_account(self, account_id: str) -> bool:
        """Return True if this account ID is in the exclusion list."""
        excluded_accounts = {str(a) for a in self.get_exclusions().get('accounts', [])}
        return str(account_id) in excluded_accounts

    def should_exclude_region(self, region: str) -> bool:
        """Return True if this region is in the exclusion list."""
        excluded_regions = self.get_exclusions().get('regions', [])
        return region in excluded_regions

    def should_exclude_service(self, service: str) -> bool:
        """Return True if this service is in the exclusion list.

        Comparison ignores case and '_'/'-', so 'public_exposure' in kosty.yaml
        matches the registry's 'PublicExposure'.
        """
        wanted = normalize_service_name(service)
        return any(normalize_service_name(s) == wanted
                   for s in self.get_exclusions().get('services', []))
    
    def should_exclude_arn(self, arn: str) -> bool:
        """Return True if the ARN matches any exclusion pattern.

        Patterns support fnmatch wildcards, e.g.:
          arn:aws:ec2:us-east-1:*:instance/i-*
        """
        excluded_arns = self.get_exclusions().get('arns', [])
        for pattern in excluded_arns:
            # ARNs are case-sensitive; fnmatch.fnmatch ignores case on Windows.
            if fnmatch.fnmatchcase(arn, pattern):
                return True
        return False
    
    def should_exclude_by_tags(self, resource_tags: List[Dict[str, str]]) -> bool:
        """Return True if any exclusion tag rule matches the resource's tags.

        Supports both 'Key'/'Value' (AWS SDK format) and 'key'/'value'
        (lowercase, used in some internal representations).
        A rule with no value matches any tag with the right key.
        """
        if not resource_tags:
            return False
        
        excluded_tags = self.get_exclusions().get('tags', [])
        if not excluded_tags:
            return False
        
        for excluded_tag in excluded_tags:
            if not isinstance(excluded_tag, dict):
                continue
            
            key = excluded_tag.get('key')
            value = excluded_tag.get('value')

            if key is None or key == '':
                continue   # `key: 0` is a key
            
            for resource_tag in resource_tags:
                tag_key = resource_tag['Key'] if 'Key' in resource_tag else resource_tag.get('key')
                # an empty AWS tag value is a value ('' must match `value: ""`)
                tag_value = resource_tag['Value'] if 'Value' in resource_tag else resource_tag.get('value')

                if tag_key == _tag_text(key):   # `key: 2024` loads as an int
                    if value is None:
                        return True
                    # `value: true` / `value: 1234` load as bool / int; AWS tag values are strings.
                    if tag_value == _tag_text(value):
                        return True
        
        return False
    
    def merge_with_cli_args(self, cli_args: Dict[str, Any]) -> Dict[str, Any]:
        """Return a merged config dict with CLI args taking priority over file config.

        None values in cli_args are ignored so unset CLI flags don't
        accidentally override a value the user set in kosty.yaml.
        """
        merged = self.config.copy()
        for key, value in cli_args.items():
            if value is not None:
                merged[key] = value
        return merged
    
    def get_all_profiles(self) -> List[str]:
        """Return all profile names defined in the config file, including 'default'."""
        profiles = ['default']
        if isinstance(self.raw_config.get('profiles'), dict):
            profiles.extend(self.raw_config['profiles'].keys())
        return profiles
    
    def configured_region(self) -> Optional[str]:
        """First region of the selected profile, then of default: (None when unset)."""
        for block in (getattr(self, 'profile_block', {}), getattr(self, 'default_block', {})):
            if block.get('region'):
                return block['region']
            regions = block.get('regions')
            if isinstance(regions, str) and regions:
                return regions.split(',')[0].strip()
            if isinstance(regions, list) and regions:
                return regions[0]
        return None

    def needs_mfa_token(self) -> bool:
        """True when the session assumes a role with MFA (a code will be asked)."""
        return bool(self.get('role_arn') and self.get('mfa_serial'))

    def read_mfa_token(self) -> str:
        """Ask the MFA code on the terminal; an empty answer or no terminal: exit 3."""
        mfa_serial = self.get('mfa_serial')
        # Serialised: two prompts never interleave.
        with _MFA_PROMPT_LOCK:
            try:
                # The prompt goes to stderr: with `kosty audit > out.txt` it would
                # land in the file and the run would look hung.
                print(f"🔐 Enter MFA token for {mfa_serial} (profile {self.profile}): ", end='',
                      file=sys.stderr, flush=True)
                token = input().strip()
            except (EOFError, RuntimeError):
                # No terminal (CI), or stdin closed (`<&-`: "input(): lost
                # sys.stdin"): a credentials error (exit 3), not a traceback.
                raise AuthenticationError(
                    f"profile '{self.profile}': MFA token required for {mfa_serial} but no terminal "
                    f"is available") from None
        if not token:
            # AssumeRole without the code would silently drop MFA.
            raise AuthenticationError(f"profile '{self.profile}': MFA code required for {mfa_serial} (none entered)")
        return token

    def _apply_client_config(self, session: Any) -> Any:
        """Make kosty.yaml's timeouts and retries (build_boto_config) the default client
        config of a boto3 *session* (any other object is left as is) and return it.

        The engine passes that Config to every check's client (boto_session.wrap_session)
        and to the Organizations clients, but the clients made outside a check (the
        `--save-to s3://` upload, the startup STS: account id, rejected credentials, and
        role_arn's AssumeRole STS client) kept botocore's own defaults whatever kosty.yaml
        said: an S3 that never answers took 180 s (3 attempts of 60 s) with `read_timeout: 2,
        max_retries: 0`. Untuned, they now follow kosty's client defaults as the check clients
        do (60 s timeouts, `standard` retries, 4 attempts; AWS_RETRY_MODE / AWS_MAX_ATTEMPTS
        and the profile's retry_mode / max_attempts still win). An explicit Config, the
        engine's, is merged over this one (botocore Session.create_client).

        Retry settings botocore refuses (AWS_RETRY_MODE, AWS_MAX_ATTEMPTS, the AWS profile's
        max_attempts when read): ConfigValidationError (exit 1), before any AWS call
        (boto_session.retry_settings_problems). An AWS profile retry_mode kosty cannot use
        is replaced by `standard`, with one warning on stderr.
        """
        from boto3.session import Session   # the class itself: boto3.Session may be a test double
        if isinstance(session, Session):
            from kosty.providers.aws.boto_session import (_aws_max_attempts_set, _profile_retry_mode,
                                                          ignored_profile_retry_mode, proxy_settings_problems,
                                                          retry_settings_problems)
            # (a proxy variable botocore cannot parse: every check failed on it, lot 186)
            problems = retry_settings_problems(session, self) or proxy_settings_problems(session, self.scan_regions)
            if problems:
                raise ConfigValidationError('\n'.join(problems))
            warning = ignored_profile_retry_mode(session)
            with _RETRY_MODE_LOCK:   # --profiles: sessions built in parallel threads
                # once per run and value (role_arn applies this to two sessions; --profiles
                # profiles may share an AWS profile)
                first = bool(warning) and warning not in _RETRY_MODE_WARNED
                if warning:
                    _RETRY_MODE_WARNED.add(warning)   # warnings only (no None entry)
            if first:
                print(f"⚠️  {warning}", file=sys.stderr)
            session._session.set_default_client_config(build_boto_config(
                self, _profile_retry_mode(session), aws_max_attempts=_aws_max_attempts_set(session)))
        return session

    def _refuse_retry_settings(self, aws_profile) -> None:
        """ConfigValidationError for the retry settings botocore refuses, read from the session
        *aws_profile* (or the default chain) gives, or a proxy variable it cannot parse; a session that cannot be built is said by
        get_aws_session, which builds it next (a credentials error)."""
        from kosty.providers.aws.boto_session import proxy_settings_problems, retry_settings_problems
        try:
            # (a probe without region is checked in the scan's first region: _proxy_targets)
            probe = boto3.Session(profile_name=aws_profile) if aws_profile else boto3.Session()
        except Exception:  # noqa: BLE001 - reported when the session is built
            return
        problems = retry_settings_problems(probe, self) or proxy_settings_problems(probe, self.scan_regions)
        if problems:
            raise ConfigValidationError('\n'.join(problems))

    def _config_label(self, none: str) -> str:
        """The config file read, as found (`kosty.yaml`, the --config-file path), or *none*:
        the "Config:" line of get_aws_session. Not looked up again: on a share that stopped
        answering after the read, that lookup gave a ConfigValidationError traceback (after
        the AssumeRole and another 10 s with role_arn)."""
        return self.loaded[0] if self.loaded else none

    def get_aws_session(self, region: Optional[str] = None) -> boto3.Session:
        """Build a boto3 Session from the profile's auth configuration.

        Priority: role_arn (AssumeRole) > aws_profile > default credential chain.
        MFA is prompted interactively when mfa_serial is set — this is intentional,
        Kosty is a CLI tool not a daemon.

        *region* is the first region of the scan (the CLI passes it); STS and
        the session use it, so GovCloud / China credentials and roles work.
        Without one, the profile's region: / regions: is used.
        """
        role_arn = self.get('role_arn')
        aws_profile = self.get('aws_profile')
        mfa_serial = self.get('mfa_serial')
        duration = self.get('duration_seconds', 3600)
        region = region or self.configured_region()

        if role_arn:
            mfa_token = None
            if mfa_serial:
                if self.mfa_token is None:
                    # retry settings botocore refuses: exit 1 before a code is asked for nothing
                    self._refuse_retry_settings(aws_profile)
                # Profiles authenticate in parallel threads (`--profiles`);
                # serialise prompts so tokens cannot be typed into the wrong one.
                mfa_token = self.mfa_token if self.mfa_token is not None else self.read_mfa_token()

            # aws_profile, when set, supplies the credentials used to assume
            # the role (it used to be ignored).
            from kosty.providers.aws.assume import assumed_session
            try:
                # Inside the try: a missing aws_profile (ProfileNotFound) is a
                # credentials error (exit 3), not a traceback.
                base = boto3.Session(profile_name=aws_profile) if aws_profile else boto3.Session()
                session_refuses_html_pages(base)   # a proxy's page is no AWS answer (exit 5)
                self._apply_client_config(base)    # the AssumeRole STS client
                session = self._apply_client_config(assumed_session(
                    base, role_arn, role_session_name(self.profile), region, duration,
                    external_id=self.get('external_id'), serial_number=mfa_serial, token_code=mfa_token))
                config_file = self._config_label('no config file')
                print(f"🔑 Auth: AssumeRole → {role_arn}", file=sys.stderr)
                print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
                return session
            except ConfigValidationError:
                raise   # retry settings botocore refuses: a configuration error (exit 1), no AWS call made
            except Exception as e:
                from kosty.providers.aws.session_utils import (CA_BUNDLE_ADVICE, _refuse_invalid_user_agent,
                                                               local_tls_file_problem)
                _refuse_invalid_user_agent(e)   # a user agent http.client refused: exit 1 (lot 188)
                config_file = self._config_label('No config file')
                unavailable = _sts_unavailable(e)
                if not self.quiet_auth_errors:
                    print("\n".join([
                        "\nError: Failed to assume role", f"  Profile: {self.profile}", f"  Config: {config_file}",
                        f"  Role ARN: {role_arn}", f"  Reason: {_summarize_auth_error(e)}",
                        (f"\nAWS STS could not be reached: {CA_BUNDLE_ADVICE}. Aborting.\n"
                         if unavailable and local_tls_file_problem(e)   # retrying fixes no local file
                         else "\nAWS STS could not answer; retry later. Aborting.\n" if unavailable
                         else "\nCannot proceed without valid role access. Aborting.\n")]), file=sys.stderr)
                if unavailable:
                    # Throttled / unreachable STS: retry later (exit 5), not a role problem.
                    error = AWSUnavailableError(
                        f"profile '{self.profile}': AWS STS unavailable assuming {role_arn}: "
                        f"{_summarize_auth_error(e)}")
                    error.printed = not self.quiet_auth_errors
                    raise error from e
                error = AuthenticationError(
                    f"profile '{self.profile}': failed to assume {role_arn}: {_summarize_auth_error(e)}")
                error.printed = not self.quiet_auth_errors   # the block above said it: not repeated
                raise error from e
        
        elif aws_profile:
            try:
                session = boto3.Session(profile_name=aws_profile, region_name=region) if region \
                    else boto3.Session(profile_name=aws_profile)
                session_refuses_html_pages(session)   # its ~/.aws/config role / SSO clients too
                self._apply_client_config(session)
                config_file = self._config_label('no config file')
                print(f"🔑 Auth: AWS profile '{aws_profile}'", file=sys.stderr)
                print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
                return session
            except ConfigValidationError:
                raise   # retry settings botocore refuses (exit 1), not the profile's credentials
            except Exception as e:
                config_file = self._config_label('No config file')
                if not self.quiet_auth_errors:
                    print("\n".join([
                        "\nError: Failed to use AWS profile", f"  Profile: {self.profile}", f"  Config: {config_file}",
                        f"  AWS Profile: {aws_profile}", f"  Reason: {_summarize_auth_error(e)}",
                        f"\nMake sure '{aws_profile}' exists in ~/.aws/credentials or ~/.aws/config\n"]),
                        file=sys.stderr)
                error = AuthenticationError(
                    f"profile '{self.profile}': AWS profile '{aws_profile}' unusable: {_summarize_auth_error(e)}")
                error.printed = not self.quiet_auth_errors
                raise error from e
        
        else:
            config_file = self._config_label('no config file')
            print(f"🔑 Auth: default credential chain", file=sys.stderr)
            print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
            try:
                return self._apply_client_config(session_refuses_html_pages(
                    boto3.Session(region_name=region) if region else boto3.Session()))
            except ConfigValidationError:
                raise   # a refused retry setting: a configuration error (exit 1), not the credentials
            except Exception as e:
                # e.g. AWS_PROFILE names a profile missing from ~/.aws/config:
                # a credentials error (exit 3), not a traceback.
                raise AuthenticationError(
                    f"profile '{self.profile}': default credential chain unusable: {_summarize_auth_error(e)}") from e
