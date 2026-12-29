"""Read ZIP member names as stored, independent of the host platform.

``ZipInfo.filename`` is altered for extraction: it is cut at the first NUL byte,
and on Windows every backslash becomes a slash. Reports need the stored name.
"""
from __future__ import annotations

import zipfile


def stored_member_name(info: zipfile.ZipInfo) -> str:
    """Return the complete name recorded in the archive, for reporting."""
    return info.orig_filename


def effective_member_name(info: zipfile.ZipInfo) -> str:
    """Return the name up to the first NUL, as extraction tools see it."""
    return info.orig_filename.split("\0", 1)[0]
