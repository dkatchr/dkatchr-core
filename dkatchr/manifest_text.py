"""Text handling shared by repository readers and inventory extractors."""

from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE


def decode_manifest(data: bytes) -> str:
    # Keep evidence of a nonzero read until the scanner checks the tree size.
    # An absent payload for a nonempty blob must still fail that check.
    if data in (BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE):
        return "\ufeff"
    if data.startswith((BOM_UTF16_BE, BOM_UTF16_LE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def manifest_text(content: str) -> str:
    """Normalize a leading byte order mark and blanks without moving source lines."""
    content = content.lstrip("\ufeff\ufffe")
    return "" if content.isspace() else content
