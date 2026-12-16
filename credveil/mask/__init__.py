"""Masking of secrets in device and tool output before an LLM reads it.

One engine (Masker) and one rule table (mask.generic) in two tiers. Device output gets the full
tier: multi-line blocks (PEM, PuTTY keys, hex dumps), the vendor pack (credveil.packs), every
vendor-neutral rule, then the known credentials. Text of unknown origin gets the net tier: no
pack, and only the rules that are unambiguous anywhere. It is a denylist and therefore best-effort: a secret it misses is a bug to fix with a test case, and so is a mask
that hides diagnostic content.
"""
from .engine import Masker, mask_json, net_mask
from .generic import MASK

__all__ = ['MASK', 'Masker', 'mask_json', 'net_mask', 'mask_any', 'mask_statement']


def mask_any(text, known=()):
    """Mask text of unknown origin: the full pack when a fingerprint names the system, else the net."""
    from .. import packs
    if isinstance(text, str) and '\0' in text:      # UTF-16 read as bytes: `p\\0a\\0s\\0s`
        plain = text.replace('\0', '')
        masked = mask_any(plain, known)
        return text if masked == plain else masked
    pack = packs.detect(text) if isinstance(text, str) else None
    if pack is None:
        return net_mask(text, known)
    return Masker(pack.name, known=known).text(text)


def mask_statement(vendor, stmt, context=''):
    """One config statement on its own, for tools that flatten configs.

    context is the line that sets the statement's scope (a RouterOS `/menu`, a FortiOS
    `config …`); it is fed first and not returned.
    """
    m = Masker(vendor)
    if context:
        m.feed(context)
    return m.text(stmt)
