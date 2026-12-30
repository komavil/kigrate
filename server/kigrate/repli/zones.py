# SPDX-License-Identifier: AGPL-3.0-or-later
"""Zones d'un disque : listes de [décalage, longueur] en octets."""
from __future__ import annotations


def merge(extents: list[list[int]], align: int = 0) -> list[list[int]]:
    """Trie, fusionne les zones contiguës ou chevauchantes ; aligne sur `align` octets si demandé."""
    out: list[list[int]] = []
    for off, ln in sorted(extents):
        if align:
            end = -(-(off + ln) // align) * align
            off = off - off % align
            ln = end - off
        if out and off <= out[-1][0] + out[-1][1]:
            out[-1][1] = max(out[-1][1], off + ln - out[-1][0])
        else:
            out.append([off, ln])
    return out


def total(extents) -> int:
    return sum(ln for _, ln in extents)


def complement(extents: list[list[int]], size: int) -> list[list[int]]:
    """Zones absentes de la liste (triée, fusionnée) sur [0, size)."""
    out, pos = [], 0
    for off, ln in extents:
        if off > pos:
            out.append([pos, off - pos])
        pos = max(pos, off + ln)
    if pos < size:
        out.append([pos, size - pos])
    return out


def intersect(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][0] + a[i][1], b[j][0] + b[j][1])
        if lo < hi:
            out.append([lo, hi - lo])
        if a[i][0] + a[i][1] < b[j][0] + b[j][1]:
            i += 1
        else:
            j += 1
    return out


def clip(extents: list[list[int]], size: int) -> list[list[int]]:
    """Zones ramenées dans [0, size) (un disque agrandi ou réduit entre deux passes)."""
    return [[o, min(ln, size - o)] for o, ln in extents if o < size and ln > 0]


def split(extents: list[list[int]], most: int) -> list[list[int]]:
    """Zones découpées en morceaux d'au plus `most` octets (lectures et écritures bornées)."""
    out = []
    for off, ln in extents:
        end = off + ln
        while off < end:
            n = min(most, end - off)
            out.append([off, n])
            off += n
    return out
