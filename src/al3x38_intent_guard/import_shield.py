"""Cross-version CPython VM import & native binary perimeter (PEP 451 + PEP 578)."""
from __future__ import annotations

import os
import re
import sys
import unicodedata
from collections.abc import Iterable, Mapping

_CROSS_SCRIPT_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "а": "a", "е": "e", "і": "i", "ј": "j", "о": "o", "р": "p", "с": "c", "ѕ": "s", "у": "y", "х": "x",
    "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "ς": "s", "υ": "y", "χ": "x",
    "օ": "o", "ո": "n", "ø": "o", "ł": "l", "ß": "ss",
})

DEFAULT_BLOCKED_TARGETS: tuple[str, ...] = ()

def normalize_module_ident(raw: str) -> str:
    """Folds module identifiers or binary paths via Unicode UAX #15 NFKC/NFD into canonical ASCII."""
    base = os.path.basename(raw).split(".")[0]
    nfkc = unicodedata.normalize("NFKC", base).lower().translate(_CROSS_SCRIPT_HOMOGLYPHS)
    clean = "".join(ch for ch in unicodedata.normalize("NFD", nfkc) if unicodedata.category(ch) != "Mn")
    return re.sub(r"[^a-z]", "", clean)

def bigram_bitmask64(s: str) -> int:
    """Computes a 64-bit bigram incidence bitmask for Hamming metric evaluation."""
    mask = 0
    for i in range(len(s) - 1):
        bit = ((ord(s[i]) - 97) * 26 + (ord(s[i + 1]) - 97)) & 63
        mask |= 1 << bit
    return mask

def _hamming_dist(a: int, b: int) -> int:
    diff = a ^ b
    bc = getattr(diff, "bit_count", None)
    return bc() if callable(bc) else f"{diff:b}".count("1")

class ImportShield:
    """Policy-driven two-layer module and native library perimeter (PEP 451 + PEP 578)."""

    def __init__(
        self,
        targets: Iterable[str] = DEFAULT_BLOCKED_TARGETS,
        aliases: Mapping[str, Iterable[str]] | None = None,
        max_hamming_dist: int = 4,
    ) -> None:
        self.targets = tuple(normalize_module_ident(t) for t in targets if normalize_module_ident(t))
        self._masks = {t: bigram_bitmask64(t) for t in self.targets}
        alias_set: set[str] = set()
        if aliases:
            for parent, alt_list in aliases.items():
                p_norm = normalize_module_ident(parent)
                if not self.targets or p_norm in self.targets:
                    for alt in alt_list:
                        a_norm = normalize_module_ident(alt)
                        if a_norm:
                            alias_set.add(a_norm)
        self._aliases = frozenset(alias_set)
        self.max_hamming_dist = max(0, int(max_hamming_dist))

    def is_blocked(self, ident: str) -> bool:
        if not self.targets and not self._aliases:
            return False
        norm = normalize_module_ident(ident)
        if not norm:
            return False
        if norm in self._aliases:
            return True
        for tgt, t_mask in self._masks.items():
            if norm == tgt:
                return True
            if len(tgt) >= 5 and tgt in norm:
                return True
            if len(tgt) >= 4 and tgt in norm:
                return True
            if len(tgt) >= 4 and abs(len(norm) - len(tgt)) <= 1:
                adaptive_bound = min(self.max_hamming_dist, len(tgt) // 2)
                if len(tgt) <= 6 and norm[0] != tgt[0]:
                    continue
                if _hamming_dist(bigram_bitmask64(norm), t_mask) <= adaptive_bound:
                    return True
        return False

    def find_spec(self, fullname: str, path: object = None, target: object = None) -> None:
        if self.is_blocked(fullname):
            raise ImportError(f"Module blocked by ImportShield policy: {fullname!r}")

_ACTIVE_SHIELD: ImportShield | None = None

def install_import_shield(
    targets: Iterable[str] = DEFAULT_BLOCKED_TARGETS,
    aliases: Mapping[str, Iterable[str]] | None = None,
    max_hamming_dist: int = 4,
) -> ImportShield:
    """Installs policy-driven PEP 451 and unremovable PEP 578 import/dlopen interception."""
    global _ACTIVE_SHIELD
    shield = ImportShield(targets=targets, aliases=aliases, max_hamming_dist=max_hamming_dist)
    _ACTIVE_SHIELD = shield

    sys.meta_path[:] = [f for f in sys.meta_path if not isinstance(f, ImportShield)]
    if shield.targets or shield._aliases:
        sys.meta_path.insert(0, shield)

    if hasattr(sys, "addaudithook") and not getattr(sys, "_al3x38_pkg_import_shield_active", False):
        def _audit_hook(event: str, args: tuple[object, ...]) -> None:
            cur = _ACTIVE_SHIELD
            if cur is None or (not cur.targets and not cur._aliases):
                return
            if event == "import" and args:
                mod = os.fsdecode(args[0]) if isinstance(args[0], (str, bytes, os.PathLike)) else ""
                fp = os.fsdecode(args[1]) if len(args) > 1 and isinstance(args[1], (str, bytes, os.PathLike)) else ""
                if cur.is_blocked(mod) or (fp and cur.is_blocked(fp)):
                    raise ImportError(f"VM audit blocked policy-restricted import: {mod or fp!r}")
            elif event == "ctypes.dlopen" and args and isinstance(args[0], (str, bytes, os.PathLike)):
                target_lib = os.fsdecode(args[0])
                if cur.is_blocked(target_lib):
                    raise PermissionError(f"VM audit blocked policy-restricted dlopen: {target_lib!r}")

        sys.addaudithook(_audit_hook)
        sys._al3x38_pkg_import_shield_active = True  # type: ignore[attr-defined]

    return shield

def is_blocked_module(ident: str) -> bool:
    if _ACTIVE_SHIELD is None:
        return False
    return _ACTIVE_SHIELD.is_blocked(ident)
