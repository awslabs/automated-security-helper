# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""One rule for when two spellings of a known plugin's section are one name.

The model reads any spelling of a declared plugin's section (case and the
``-``/``_`` separators dropped, and one trailing Converter, Scanner or Reporter
word ignored, so ``CsvReporter`` names ``csv`` and ``DetectSecretsScanner``
names ``detect-secrets``) as that plugin's section
(ash_config._PluginConfigSegment). The record of what a file read from the
environment keys each reference and rewrite by the section's place, and
``extends`` merges sections by key, so they all have to agree on the spelling.
The fold happens once, in the document (config_sources._resolve and the
views paired with it), before references and rewrites are recorded and before
``extends`` merges; the model folds with the same functions, for a
configuration built from a dict directly (a results file's record, a
``--config-overrides`` round-trip). The config linter deliberately reads each
file unfolded, so its warnings can name the spelling the file wrote.

Where both the declared spelling and a variant appear in one mapping, the
declared spelling wins key by key. Two non-declared spellings of one plugin
name no winner, so they are refused as ambiguous.
"""

import string
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel

from automated_security_helper.models.vocab import PluginKind

#: The AshConfig sections whose children are known plugins' sections.
PLUGIN_SEGMENT_KEYS: Tuple[str, ...] = PluginKind.sections()

#: ASCII-only lowering, the table behind ``ascii_lower``, which states the rule.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


class AmbiguousPluginSpellings(ValueError):
    """Two non-declared spellings of one known plugin in one mapping.

    Carries the parts, so the document loader can rebuild the message with an
    env-read key named by its written form instead of its value
    (config_sources). The default message names the keys as the mapping holds
    them, which is safe for a configuration built from a dict directly: no
    environment read mediates those keys.
    """

    def __init__(self, segment_key: str, first: str, second: str, target: str):
        self.segment_key = segment_key
        self.first = first
        self.second = second
        self.target = target
        super().__init__(
            f"{segment_key}.{first} and {segment_key}.{second} are two "
            f"spellings of the {target} section: ambiguous, keep one"
        )


def ascii_lower(name: str) -> str:
    """``name`` with the ASCII capitals lowered and every other character as written.

    The one lowering for a plugin key. Wherever a comparison decides which
    section a plugin reads, or which checks cover that section, it lowers
    through this function, so the lookup and the checks read the same keys.
    Declared plugin names are ASCII, so only ASCII case can be a respelling of
    one. ``str.lower`` and ``str.casefold`` are not interchangeable with it: they
    read more characters as equal (``casefold`` turns the long s, U+017F, into
    "s"; ``lower`` lowers the Kelvin sign to "k"), so a comparison that used
    them would read a key as a plugin's section that a check lowering ASCII only
    does not see as one.
    """
    return name.translate(_ASCII_LOWER)


def folded_section_name(name: str) -> str:
    """``name`` with ASCII case and the ``-``/``_`` separators dropped: the form
    on which two spellings of one plugin's section name are the same name. ASCII
    only, so the fold and the runtime-patch deny policy agree on what is a
    spelling of a plugin (see ``_ASCII_LOWER``)."""
    return ascii_lower(name.replace("-", "").replace("_", ""))


#: The plugin-type words a section's spelling may end with, which the page says
#: are ignored (configure.md, Share settings with ``extends``: ``CsvReporter``
#: names ``csv`` and ``DetectSecretsScanner`` names ``detect-secrets``). Checked
#: on the FOLDED form, so the word is matched whole and in one case.
_TYPE_WORDS: Tuple[str, ...] = PluginKind.values()


def _without_type_word(folded: str) -> Optional[str]:
    """``folded`` without one trailing plugin-type word, or None when it carries
    none or is nothing but the word. Trailing only, the class-name convention
    the page's examples use: a word split by a separator
    (``bedrock-summary-repo_rter``) still names no plugin, as
    ``reduced_plugin_name``'s docstring states for the lookup side."""
    for word in _TYPE_WORDS:
        if folded.endswith(word) and len(folded) > len(word):
            return folded[: -len(word)]
    return None


def declared_target(declared_by_fold: Dict[str, str], key: str) -> Optional[str]:
    """The declared section ``key`` is a spelling of, or None.

    By the folded form first, and then with one trailing Converter, Scanner or
    Reporter word dropped, the rule configure.md states: case, punctuation and
    those words are ignored, so ``CsvReporter`` names ``csv`` and
    ``DetectSecretsScanner`` names ``detect-secrets``.
    """
    folded = folded_section_name(key)
    target = declared_by_fold.get(folded)
    if target is not None:
        return target
    stripped = _without_type_word(folded)
    if stripped is None:
        return None
    # The fold drops the separators, so a word a separator splits
    # ("sarif-re_porter") reads as whole on the folded form. It must stand
    # whole in the key as written: a split word names no plugin the config
    # lookup reads (reduced_plugin_name keeps it), and folding it here would
    # rewrite the operator's own section onto a built-in's.
    if not ascii_lower(key).endswith(folded[len(stripped) :]):
        return None
    return declared_by_fold.get(stripped)


def declared_section_names(segment_key: str) -> Dict[str, str]:
    """The declared plugin section names under ``segment_key``, by their folded
    form. Read from the segment model's fields (the alias where one is
    declared), so a plugin added later is covered without being listed."""
    # Imported here: ash_config imports this module.
    from automated_security_helper.config import ash_config

    segments: Dict[str, type[BaseModel]] = {
        PluginKind.CONVERTER.section: ash_config.ConverterConfigSegment,
        PluginKind.SCANNER.section: ash_config.ScannerConfigSegment,
        PluginKind.REPORTER.section: ash_config.ReporterConfigSegment,
    }
    segment_cls = segments[segment_key]
    declared = {info.alias or name for name, info in segment_cls.model_fields.items()}
    return {folded_section_name(name): name for name in declared}


def plugin_key_in(container: Any, parent_key: Any, key: str) -> "str | None":
    """The spelling of ``key`` an override should use inside ``container``, a
    mapping directly under ``parent_key``, when ``key`` is a spelling of a
    declared plugin's section; ``None`` otherwise. An existing variant spelling
    in ``container`` wins over the declared one, so the override lands on the
    section the document holds. Unknown sections and extras never fold."""
    if parent_key not in PLUGIN_SEGMENT_KEYS or not isinstance(key, str):
        return None
    declared_by_fold = declared_section_names(parent_key)
    target = declared_target(declared_by_fold, key)
    if target is None:
        return None
    if isinstance(container, dict):
        for existing in container:
            if (
                isinstance(existing, str)
                and declared_target(declared_by_fold, existing) == target
            ):
                return existing
    return target


def _merged_raw(variant: Any, declared: Any) -> Any:
    """``variant`` and ``declared`` merged key by key, ``declared`` winning.
    Anything that is not a mapping on both sides is ``declared`` whole."""
    if not (isinstance(variant, dict) and isinstance(declared, dict)):
        return declared
    merged = dict(variant)
    for key, value in declared.items():
        merged[key] = _merged_raw(merged[key], value) if key in merged else value
    return merged


def _lost_to_declared(
    variant: Any, declared: Any, path: Tuple[str, ...] = ()
) -> List[Tuple[str, ...]]:
    """The key paths (relative to the section) whose ``variant`` value
    ``_merged_raw`` replaces with a different ``declared`` one. ``()`` stands
    for the variant's whole value; nothing is lost where the two agree or the
    variant sets nothing."""
    if variant is None or variant == declared or variant == {}:
        return []
    if not (isinstance(variant, dict) and isinstance(declared, dict)):
        return [path]
    lost: List[Tuple[str, ...]] = []
    for key, value in declared.items():
        if key in variant:
            lost.extend(_lost_to_declared(variant[key], value, path + (str(key),)))
    return lost


def fold_known_plugin_sections(
    data: Any,
    dropped: Optional[List[Tuple[str, str, str, Tuple[Tuple[str, ...], ...]]]] = None,
) -> Any:
    """``data``, a config file's parsed mapping, with each known plugin's
    section keyed by its declared spelling. A copy; ``data`` is not changed.

    Raises ValueError when one mapping holds two non-declared spellings of one
    plugin, naming both spellings and no value.

    Where a variant spelling and the declared one both set a key, the declared
    spelling's value is read. With ``dropped``, each variant section that loses
    a value this way is appended as ``(segment_key, variant, declared, paths)``
    (see ``_lost_to_declared``); the result is the same either way.
    """
    if not isinstance(data, dict):
        return data
    folded = data
    for segment_key in PLUGIN_SEGMENT_KEYS:
        section = folded.get(segment_key)
        if not isinstance(section, dict):
            continue
        declared_by_fold = declared_section_names(segment_key)
        seen_variant: Dict[str, str] = {}
        result = dict(section)
        for key in list(result):
            if not isinstance(key, str) or key in declared_by_fold.values():
                continue
            target = declared_target(declared_by_fold, key)
            if target is None:
                continue
            earlier = seen_variant.get(target)
            if earlier is not None:
                raise AmbiguousPluginSpellings(segment_key, earlier, key, target)
            seen_variant[target] = key
            value = result.pop(key)
            if dropped is not None and target in result:
                lost = _lost_to_declared(value, result[target])
                if lost:
                    dropped.append((segment_key, key, target, tuple(lost)))
            result[target] = (
                _merged_raw(value, result[target]) if target in result else value
            )
        if result != section:
            if folded is data:
                folded = dict(data)
            folded[segment_key] = result
    return folded
