"""The detail sections of CWE weaknesses and CAPEC attack patterns, as shown on cwe.mitre.org / capec.mitre.org.

Read from the same (defusedxml-parsed) elements the CWE and CAPEC syncs already walk. Each entry's sections become one
JSON object (stored in ``cwe_entries.details`` / ``capec_patterns.details``) using MITRE's own section names in
snake_case. Lists are capped at ``CAP`` items and text at ``TEXT`` characters (structured XHTML text is flattened to
plain, whitespace-normalised text; it is shown as text, never as HTML).

Next to some flattened strings sit ``*_blocks`` keys that keep MITRE's layout as a list of blocks: ``{"p": text}``
(a paragraph), ``{"code": text}`` (MITRE's indented code / diagram box, with its line breaks and indentation kept as
newlines and leading spaces; CWE Example_Code adds ``lang`` and ``nature``) and ``{"ul": [text, ...]}`` (a list).
The blocks are still plain text: the UI shows them with textContent, never as HTML.
"""

from __future__ import annotations

import json
import re
from typing import Any

CAP = 50
TEXT = 2000
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CODE = 4000         # characters in one code block
BLOCKS = 40         # blocks in one block list
ITEMS = 30          # items in one "ul" block
DEMOS = 10          # CWE Demonstrative Examples kept
INDENT = "    "     # one MITRE margin-left level in a code block
BLOCK_TAGS = {"p", "div", "ul", "ol", "br", "table", "pre", "code", "img", "Example_Code", "Intro_Text", "Body_Text"}
NATURES = {"attack", "bad", "good", "result", "informative", "mitigation"}
STEP_TITLE_RE = re.compile(r"^\[([^\]]{1,200})\]\s*(.*)$", re.S)


def _local(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _text(el, limit: int = TEXT) -> str:
    return " ".join("".join(el.itertext()).split())[:limit] if el is not None else ""


def _kids(el, tag: str) -> list:
    return [c for c in el if _local(c.tag) == tag]


def _first(el, tag: str):
    return next((c for c in el if _local(c.tag) == tag), None)


def _texts(el, tag: str, limit: int = 120, cap: int = 12) -> list[str]:
    return [t for t in (_text(c, limit) for c in _kids(el, tag)) if t][:cap]


def _margin(el) -> bool:
    return "margin-left" in (el.get("style") or "")


def _code_text(el) -> str:
    """The text of a code box with its layout: <br> and block children start new lines, margin-left divs indent."""
    lines: list[list] = [[0, ""]]

    def add(text) -> None:
        if text:
            lines[-1][1] += re.sub(r"\s+", " ", text)

    def newline(depth: int, force: bool = False) -> None:
        if force or lines[-1][1].strip():
            lines.append([depth, ""])
        else:
            lines[-1][0] = depth

    def walk(node, depth: int) -> None:
        add(node.text)
        for c in node:
            tag = _local(c.tag)
            if tag == "br":
                newline(depth, force=True)
            elif tag in ("div", "p", "pre", "li", "tr"):
                inner = depth + 1 if tag == "div" and _margin(c) else depth
                newline(inner)
                walk(c, inner)
                newline(depth)
            elif tag != "img":
                walk(c, depth)
            add(c.tail)

    try:
        walk(el, 0)
    except RecursionError:              # absurdly deep nesting: skip the box, keep the sync going
        return ""
    out: list[str] = []
    for depth, text in lines:
        text = text.strip()
        if text or (out and out[-1]):          # at most one blank line in a row
            out.append(INDENT * depth + text if text else "")
    return "\n".join(out).strip("\n")[:CODE]


def _nature(el) -> str:
    return next((n.capitalize() for n in (el.get("class") or "").split() if n in NATURES), "")


def _blocks(el) -> list[dict]:
    """MITRE structured text (XHTML or plain) as a list of p / code / ul blocks, in document order."""
    if el is None:
        return []
    out: list[dict] = []
    buf: list[str] = []

    def flush() -> None:
        text = " ".join("".join(buf).split())[:TEXT]
        buf.clear()
        if text:
            out.append({"p": text})

    def walk(node) -> None:
        if node.text:
            buf.append(node.text)
        for c in node:
            tag = _local(c.tag)
            if tag not in BLOCK_TAGS:                       # inline: i, b, span, sup, a ...
                buf.append("".join(c.itertext()))
            elif tag in ("br", "img"):
                flush()
            elif tag == "p":
                flush()
                buf.append("".join(c.itertext()))
                flush()
            elif tag in ("ul", "ol"):
                flush()
                items = [t for t in (_text(li, 600) for li in c if _local(li.tag) == "li") if t][:ITEMS]
                if items:
                    out.append({"ul": items})
            elif tag == "table":
                flush()
                rows = [" | ".join(t for t in (_text(cell, 300) for cell in row) if t)
                        for row in c.iter() if _local(row.tag) == "tr"]
                if rows := [r for r in rows if r][:ITEMS]:
                    out.append({"ul": rows})
            elif tag == "Example_Code":
                flush()
                out.extend(_blocks_of(c))
            elif tag in ("pre", "code") or (tag == "div" and _margin(c)):
                flush()
                if code := _code_text(c):
                    out.append({"code": code, **({"nature": n} if (n := _nature(c)) else {})})
            else:                                           # a plain div, Intro_Text, Body_Text: its own blocks
                flush()
                walk(c)
                flush()
            if c.tail:
                buf.append(c.tail)

    try:
        walk(el)
    except RecursionError:              # absurdly deep nesting: skip the blocks, keep the sync going
        return []
    flush()
    return out[:BLOCKS]


def _demos(el) -> list[dict]:
    """CWE Demonstrative Examples: title plus the intro, code and body blocks in document order."""
    rows = []
    for ex in _kids(el, "Demonstrative_Example")[:DEMOS]:
        blocks: list[dict] = []
        for c in ex:
            if _local(c.tag) in ("Intro_Text", "Body_Text", "Example_Code"):
                blocks.extend(_blocks_of(c))
        title = _text(_first(ex, "Title_Text"), 200)
        if blocks or title:
            rows.append({"title": title, "blocks": blocks[:BLOCKS]})
    return rows


def _blocks_of(c) -> list[dict]:
    """Blocks of one child element: Example_Code becomes a code block, anything else its own block list."""
    if _local(c.tag) != "Example_Code":
        return _blocks(c)
    code = _code_text(c)
    if not code:
        return []
    block = {"code": code}
    block.update({k: v for k, v in (("lang", (c.get("Language") or "")[:40]),
                                    ("nature", (c.get("Nature") or "")[:20])) if v})
    return [block]


def _step(s) -> dict:
    desc = _text(_first(s, "Description"))
    row = {"step": _text(_first(s, "Step"), 10), "phase": _text(_first(s, "Phase"), 20),
           "description": desc, "techniques": _texts(s, "Technique", 600, 20)}
    if m := STEP_TITLE_RE.match(desc):
        row["title"], row["body"] = m.group(1).strip(), m.group(2).strip()
    return row


def _dump(d: dict) -> str:
    d = {k: v for k, v in d.items() if v not in ("", [], None)}
    return json.dumps(d, ensure_ascii=False, separators=(",", ":")) if d else ""


def cwe_details(el) -> tuple[str, list[str]]:
    """(details JSON, CVE IDs from Observed Examples) for a <Weakness> element."""
    d: dict[str, Any] = {}
    examples: list[str] = []
    for c in el:
        t = _local(c.tag)
        if t == "Extended_Description":
            d["extended_description"] = _text(c, 4000)
            d["extended_description_blocks"] = _blocks(c)
        elif t == "Demonstrative_Examples":
            d["demonstrative_examples"] = _demos(c)
        elif t == "Likelihood_Of_Exploit":
            d["likelihood_of_exploit"] = _text(c, 40)
        elif t == "Modes_Of_Introduction":
            d["modes_of_introduction"] = [{"phase": _text(_first(i, "Phase"), 80), "note": _text(_first(i, "Note"))}
                                          for i in _kids(c, "Introduction")][:CAP]
        elif t == "Applicable_Platforms":
            d["applicable_platforms"] = [{"type": _local(p.tag).lower()[:40], "name": (p.get("Name") or "")[:100],
                                          "class": (p.get("Class") or "")[:100], "prevalence": (p.get("Prevalence") or "")[:40]}
                                         for p in c][:CAP]
        elif t == "Common_Consequences":
            d["common_consequences"] = [{"scopes": _texts(x, "Scope", 80), "impacts": _texts(x, "Impact", 120),
                                         "likelihood": _text(_first(x, "Likelihood"), 40), "note": _text(_first(x, "Note"))}
                                        for x in _kids(c, "Consequence")][:CAP]
        elif t == "Potential_Mitigations":
            d["potential_mitigations"] = [{"phases": _texts(m, "Phase", 80), "strategy": _text(_first(m, "Strategy"), 100),
                                           "effectiveness": _text(_first(m, "Effectiveness"), 40),
                                           "description": _text(_first(m, "Description")),
                                           "description_blocks": _blocks(_first(m, "Description"))}
                                          for m in _kids(c, "Mitigation")][:CAP]
        elif t == "Detection_Methods":
            d["detection_methods"] = [{"method": _text(_first(m, "Method"), 100), "effectiveness": _text(_first(m, "Effectiveness"), 40),
                                       "description": _text(_first(m, "Description"))} for m in _kids(c, "Detection_Method")][:CAP]
        elif t == "Observed_Examples":
            rows = []
            for o in _kids(c, "Observed_Example"):
                ref = _text(_first(o, "Reference"), 40)
                rows.append({"reference": ref, "description": _text(_first(o, "Description"), 600)})
                if CVE_RE.match(ref.upper()):
                    examples.append(ref.upper())
            d["observed_examples"] = rows[:CAP]
        elif t == "Alternate_Terms":
            d["alternate_terms"] = [{"term": _text(_first(a, "Term"), 120), "description": _text(_first(a, "Description"), 600)}
                                    for a in _kids(c, "Alternate_Term")][:CAP]
        elif t == "Functional_Areas":
            d["functional_areas"] = _texts(c, "Functional_Area", 100, CAP)
        elif t == "Affected_Resources":
            d["affected_resources"] = _texts(c, "Affected_Resource", 100, CAP)
        elif t == "Mapping_Notes":
            d["mapping_usage"] = _text(_first(c, "Usage"), 40)
    return _dump(d), list(dict.fromkeys(examples))[:500]


def capec_details(el) -> str:
    """Details JSON for an <Attack_Pattern> element."""
    d: dict[str, Any] = {}
    for c in el:
        t = _local(c.tag)
        if t == "Extended_Description":
            d["extended_description"] = _text(c, 4000)
            d["extended_description_blocks"] = _blocks(c)
        elif t == "Execution_Flow":
            d["execution_flow"] = [_step(s) for s in _kids(c, "Attack_Step")][:CAP]
        elif t == "Prerequisites":
            d["prerequisites"] = _texts(c, "Prerequisite", TEXT, CAP)
        elif t == "Skills_Required":
            d["skills_required"] = [{"level": (s.get("Level") or "")[:20], "text": _text(s)} for s in _kids(c, "Skill")][:CAP]
        elif t == "Resources_Required":
            d["resources_required"] = _texts(c, "Resource", TEXT, CAP)
        elif t == "Indicators":
            d["indicators"] = _texts(c, "Indicator", TEXT, CAP)
        elif t == "Consequences":
            d["consequences"] = [{"scopes": _texts(x, "Scope", 80), "impacts": _texts(x, "Impact", 120), "note": _text(_first(x, "Note"))}
                                 for x in _kids(c, "Consequence")][:CAP]
        elif t == "Mitigations":
            d["mitigations"] = _texts(c, "Mitigation", TEXT, CAP)
            d["mitigations_blocks"] = [_blocks(m) for m in _kids(c, "Mitigation")][:CAP]
        elif t == "Example_Instances":
            d["example_instances"] = _texts(c, "Example", TEXT, CAP)
            d["example_instances_blocks"] = [_blocks(x) for x in _kids(c, "Example")][:CAP]
        elif t == "Alternate_Terms":
            d["alternate_terms"] = [{"term": _text(_first(a, "Term"), 120), "description": _text(_first(a, "Description"), 600)}
                                    for a in _kids(c, "Alternate_Term")][:CAP]
    return _dump(d)
