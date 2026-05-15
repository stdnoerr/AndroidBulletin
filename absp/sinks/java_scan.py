"""Minimal Java structure scanner — gives enclosing (class, method) for
any line number. Brace-counting state machine; not a full parser.

Accuracy target: AOSP-style coding standard (one method header per line,
opening `{` on same or next line, no exotic generics on method headers).
Validated against PackageInstallerSession.requestChecksums (the F1
ground-truth case) — see tests/test_java_scan.py.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


# Strip line comments and block comments. We don't preserve line numbers
# of stripped content — the scanner walks the original text, comments are
# masked to spaces so positions and depth tracking stay correct.
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\\n])*"')
_CHAR_LITERAL_RE = re.compile(r"'(?:\\.|[^'\\\n])*'")
_TEXT_BLOCK_RE = re.compile(r'"""(.*?)"""', re.DOTALL)


def _mask(text: str) -> str:
    """Replace comments/strings/char-literals with spaces of the same length
    so byte offsets and line counts stay identical, but brace counts inside
    strings/comments don't perturb the scanner."""
    def _spaces(m: re.Match) -> str:
        # Preserve newlines so line numbering survives multi-line strings/comments.
        return "".join(c if c == "\n" else " " for c in m.group(0))
    out = _TEXT_BLOCK_RE.sub(_spaces, text)
    out = _BLOCK_COMMENT_RE.sub(_spaces, out)
    out = _LINE_COMMENT_RE.sub(_spaces, out)
    out = _STRING_LITERAL_RE.sub(_spaces, out)
    out = _CHAR_LITERAL_RE.sub(_spaces, out)
    return out


# class / interface / enum declarations. Capture name and optional extends list.
_TYPE_DECL_RE = re.compile(
    r"\b(?:class|interface|enum)\s+(\w+)"
    r"(?:\s*<[^{}]*>)?"
    r"(?:\s+extends\s+([\w.<>?,\s\[\]]+?))?"
    r"(?:\s+implements\s+[\w.<>?,\s\[\]]+)?"
    r"\s*\{"
)

# Method header: <modifiers/annotations> <returntype> <name>(...) [throws ...] {
# Anchored at the `{` so we know it's a body, not a signature in an interface.
# We accept return types with generics (Optional<List<String>>) and
# multi-token return types (e.g. `final ParcelFileDescriptor`).
_METHOD_DECL_RE = re.compile(
    r"(?P<mods>(?:@\w+(?:\([^)]*\))?\s+|public\s+|private\s+|protected\s+|"
    r"static\s+|final\s+|abstract\s+|synchronized\s+|native\s+|default\s+|"
    r"strictfp\s+)*)"
    r"(?P<ret>[\w.<>?,\s\[\]]+?\s+)"  # return type; lazy so name still captures
    r"(?P<name>\w+)\s*"
    r"\((?P<params>[^;{]*?)\)"
    r"(?:\s*throws\s+[\w.,\s]+?)?"
    r"\s*\{"
)
_CTRL_KW_RE = re.compile(r"\b(?:if|else|for|while|switch|try|catch|finally|do|synchronized|return)\b")


@dataclass
class Frame:
    kind: str               # "class" | "interface" | "enum" | "method"
    name: str
    extends: str | None     # only for class/interface
    open_depth: int         # depth at which this frame opens (so depth==open_depth+1 means we're inside)
    open_line: int          # 1-based line of the `{`
    params: str | None = None  # only for method


@dataclass
class LineContext:
    class_stack: list[Frame] = field(default_factory=list)
    method: Frame | None = None

    def enclosing_class_name(self) -> str | None:
        for f in reversed(self.class_stack):
            if f.kind in ("class", "interface", "enum"):
                return f.name
        return None

    def extends_chain(self) -> list[str]:
        """Return the `extends` clauses of all enclosing class frames (outermost first)."""
        return [f.extends for f in self.class_stack if f.extends]

    def is_in_binder_stub(self) -> bool:
        """True if any enclosing class extends `*.Stub` (typical AIDL pattern)."""
        for ext in self.extends_chain():
            # `extends` text may be `MyService.Stub` or just `Stub`
            tail = ext.strip().split(".")[-1].split("<")[0].strip()
            if tail == "Stub":
                return True
        return False


def scan(text: str) -> dict[int, LineContext]:
    """Walk the masked source, push/pop frames on { / }, and snapshot the
    context at every line. Returns line-number → LineContext for every line
    that has content."""
    masked = _mask(text)
    lines = masked.splitlines()
    # Precompute per-line context as we go; we attach a snapshot copy on
    # every line so callers can look up the enclosing scope for a given
    # sink line directly.
    contexts: dict[int, LineContext] = {}

    # Sliding state.
    stack: list[Frame] = []        # all open frames (class + method, mixed)
    depth = 0                      # current brace depth
    # We need to detect `{` events at exact char positions to know which
    # declaration they correspond to. Scan char-by-char.
    pos = 0
    line_no = 1
    line_start = 0

    def snapshot_for(line: int) -> LineContext:
        ctx = LineContext()
        for f in stack:
            if f.kind == "method":
                ctx.method = f
            else:
                ctx.class_stack.append(f)
        return ctx

    while pos < len(masked):
        ch = masked[pos]
        if ch == "\n":
            contexts[line_no] = snapshot_for(line_no)
            line_no += 1
            line_start = pos + 1
            pos += 1
            continue
        if ch == "{":
            # Look back from line_start to pos for a declaration ending at `{`.
            window = masked[max(0, line_start - 4000): pos + 1]
            # The cheapest heuristic: try class then method regex, anchored at end.
            decl_line = _find_decl_for_brace(masked, line_start, pos)
            frame = _classify_decl(decl_line, depth, line_no)
            if frame is not None:
                stack.append(frame)
            depth += 1
            pos += 1
            continue
        if ch == "}":
            depth -= 1
            # Pop any frame whose open_depth == new depth.
            while stack and stack[-1].open_depth >= depth:
                stack.pop()
            pos += 1
            continue
        pos += 1

    if line_no not in contexts:
        contexts[line_no] = snapshot_for(line_no)
    return contexts


def _find_decl_for_brace(masked: str, line_start: int, brace_pos: int) -> str:
    """Return the declaration text ending at brace_pos. We walk backward
    over balanced ()/<>/[] to find the start of the statement (preceded by
    `;`, `}`, or BOF), then return that span."""
    end = brace_pos
    start = brace_pos
    # Walk back until we hit a delimiter that ends the previous statement.
    paren = 0
    angle = 0
    sq = 0
    while start > 0:
        c = masked[start - 1]
        if c == ")":
            paren += 1
        elif c == "(":
            paren -= 1
        elif c == "]":
            sq += 1
        elif c == "[":
            sq -= 1
        elif c == ">" and paren == 0:
            angle += 1
        elif c == "<" and paren == 0 and angle > 0:
            angle -= 1
        elif paren == 0 and sq == 0 and angle == 0:
            # Stop at the end of the previous statement OR the enclosing
            # block's opening brace — anything past those is a separate
            # declaration we already classified on its own pass.
            if c in ";}{":
                break
        start -= 1
    return masked[start:end + 1]


def _classify_decl(decl: str, depth: int, open_line: int) -> Frame | None:
    """Decide whether the declaration introducing a `{` is class/interface/
    method/anonymous-block. Returns a Frame or None if uninteresting."""
    if not decl:
        return None
    decl_clean = " ".join(decl.split())  # collapse whitespace
    m = _TYPE_DECL_RE.search(decl_clean)
    if m:
        kw_index = decl_clean.rfind("class ", 0, m.end())
        if kw_index < 0:
            kw_index = max(decl_clean.rfind("interface ", 0, m.end()),
                           decl_clean.rfind("enum ", 0, m.end()))
        kind = (
            "class" if "class " in decl_clean[:m.end()] else
            "interface" if "interface " in decl_clean[:m.end()] else "enum"
        )
        # For enum we record the chain but enum frames usually don't extend.
        return Frame(kind=kind,
                     name=m.group(1),
                     extends=(m.group(2) or "").strip() or None,
                     open_depth=depth,
                     open_line=open_line)
    # Skip control-flow blocks (if/for/while/...): they have keywords adjacent
    # to `(`.
    if _CTRL_KW_RE.search(decl_clean):
        # Could still be a method named `synchronizedSomething` — bail only
        # if the keyword is followed by `(` directly.
        if re.search(r"\b(?:if|for|while|switch|try|catch|finally|do|synchronized|return)\s*[\({]", decl_clean):
            return None
    m = _METHOD_DECL_RE.search(decl_clean)
    if m:
        # Reject if the captured "return type" actually looks like a control
        # flow keyword spillover; methods always have a non-empty return type.
        ret = m.group("ret").strip()
        if not ret or ret in ("new", "return", "throw"):
            return None
        return Frame(kind="method",
                     name=m.group("name"),
                     extends=None,
                     open_depth=depth,
                     open_line=open_line,
                     params=m.group("params").strip())
    # Anonymous block or static initializer — push a non-named frame so
    # depth bookkeeping stays correct, but don't promote method/class names.
    return Frame(kind="block",
                 name="<block>",
                 extends=None,
                 open_depth=depth,
                 open_line=open_line)


def context_for_line(text: str, line_no: int) -> LineContext | None:
    """Convenience: scan whole file, return the LineContext at line_no."""
    cmap = scan(text)
    return cmap.get(line_no)
