# SPDX-License-Identifier: Apache-2.0
"""The read-only gate. A command runs on a system only if it fits a shape in readonly.txt. The model does not decide that; this file does.

The command is read the way a shell reads it, but only far enough to be sure of what the shell will do with it: words, single and double quotes,
and `|` between stages. Everything else that a shell treats as more than a word (; & < > ( ) { } ` \\ ! $ #, new lines) is refused, with two
exceptions at the end of a stage: 2>/dev/null and 2>&1. Every stage must fit one shape. See readonly.txt for how a shape reads.

A list is a net, not a wall: the README says to give the tool a login that has no right to write.
"""
import os
import re

MAX_COMMAND = 600
MAX_STAGES = 4
KIND_RE = {
    "PATH": re.compile(r"[A-Za-z0-9_./~@+:*?%][A-Za-z0-9_./~@+:=,*?%-]*"),
    "WORD": re.compile(r"[A-Za-z0-9_./@+:][A-Za-z0-9_./@+:=,-]*"),
    "NAME": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*"),
    "NUM": re.compile(r"\+?\d{1,9}"),
}
KINDS = ("PATH", "WORD", "NAME", "NUM", "TEXT", "PATTERN", "PROGRAM")
BUNDLE_RE = re.compile(r"-\[([A-Za-z0-9]+)\]")
PREFIX_RE = re.compile(r"(-{1,2}[A-Za-z0-9_:.-]*[=:])(PATH|WORD|NAME|NUM|TEXT|PATTERN)")
FORBIDDEN_UNQUOTED = set(";&<>(){}`\\!$#")
ALLOWED_REDIRECTS = ("2>/dev/null", "2>&1")


PROGRAM_DIRS = ("/usr/", "/bin/", "/sbin/", "/opt/")


def program_path_ok(w):
    """A program may be named by its path only under the usual program folders, with no .. and no //."""
    return bool(re.fullmatch(r"/[A-Za-z0-9_./+-]+", w)) and w.startswith(PROGRAM_DIRS) and ".." not in w.split("/") and "//" not in w


class ShapeError(Exception):
    pass


class Refused(Exception):
    pass


# ------------------------------------------------------------------------------------------------ reading a command
def split_command(command):
    """-> list of stages, each a list of words (quotes removed). Raises Refused(sentence)."""
    if not isinstance(command, str) or not command.strip():
        raise Refused("the command is empty")
    if len(command) > MAX_COMMAND:
        raise Refused(f"the command is longer than {MAX_COMMAND} characters")
    stages, words, cur, have, i, n = [], [], [], False, 0, len(command)

    def end_word():
        nonlocal cur, have
        if have:
            words.append("".join(cur))
        cur, have = [], False

    while i < n:
        ch = command[i]
        if ch in "\r\n\0" or (ord(ch) < 32 and ch != "\t"):
            raise Refused("it contains a new line or a control character")
        if ch in " \t":
            end_word()
            i += 1
            continue
        if ch == "|":
            end_word()
            if i + 1 < n and command[i + 1] == "|":
                raise Refused("it contains ||, which is not allowed (only a single | between stages)")
            if not words:
                raise Refused("a stage between | is empty")
            stages.append(words)
            words = []
            i += 1
            continue
        if ch == "2" and not have and any(command.startswith(r, i) for r in ALLOWED_REDIRECTS):
            r = next(r for r in ALLOWED_REDIRECTS if command.startswith(r, i))
            j = i + len(r)
            if j == n or command[j] in " \t|":
                i = j
                continue
        if ch == "'":
            j = command.find("'", i + 1)
            if j < 0:
                raise Refused("a single quote is not closed")
            cur.append(command[i + 1:j])
            have = True
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            buf = []
            while j < n and command[j] != '"':
                c = command[j]
                if c in "$`\\!":
                    raise Refused(f"it contains {c!r} inside double quotes; put the text in single quotes")
                buf.append(c)
                j += 1
            if j >= n:
                raise Refused("a double quote is not closed")
            cur.append("".join(buf))
            have = True
            i = j + 1
            continue
        if ch in FORBIDDEN_UNQUOTED:
            raise Refused(f"it contains {ch!r}, which can start another command or write a file; no command on the read-only list may contain it")
        cur.append(ch)
        have = True
        i += 1
    end_word()
    if not words:
        raise Refused("a stage after | is empty")
    stages.append(words)
    if len(stages) > MAX_STAGES:
        raise Refused(f"it has more than {MAX_STAGES} stages")
    return stages


# ------------------------------------------------------------------------------------------------ shapes
class Atom:
    """One position in a shape: alternatives, and whether it repeats (one or more)."""

    def __init__(self, alts, plus=False):
        self.alts, self.plus = alts, plus      # alt: ("lit", s) | ("bundle", set) | ("numflag",) | ("prefix", prefix, kind) | ("kind", kind)

    def only_kinds(self):
        return all(a[0] == "kind" for a in self.alts)


class Opt:
    def __init__(self, elems):
        self.elems = elems


class OptSet:
    def __init__(self, options):
        self.options = options                 # [(Atom, value Atom or None)]


def parse_alt(a, where):
    m = BUNDLE_RE.fullmatch(a)
    if m:
        return ("bundle", set(m.group(1)))
    if a == "-NUM":
        return ("numflag",)
    if a in KINDS:
        return ("kind", a)
    m = PREFIX_RE.fullmatch(a)
    if m:
        return ("prefix", m.group(1), m.group(2))
    if re.search(r"[\[\]]", a) or re.search(r"PATH|WORD|NAME|NUM|TEXT|PATTERN|PROGRAM", a):
        raise ShapeError(f"{where}: cannot read {a!r}")
    return ("lit", a)


def parse_atom(tok, where):
    plus = tok.endswith("...")
    if plus:
        tok = tok[:-3]
    if not tok:
        raise ShapeError(f"{where}: a lone ...")
    return Atom([parse_alt(a, where) for a in tok.split("|")], plus)


def parse_seq(tokens, i, where, closing=False):
    elems = []
    while i < len(tokens):
        t = tokens[i]
        if t == "[":
            inner, i, repeat = parse_seq(tokens, i + 1, where, closing=True)
            if repeat:
                options = []
                for e in inner:
                    if not isinstance(e, Atom):
                        raise ShapeError(f"{where}: a set of options may hold only options")
                    if e.only_kinds() and options and options[-1][1] is None:
                        options[-1] = (options[-1][0], e)
                    else:
                        options.append((e, None))
                elems.append(OptSet(options))
            else:
                elems.append(Opt(inner))
            continue
        if t in ("]", "]..."):
            if not closing:
                raise ShapeError(f"{where}: ] without [")
            return elems, i + 1, t == "]..."
        elems.append(parse_atom(t, where))
        i += 1
    if closing:
        raise ShapeError(f"{where}: [ is not closed")
    return elems, i, False


class Gate:
    def __init__(self, text, source="readonly.txt"):
        self.text, self.source = text, source
        self.deny = set()
        self.shapes = []        # (line text, elements)
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
            if not line:
                continue
            where = f"{source} line {n}"
            if line.startswith("deny "):
                self.deny |= set(line.split()[1:])
                continue
            elems, _i, _r = parse_seq(line.split(), 0, where)
            if not elems or not isinstance(elems[0], Atom):
                raise ShapeError(f"{where}: a shape starts with a program name")
            self.shapes.append((line, elems))

    @classmethod
    def from_file(cls, path):
        with open(path) as fh:
            return cls(fh.read(), source=os.path.basename(path))

    # ---- matching one word against one alternative
    def _kind_ok(self, kind, w, first=False):
        if kind in KIND_RE:
            return bool(KIND_RE[kind].fullmatch(w)) and not (kind in ("PATH", "WORD") and w.startswith(("-", "=")))
        if kind == "TEXT":
            return 0 < len(w) <= 400 and not w.startswith("-")
        if kind == "PATTERN":
            return 0 < len(w) <= 400
        if kind == "PROGRAM":
            base = w.rsplit("/", 1)[-1]
            return bool(re.fullmatch(r"[A-Za-z0-9_.+-]+", base)) and (w == base or program_path_ok(w)) and base not in self.deny
        return False

    def _alt_ok(self, alt, w, first):
        kind = alt[0]
        if kind == "lit":
            return w == alt[1] or (first and program_path_ok(w) and w.rsplit("/", 1)[-1] == alt[1])
        if kind == "bundle":
            return bool(re.fullmatch(r"-[A-Za-z0-9]+", w)) and set(w[1:]) <= alt[1]
        if kind == "numflag":
            return bool(re.fullmatch(r"-\d{1,6}", w))
        if kind == "prefix":
            return w.startswith(alt[1]) and self._kind_ok(alt[2], w[len(alt[1]):])
        if kind == "kind":
            return self._kind_ok(alt[1], w, first)
        return False

    def _atom_ok(self, atom, w, first=False):
        return any(self._alt_ok(a, w, first) for a in atom.alts)

    # ---- matching a stage
    def _match(self, elems, ei, words, j, first):
        if ei == len(elems):
            return j == len(words)
        e = elems[ei]
        if isinstance(e, Atom):
            if not e.plus:
                return j < len(words) and self._atom_ok(e, words[j], first and ei == 0) and self._match(elems, ei + 1, words, j + 1, first)
            k = j
            while k < len(words) and self._atom_ok(e, words[k], first and ei == 0):
                k += 1
            for m in range(k, j, -1):
                if self._match(elems, ei + 1, words, m, first):
                    return True
            return False
        if isinstance(e, Opt):
            # taken, then skipped
            return self._match(e.elems + elems[ei + 1:], 0, words, j, False) or self._match(elems, ei + 1, words, j, first)
        if isinstance(e, OptSet):
            while j < len(words):
                took = False
                for atom, val in e.options:
                    if self._atom_ok(atom, words[j]):
                        if val is None:
                            j, took = j + 1, True
                        elif j + 1 < len(words) and self._atom_ok(val, words[j + 1]):
                            j, took = j + 2, True
                        else:
                            continue
                        break
                if not took:
                    break
            return self._match(elems, ei + 1, words, j, first)
        return False

    def shapes_for(self, program):
        base = program.rsplit("/", 1)[-1]
        out = []
        for line, elems in self.shapes:
            head = elems[0]
            if any(a[0] == "lit" and a[1] == base for a in head.alts):
                out.append(line)
        return out

    def check_stage(self, words):
        """(ok, reason). reason is a sentence for the agent and the engineer."""
        prog = words[0]
        for line, elems in self.shapes:
            if self._match(elems, 0, words, 0, True):
                return True, None
        base = prog.rsplit("/", 1)[-1]
        if base in self.deny:
            return False, f"{base} is on the deny line of the read-only list"
        have = self.shapes_for(prog)
        if have:
            return False, f"{base} is on the read-only list only in these forms: " + "  |  ".join(have)
        return False, f"{base} is not a program the read-only list holds"

    def check(self, command):
        """-> (ok, reason). Never raises."""
        try:
            stages = split_command(command)
        except Refused as e:
            return False, str(e)
        for words in stages:
            ok, why = self.check_stage(words)
            if not ok:
                return False, why
        return True, None

    def listing(self):
        """The shapes as the agent is shown them: the file without the comments."""
        return "\n".join(l for l, _ in self.shapes) + ("\ndeny " + " ".join(sorted(self.deny)) if self.deny else "")
