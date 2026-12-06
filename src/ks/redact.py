# SPDX-License-Identifier: Apache-2.0
"""Secret redaction. Everything that goes to the model or into the record passes through here.

A registered secret is replaced in its plain, base64 and URL-encoded forms (and a few cheap relatives: JSON-escaped, hex,
base64 at the three byte alignments, so the secret is caught inside a longer base64 string such as an HTTP Basic header).
Every private-key block is replaced whether or not its key was registered. This is a net, not a proof: a secret the agent
re-encodes in some other way before printing it is not caught. The README says so.
"""
import base64
import json
import re
import urllib.parse

WINDOW = 24   # a run of this many characters of a registered key body, however the text around it is wrapped, is a leak
MIN_LEN = 4  # shorter values would shred ordinary output; they are refused (the tool says so in the record)

KEY_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
KEY_OPEN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}.*\Z", re.S)  # a block cut short (output truncated by the command); a header alone is not a secret
# `openssl ... -text` prints the private numbers of a key as indented hex lines
KEY_TEXT = re.compile(r"^(\s*(?:privateExponent|prime1|prime2|exponent1|exponent2|coefficient|priv|prime|private-key)\s*:?)[ \t]*\n(?:[ \t]+[0-9a-fA-F:]{2,}[ \t]*\n?)+", re.M)
SSH_ID = re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")  # covered by KEY_BLOCK; listed for the leak scan


def _strip(t):
    return re.sub(r"[\s:]+", "", t)


def _b64_variants(raw: bytes):
    """The base64 text of raw as it appears inside a longer base64 string, for the three byte alignments."""
    out = set()
    for k in (0, 1, 2):
        enc = base64.b64encode(b"\x00" * k + raw).decode()
        n = k + len(raw)
        skip = {0: 0, 1: 2, 2: 3}[k]  # leading characters that also depend on the k filler bytes
        body = enc.rstrip("=")
        r = n % 3
        if r == 1:
            body = body[:-2]   # the last two characters depend on the byte that follows
        elif r == 2:
            body = body[:-1]
        body = body[skip:]
        if len(body) >= 6:
            out.add(body)
            out.add(body.replace("+", "-").replace("/", "_"))
    return out


def _forms(value: str):
    raw = value.encode("utf-8")
    forms = {value}
    forms |= _b64_variants(raw)
    for safe in ("", "/", "!'()*"):
        q = urllib.parse.quote(value, safe=safe)
        forms.add(q)
        forms.add(re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), q))
    forms.add(urllib.parse.quote_plus(value))
    forms.add(json.dumps(value)[1:-1])
    forms.add(raw.hex())
    forms.add(raw.hex().upper())
    return {f for f in forms if len(f) >= MIN_LEN}


class Redactor:
    def __init__(self):
        self._forms = {}      # form -> label
        self._runs = {}       # WINDOW-character run of a key body (any text form of the key) -> label
        self._public = set()  # runs that also occur in public material (the certificate, the public key): never redacted
        self._eff = None
        self.refused = []     # labels of values too short to register
        self.labels = set()

    def add(self, value, label):
        if value is None or value == "":
            return
        if len(value) < MIN_LEN:
            self.refused.append(label)
            return
        self.labels.add(label)
        for f in _forms(value):
            self._forms.setdefault(f, label)

    def add_key(self, pem_text, label):
        """Register a private key file: every block, its body, each body line, and the file as a whole."""
        self.labels.add(label)
        self.add(pem_text.strip(), label)
        for blk in KEY_BLOCK.findall(pem_text):
            lines = [l.strip() for l in blk.strip().splitlines()]
            body = [l for l in lines if l and not l.startswith("-----")]
            self.add_body("".join(body), label)
            self.add("".join(body), label)
            self.add("\n".join(body), label)
            for l in body:
                if len(l) >= 16:
                    self.add(l, label)

    # ---- the key in its other standard encodings, found whatever the line width or spacing
    def add_body(self, text, label):
        """Register the WINDOW-character runs of a text form of a private key (a base64 body, a hex dump of the binary form)."""
        t = _strip(text)
        if len(t) < WINDOW:
            return
        variants = {t}
        if re.fullmatch(r"[0-9a-fA-F]+", t):
            variants |= {t.lower(), t.upper()}
        elif "+" in t or "/" in t:
            variants.add(t.replace("+", "-").replace("/", "_"))
        for v in variants:
            for i in range(len(v) - WINDOW + 1):
                self._runs.setdefault(v[i:i + WINDOW], label)
        self._eff = None
        self.labels.add(label)

    def add_der(self, der: bytes, label):
        """The binary form of a key: as hex (either case) and as base64, whole and as runs."""
        hx, b64 = der.hex(), base64.b64encode(der).decode()
        for v in (hx, hx.upper(), b64):
            self.add(v, label)
            self.add_body(v, label)

    def add_public(self, material, label="public"):
        """Public material (a certificate, a public key; text or binary): runs that also occur in it are not treated as key material,
        so that printing the certificate or comparing moduli still works."""
        for t in ((material.hex(), base64.b64encode(material).decode()) if isinstance(material, bytes) else (material,)):
            t = _strip(t)
            variants = {t, t.lower(), t.upper()} if re.fullmatch(r"[0-9a-fA-F]+", t) else {t}
            for v in variants:
                for i in range(len(v) - WINDOW + 1):
                    self._public.add(v[i:i + WINDOW])
        self._eff = None

    def _effective(self):
        if self._eff is None:
            self._eff = {g: l for g, l in self._runs.items() if g not in self._public}
        return self._eff

    def _scan_runs(self, text, replace=True):
        """Remove all whitespace (and the colons of `openssl -text` dumps) and look for any registered run; replace the span of the original text
        that holds each hit (with whatever was between its characters). Returns the text, or True/False when replace is off."""
        runs = self._effective()
        if not runs or len(text) < WINDOW:
            return text if replace else False
        keep = [i for i, ch in enumerate(text) if not (ch.isspace() or ch == ":")]
        st = "".join(text[i] for i in keep)
        n, i, hits = len(st), 0, []
        while i <= n - WINDOW:
            if st[i:i + WINDOW] in runs:
                end, k = i + WINDOW, i + 1
                while k <= n - WINDOW and st[k:k + WINDOW] in runs:
                    end, k = k + WINDOW, k + 1
                hits.append((i, end))
                i = end
            else:
                i += 1
        if not replace:
            return bool(hits)
        if not hits:
            return text
        out, pos = [], 0
        for a, b in hits:
            out.append(text[pos:keep[a]])
            out.append("[REDACTED:private-key]")
            pos = keep[b - 1] + 1
        out.append(text[pos:])
        return "".join(out)

    def redact(self, text: str) -> str:
        if not text:
            return text
        text = KEY_BLOCK.sub("[REDACTED:private-key]", text)
        text = KEY_OPEN.sub("[REDACTED:private-key]", text)
        text = KEY_TEXT.sub(lambda m: m.group(1) + " [REDACTED:private-key]\n", text)
        for f in sorted(self._forms, key=len, reverse=True):
            if f in text:
                text = text.replace(f, f"[REDACTED:{self._forms[f]}]")
        return self._scan_runs(text)

    def leaks(self, text: str):
        """Labels of any registered secret (or a private key marker) still present in text. Used as a last gate before a request is sent."""
        found = set()
        if KEY_BLOCK.search(text) or KEY_OPEN.search(text):
            found.add("private-key")
        for f, lab in self._forms.items():
            if f in text:
                found.add(lab)
        if self._scan_runs(text, replace=False):
            found.add("private-key")
        return sorted(found)
