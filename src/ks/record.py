# SPDX-License-Identifier: Apache-2.0
"""The record of a session, written under /var/ks/out/record/<session id>/ as it happens (one line per event, flushed at once).

Every string that goes in passes through the redactor first: the record never holds a registered secret or a private key.
The wrapper copies /var/ks/out back into the engineer's job folder when the container stops.
"""
import hashlib
import json
import os
import time

OUT = "/var/ks/out"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class Record:
    def __init__(self, kind, redactor, out=OUT):
        self.redactor = redactor
        self.id = time.strftime("%Y%m%d-%H%M%S") + "-" + kind
        self.dir = os.path.join(out, "record", self.id)
        os.makedirs(self.dir, exist_ok=True)
        self.out = out
        self.seq = 0
        self._ev = open(os.path.join(self.dir, "events.jsonl"), "a")
        self._tr = open(os.path.join(self.dir, "transcript.jsonl"), "a")

    def clean(self, obj):
        if isinstance(obj, str):
            return self.redactor.redact(obj)
        if isinstance(obj, list):
            return [self.clean(i) for i in obj]
        if isinstance(obj, dict):
            return {k: self.clean(v) for k, v in obj.items()}
        return obj

    def event(self, kind, **data):
        self.seq += 1
        row = {"seq": self.seq, "time": now(), "kind": kind, **self.clean(data)}
        self._ev.write(json.dumps(row, default=str) + "\n")
        self._ev.flush()
        return row

    def transcript(self, role, content):
        """What was sent to the model (role user, after redaction) or came back (role assistant)."""
        self._tr.write(json.dumps({"time": now(), "role": role, "content": self.clean(content)}, default=str) + "\n")
        self._tr.flush()

    def write_json(self, name, obj):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            json.dump(self.clean(obj), fh, indent=1, default=str)

    def write_text(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(self.redactor.redact(text))

    def close(self):
        self._ev.close()
        self._tr.close()


def short(fp):
    return fp[:12] if fp else "-"
