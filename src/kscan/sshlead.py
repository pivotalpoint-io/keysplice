# SPDX-License-Identifier: Apache-2.0
"""A lead for a classical SSH port, from what the server announces about itself (the text after `remote software version` in `ssh -vv` output).

A lead is a guess from a version string, not a reading of the system, and it is not a state: the port stays `classical`. The table of releases is the data
file data/ssh-releases.json, with the source and the day it was read for each product. Nothing here opens a connection: the banner and the list of key
exchange methods the server offers are what the outside read already holds.
"""
import functools
import json
import os
import re

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "ssh-releases.json")
BASIS = "ssh banner"
# the sentence that follows every lead in the details
NOT_A_READING = "A lead from what the server announces, not a reading of the system. Vendors put changes into older version numbers; check the release notes of the system itself."


@functools.lru_cache(maxsize=1)
def table():
    with open(DATA) as fh:
        return json.load(fh)


def vtuple(text):
    return tuple(int(x) for x in str(text).split("."))


def parse_banner(text):
    """'OpenSSH_9.6p1 Ubuntu-3ubuntu13.5' -> ('openssh', '9.6'); 'OpenSSH_for_Windows_9.5' -> ('openssh', '9.5'); 'dropbear_2024.86' -> ('dropbear', '2024.86').
    A product with no version, a version that cannot be read, or another product -> (None, None). Read leniently: what follows the numbers is ignored."""
    t = (text or "").strip()
    m = re.match(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)", t, re.I)
    if m:
        return "openssh", f"{int(m.group(1))}.{int(m.group(2))}"
    m = re.match(r"dropbear_(\d+)\.(\d+)", t, re.I)
    if m:
        return "dropbear", f"{int(m.group(1))}.{int(m.group(2))}"
    return None, None


def from_release(product, role):
    for r in table()["products"][product]["releases"]:
        if r["role"] == role:
            return r["release"]
    return None


def lead_for(software, offered, pq_methods):
    """The lead for an SSH server that announced `software` and offers the key exchange methods `offered`, or None. `pq_methods` are the post-quantum method
    names. A lead needs the product and a version that can be read; the last two rows of each product also need the offered list to be known and to hold no
    post-quantum method. Never called for a `pq` port."""
    product, n = parse_banner(software)
    if not product:
        return None
    t = table()["products"][product]
    avail, dflt = from_release(product, "available"), from_release(product, "default")
    none_offered = bool(offered) and not any(m in pq_methods for m in offered)
    v = vtuple(n)
    if product == "openssh":
        if v < vtuple(avail):
            kind, words = "update", f"Lead: needs OpenSSH {avail} or newer (announces {n})"
            long = (f"The server announces OpenSSH {n}. OpenSSH has a post-quantum key exchange from {avail} and offers it by default from {dflt}.")
        elif v < vtuple(dflt):
            kind, words = "setting", f"Lead: a setting may be enough (announces OpenSSH {n})"
            long = (f"The server announces OpenSSH {n}. This release has a post-quantum key exchange that is not offered by default: "
                    "adding it to KexAlgorithms may be enough.")
        elif none_offered:
            kind, words = "list", f"Lead: its key exchange list looks set by hand (OpenSSH {n})"
            long = (f"The server announces OpenSSH {n}, which offers a post-quantum key exchange by default, and this server offers none. "
                    "Its KexAlgorithms list, or a policy of the system, leaves it out.")
        else:
            return None
    else:
        if v < vtuple(avail):
            kind, words = "update", f"Lead: needs Dropbear {avail} or newer (announces {n})"
            long = f"The server announces Dropbear {n}. Dropbear has post-quantum key exchange from {avail}."
        elif none_offered:
            kind, words = "build", f"Lead: this Dropbear build leaves it out ({n})"
            long = (f"The server announces Dropbear {n}, which can have post-quantum key exchange, and this server offers none. "
                    "Which methods are in is chosen when Dropbear is built.")
        else:
            return None
    return {"kind": kind, "words": words, "long": long, "basis": BASIS, "source": t["source"], "table_read_on": t["read_on"]}


def product_of(software):
    """The product of the table that `software` names (`openssh`, `dropbear`), with a version or without one; None for any other software."""
    t = (software or "").strip()
    for key in table()["products"]:
        if re.match(re.escape(key) + r"(?![A-Za-z])", t, re.I):
            return key
    return None


def no_lead_sentence(software):
    """The sentence of the details for a classical SSH port that has no lead, in three cases, or None.
    Software that is not in the table: it says the tool has no release table for it.
    A product of the table with no version that can be read (`dropbear`): it says so, and that there is no lead for that reason.
    A product of the table with a version: no sentence. No row applied (the offer list was not read, or the server offers a post-quantum method and still
    no session was made), and the table is not missing. No banner: no sentence."""
    t = (software or "").strip()
    if not t or parse_banner(t)[0]:
        return None
    if product_of(t):
        return f"The server announces {t}, with no version this tool can read, so it gives no lead."
    return f"The server announces {t}. This tool has no release table for it."
