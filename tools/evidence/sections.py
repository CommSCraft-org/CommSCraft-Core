#!/usr/bin/env python3
"""Write docs/evidence/sections.tsv: chapter 2-3 sections (depth <= 3) of the specs in scope.

Reads the table of contents of the unversioned PDFs in Dokumentation/Open-Specifications with
pdftotext. Columns: spec, edition, section, title, page (as printed in the spec).
Run from the project root: python3 -I tools/evidence/sections.py
"""
import re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPECS = ROOT / "Dokumentation" / "Open-Specifications"
OUT = ROOT / "docs" / "evidence" / "sections.tsv"
IN_SCOPE = ["MS-OCSPROT", "MS-CONMGMT", "MS-SIPRE", "MS-SIPAE", "MS-SIPREGE", "MS-PRES",
            "MS-OCDISCWS", "MS-OCAUTHWS", "MS-DLX", "MS-ABS", "MS-CONFBAS", "MS-CONFPRO",
            "MS-CONFIM", "MS-CONFAV", "MS-AVEDGEA", "MS-TURN", "MS-ICE2", "MS-SDPEXT",
            "MS-SRTP", "MS-OCER", "MS-QoE", "MS-CONFAS", "MS-PSOM", "MS-XCCOSIP"]
LINE = re.compile(r"^\s*([23](?:\.\d+){1,2})\s+(\S.*?)\s*\.{3,}\s*(\d+)\s*$")

def toc(pdf):
    text = subprocess.run(["pdftotext", "-l", "20", "-layout", str(pdf), "-"],
                          capture_output=True, text=True, check=True).stdout
    edition = (re.search(r"v(20\d{6})", text) or [None, "?"])[1]
    rows, seen = [], set()
    for line in text.splitlines():
        m = LINE.match(line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            rows.append((m.group(1), re.sub(r"\s+", " ", m.group(2)), m.group(3)))
    return edition, rows

def main():
    out = ["spec\tedition\tsection\ttitle\tpage"]
    for spec in IN_SCOPE:
        pdf = SPECS / f"{spec}.pdf"
        if not pdf.exists():
            print(f"missing: {spec}", file=sys.stderr)
            continue
        edition, rows = toc(pdf)
        out += [f"{spec}\t{edition}\t{s}\t{t}\t{p}" for s, t, p in rows]
        print(spec, edition, len(rows), file=sys.stderr)
    OUT.write_text("\n".join(out) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
