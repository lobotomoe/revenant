# SPDX-License-Identifier: Apache-2.0
"""Validate signed PDFs with EKENG's public signature checker.

Run by the nightly ``ekeng-live`` workflow over PDFs that each client signed
against the live EKENG appliance. The checker at
https://www.ekeng.am/en/sec_sub/sign_check says "VALID SIGNATURE" for every
Revenant version ever released, including those whose ByteRange covered the
``<`` of ``/Contents``, so its page verdict is not used. The verdict comes from
the EU DSS report it embeds as a PDF: that report flags the ByteRange bug as
FORMAT_FAILURE.

Two findings in that report are expected and are not Revenant's to fix: the
"Staff of Government of RA" root is on no EU trusted list
(CERTIFICATE_CHAIN_GENERAL_FAILURE), and the CA's only CRL expired in 2013.
Any other sub-indication fails the check, so a change on either side surfaces.

Requires ``pdftotext`` (poppler-utils) on PATH.

Usage:
    python scripts/ekeng_sign_check.py REPORT_DIR PDF...
"""

from __future__ import annotations

import base64
import http.cookiejar
import re
import secrets
import subprocess
import sys
import urllib.request
from pathlib import Path

PAGE_URL = "https://www.ekeng.am/en/sec_sub/sign_check"
SUBMIT_URL = "https://www.ekeng.am/en/sign_check"
USER_AGENT = "Mozilla/5.0 (revenant nightly signature check)"
REQUEST_TIMEOUT_S = 90
PDFTOTEXT_TIMEOUT_S = 30

EXPECTED_SUB_INDICATIONS = frozenset({"CERTIFICATE_CHAIN_GENERAL_FAILURE"})
FORBIDDEN_FINDINGS = (
    "The /ByteRange dictionary is not consistent!",
    "The reference data object is not intact!",
)

_TOKEN = re.compile(rb'name="_token" value="([^"]+)"')
_REPORT = re.compile(rb"data:application/pdf;base64,([A-Za-z0-9+/=]+)")
_INDICATION = re.compile(r"Indication:\s+(\S+)(?:\s+-\s+(\S+))?")
_SCOPE = re.compile(r"Signature scope:\s+(.+)")
_SIGNATURE_COUNT = re.compile(r"Signatures status:\s+(\d+) valid signatures, out of (\d+)")


class CheckError(Exception):
    """The checker could not be driven or returned something unexpected."""


def _multipart(fields: dict[str, str], file_name: str, file_bytes: bytes) -> tuple[bytes, str]:
    boundary = secrets.token_hex(16)
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{file_name}"\r\n'
        "Content-Type: application/pdf\r\n\r\n".encode()
    )
    parts.append(file_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def fetch_report(pdf: bytes) -> bytes:
    """Submit one PDF and return the DSS report PDF the checker produced."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", USER_AGENT)]

    with opener.open(PAGE_URL, timeout=REQUEST_TIMEOUT_S) as response:
        page = response.read()
    token = _TOKEN.search(page)
    if token is None:
        raise CheckError("no CSRF _token on the checker page; the form has changed")

    body, content_type = _multipart({"_token": token.group(1).decode()}, "signed.pdf", pdf)
    request = urllib.request.Request(
        SUBMIT_URL,
        data=body,
        headers={"Content-Type": content_type, "Referer": PAGE_URL},
        method="POST",
    )
    # The POST answers 302 back to the page, which urllib follows with a GET in
    # the same session; the result is flashed into that page.
    with opener.open(request, timeout=REQUEST_TIMEOUT_S) as response:
        result = response.read()
    report = _REPORT.search(result)
    if report is None:
        raise CheckError(
            "no report PDF in the result page: the checker has changed "
            "(a captcha, a new form, or a rejected upload)"
        )
    return base64.b64decode(report.group(1))


def report_text(report_pdf: Path) -> str:
    result = subprocess.run(
        ["pdftotext", "-layout", str(report_pdf), "-"],
        capture_output=True,
        text=True,
        timeout=PDFTOTEXT_TIMEOUT_S,
        check=True,
    )
    return result.stdout


def judge(text: str) -> list[str]:
    """Return the problems in one DSS report; empty means it passed."""
    problems: list[str] = []
    indication = _INDICATION.search(text)
    if indication is None:
        return ["no Indication line in the report"]
    main, sub = indication.group(1), indication.group(2)
    if main != "TOTAL_PASSED" or (sub is not None and sub not in EXPECTED_SUB_INDICATIONS):
        problems.append(f"indication {main} - {sub}")
    problems.extend(f"report says: {finding}" for finding in FORBIDDEN_FINDINGS if finding in text)
    scope = _SCOPE.search(text)
    if scope is None or "(FULL)" not in scope.group(1):
        problems.append(
            f"signature scope is {scope.group(1).strip() if scope else 'missing'}, not FULL"
        )
    count = _SIGNATURE_COUNT.search(text)
    if count is None or count.group(2) != "1":
        problems.append("report does not describe exactly one signature")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    report_dir = Path(argv[1])
    report_dir.mkdir(parents=True, exist_ok=True)
    failed = False
    for name in argv[2:]:
        path = Path(name)
        report_pdf = report_dir / f"{path.stem}.report.pdf"
        report_pdf.write_bytes(fetch_report(path.read_bytes()))
        text = report_text(report_pdf)
        (report_dir / f"{path.stem}.report.txt").write_text(text, encoding="utf-8")
        problems = judge(text)
        if problems:
            failed = True
            print(f"FAIL {name}")
            for problem in problems:
                print(f"  - {problem}")
        else:
            print(f"OK   {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
