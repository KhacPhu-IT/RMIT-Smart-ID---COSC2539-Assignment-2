"""Layer 2: allow-list input validation."""
import re

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z' -]{0,49}$")
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,30}$")
STUDENT_NO_RE = re.compile(r"^s[0-9]{7}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}\.txt$")
MAX_REPORT_LEN = 500
PROFILE_FIELDS = {"name"}


def valid_name(v: str) -> bool:
    return bool(v) and bool(NAME_RE.fullmatch(v))


def valid_username(v: str) -> bool:
    return bool(v) and bool(USERNAME_RE.fullmatch(v))


def valid_student_no(v: str) -> bool:
    return bool(v) and bool(STUDENT_NO_RE.fullmatch(v))


def valid_filename(v: str) -> bool:
    return bool(v) and bool(FILENAME_RE.fullmatch(v))


def valid_report(v: str) -> bool:
    return bool(v) and len(v) <= MAX_REPORT_LEN
