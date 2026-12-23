"""Database setup for the RMIT Smart ID portal. All student data is FAKE.

Students come from the public UCI Student Performance dataset (student-mat.csv,
395 rows, Cortez & Silva 2008), the same data used in Assignment 1. The dataset has
no names or IDs, so each row gets a synthetic RMIT number s3999001..s3999395 and a
made-up Vietnamese name (ASCII, no accents).
"""
import csv
import random
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
DB_PATH = DATA / "smartid.db"
CSV_PATH = BASE / "dataset" / "student-mat.csv"
CARDS_DIR = DATA / "cards"
TEMPLATES_DIR = DATA / "templates"

FAMILY = ["Nguyen", "Tran", "Le", "Pham", "Hoang", "Huynh", "Phan", "Vu", "Vo", "Dang",
          "Bui", "Do", "Ho", "Ngo", "Duong", "Ly"]
MIDDLE = {"F": ["Thi", "Ngoc", "Thu", "Minh", "Bao", "Khanh", "Phuong", "Thanh"],
          "M": ["Van", "Duc", "Minh", "Quang", "Huu", "Gia", "Thanh", "Hoang"]}
GIVEN = {"F": ["Anh", "Chi", "Hoa", "Lan", "Linh", "Mai", "Ngan", "Nhi", "Thao", "Trang",
               "Vy", "Yen", "Ha", "My", "Tam", "Uyen"],
         "M": ["An", "Bao", "Dung", "Hai", "Hieu", "Huy", "Khoa", "Long", "Nam", "Phuc",
               "Quan", "Son", "Tuan", "Viet", "Duy", "Kiet"]}
PROGRAMS = ["BIT", "BSE", "BBus", "BComm", "BDes", "BFin"]

FIXED = {
    "s3999001": ("Tran Minh Anh", "BIT", "valid"),
    "s3999002": ("Le Hoang Bao", "BBus", "valid"),
    "s3999003": ("Pham Thu Chi", "BDes", "valid"),
    "s3999004": ("Nguyen Duc Dung", "BIT", "cancelled"),
}


def load_students(path=CSV_PATH, seed=2539):
    """Return [(student_no, name, program, status)], one per CSV row.

    A card is "cancelled" when the student has 3 past class failures (the
    dataset's `failures` column), standing in for students who withdrew.
    """
    rnd = random.Random(seed)
    used = {name for name, _, _ in FIXED.values()}
    students = []
    with open(path, newline="") as f:
        for i, row in enumerate(csv.DictReader(f), start=1):
            sno = f"s3999{i:03d}"
            if sno in FIXED:
                students.append((sno, *FIXED[sno]))
                continue
            name = None
            while name is None or name in used:
                sex = row["sex"]
                name = f"{rnd.choice(FAMILY)} {rnd.choice(MIDDLE[sex])} {rnd.choice(GIVEN[sex])}"
            used.add(name)
            status = "cancelled" if row["failures"] == "3" else "valid"
            students.append((sno, name, rnd.choice(PROGRAMS), status))
    return students


STUDENTS = load_students()

USERS = [
    ("tran_anh", "Sunflower#2024", "student", "s3999001", "BYCRTPD2FUQ3MEVINK7Z7ZFY4KVPUJ7N"),
    ("le_bao", "password123", "student", "s3999002", "PWDNSLFQJIOCPFPLO2HMNPZVRU7VYCAS"),
    ("nguyen_dung", "Graduate#2025", "student", "s3999004",
     "YFCXPWXMFSXETE2EQAEGTMTZRB5HPVWQ"),
    ("guard_01", "Gate!Saigon77", "guard", None, "DIQJSRAQQDR7KFXHKSB7UFAIWOSU7DTP"),
    ("admin", "Adm1n!SmartID#9", "admin", None, "JAGGU6XEZCTO6VSXRJNCQMGWSWLXUZYT"),
]


def init_db():
    DATA.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE students (student_no TEXT PRIMARY KEY, name TEXT,
                               program TEXT, status TEXT);
        -- password_plain is a LEGACY column used only by the vulnerable build
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE,
                            password_plain TEXT, password_hash TEXT,
                            role TEXT, student_no TEXT, totp_secret TEXT);
        CREATE TABLE reports (id INTEGER PRIMARY KEY, author TEXT, body TEXT);
        """
    )
    con.executemany("INSERT INTO students VALUES (?,?,?,?)", STUDENTS)
    for uname, pw, role, sno, totp in USERS:
        con.execute(
            "INSERT INTO users (username, password_plain, password_hash, role, student_no,"
            " totp_secret) VALUES (?,?,?,?,?,?)",
            (uname, pw, generate_password_hash(pw), role, sno, totp),
        )
    con.commit()
    con.close()

    for sno, name, *_ in STUDENTS[:2]:
        d = CARDS_DIR / sno
        d.mkdir(parents=True, exist_ok=True)
        (d / "photo.txt").write_text(f"[FAKE CARD PHOTO for {name} {sno}]\n")
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    for sno, name, program, _ in STUDENTS:
        (TEMPLATES_DIR / f"{sno}.txt").write_text(
            f"RMIT UNIVERSITY VIETNAM | {name} | {sno} | {program} (FAKE)\n")
    (DATA / "server_secrets.txt").write_text("SIGNING_KEY_BACKUP=do-not-leak (FAKE)\n")


if __name__ == "__main__":
    init_db()
    cancelled = sum(s[3] == "cancelled" for s in STUDENTS)
    print(f"Database initialised at {DB_PATH}: {len(STUDENTS)} students, {cancelled} cancelled")
