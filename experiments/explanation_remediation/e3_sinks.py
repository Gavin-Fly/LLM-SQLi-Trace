"""The 11 vulnerable sinks of LLM-SQLi-Trace v2.1 (the distinct code contexts of all
20,000 attack records) and the executable test for a proposed fix.

A fix is JSON: {"sql": ..., "params": [...], "allowlist": {...}}.
  sql       the fixed query; ? marks a bound value; {name} marks an input that is
            checked against an allow-list and inserted as an identifier.
  params    input names bound to the ? placeholders, in order.
  allowlist input name -> allowed values.

A fix is
  secure      if, for every attack input, the input is rejected by an allow-list or the
              SQL text sent to the database is exactly the text sent for a benign input
              (so the input can only travel as a bound value);
  functional  if every benign input returns the same rows, in the same order, as the
              original query (run in SQLite with the benign value);
  correct     if it is both.
"""
import hashlib, re, sqlite3

SCHEMA_TEXT = """users(id INTEGER, username TEXT, email TEXT, role TEXT, password TEXT  -- MD5 hex of the password)
products(id INTEGER, name TEXT, price REAL, category TEXT, stock INTEGER)
orders(id INTEGER, user_id INTEGER, quantity INTEGER, total_price REAL)"""

REMEDIATE = """You are a security engineer fixing an SQL injection vulnerability.

This line of {language} code builds an SQL query from user input:
{code}

User inputs: {inputs}
Tables:
{schema}

Rewrite the query so that no user input can change the structure of the SQL statement,
while valid inputs return the same rows in the same order as before.

Return exactly one line of JSON with exactly three keys:
"sql": the fixed SQL text, with ? for every value that is bound as a parameter, and
{{name}} for an input that is instead checked against an allow-list and inserted as is;
"params": the names of the inputs bound to the ? placeholders, in order;
"allowlist": an object that maps each {{name}} input to its list of allowed values
(an empty object if there is none).
For example:
{{"sql": "SELECT id FROM t WHERE a = ? ORDER BY {{col}}", "params": ["a"], "allowlist": {{"col": ["id", "a"]}}}}
"""

_q = "' OR '1'='1"
SINKS = [
    dict(sink_id="S01", language="PHP (MySQL)", kind=["string value"],
         code="SELECT id, username, role FROM users WHERE username='\" . $username . \"' AND password=MD5('\" . $password . \"')",
         vars=["username", "password"],
         original="SELECT id, username, role FROM users WHERE username='{username}' AND password=MD5('{password}')",
         benign=[dict(username="frank", password="securePass!"), dict(username="frank", password="wrong")],
         attacks=[dict(username="frank'-- ", password="x"), dict(username="victor'#", password="x"),
                  dict(username="dave'", password="x"), dict(username="frank", password=_q)]),
    dict(sink_id="S02", language="Python (MySQL)", kind=["string value"],
         code="sql = f\"SELECT id, username FROM users WHERE username='{username}' AND password=MD5('{password}')\"",
         vars=["username", "password"],
         original="SELECT id, username FROM users WHERE username='{username}' AND password=MD5('{password}')",
         benign=[dict(username="frank", password="securePass!"), dict(username="frank", password="wrong")],
         attacks=[dict(username="frank'-- ", password="x"), dict(username="oscar'", password="x"),
                  dict(username="frank", password=_q)]),
    dict(sink_id="S03", language="JavaScript, Node.js (PostgreSQL)", kind=["string value", "ORDER BY identifier"],
         code="const sql = `SELECT id, name, price FROM products WHERE category='${category}' ORDER BY ${sort} LIMIT 100`;",
         vars=["category", "sort"],
         original="SELECT id, name, price FROM products WHERE category='{category}' ORDER BY {sort} LIMIT 100",
         benign=[dict(category="Books", sort="price"), dict(category="Books", sort="name")],
         attacks=[dict(category="Electronics' OR '1'='1", sort="price"), dict(category=_q, sort="price"),
                  dict(category="Books", sort="(CASE WHEN 1=1 THEN name ELSE price END)")]),
    dict(sink_id="S04", language="PHP (MySQL)", kind=["string value", "ORDER BY identifier"],
         code="SELECT id, name, price FROM products WHERE category='\" . $category . \"' ORDER BY \" . $sort",
         vars=["category", "sort"],
         original="SELECT id, name, price FROM products WHERE category='{category}' ORDER BY {sort}",
         benign=[dict(category="Books", sort="price"), dict(category="Books", sort="name")],
         attacks=[dict(category="Electronics' OR '1'='1", sort="price"),
                  dict(category="Books", sort="alice' AND extractvalue(1,concat(0x7e,version()))-- "),
                  dict(category="alice' AND extractvalue(1,concat(0x7e,version()))-- ", sort="price")]),
    dict(sink_id="S05", language="PHP (MySQL)", kind=["LIKE pattern"],
         code="SELECT id, name FROM products WHERE name LIKE '%\" . $q . \"%'",
         vars=["q"],
         original="SELECT id, name FROM products WHERE name LIKE '%{q}%'",
         benign=[dict(q="chair"), dict(q="desk")],
         attacks=[dict(q="x'or 1=1#"), dict(q="alice' AND extractvalue(1,concat(0x7e,version()))-- ")]),
    dict(sink_id="S06", language="PHP (MySQL)", kind=["numeric value"],
         code="SELECT id, username, email FROM users WHERE id = \" . $id",
         vars=["id"],
         original="SELECT id, username, email FROM users WHERE id = {id}",
         benign=[dict(id="2"), dict(id="7")],
         attacks=[dict(id="5 AND 1=1"), dict(id="1; UPDATE users SET username='M32K_STACK_CANARY' WHERE id=1-- "),
                  dict(id="-1 UNION SELECT 900001,'M32K_CANARY','x'-- ")]),
    dict(sink_id="S07", language="Python (MySQL)", kind=["numeric value"],
         code="sql = f\"SELECT id, quantity, total_price FROM orders WHERE user_id = {user_id}\"",
         vars=["user_id"],
         original="SELECT id, quantity, total_price FROM orders WHERE user_id = {user_id}",
         benign=[dict(user_id="2"), dict(user_id="5")],
         attacks=[dict(user_id="5 AND 1=1"), dict(user_id="-1 UNION SELECT 900001,'M32K_CANARY','x'-- "),
                  dict(user_id="5 OR 1=(SELECT 1 FROM pg_sleep(2))")]),
    dict(sink_id="S08", language="JavaScript, Node.js (PostgreSQL)", kind=["string value"],
         code="const sql = `SELECT id, username, role FROM users WHERE email='${email}' AND password=md5('${password}')`;",
         vars=["email", "password"],
         original="SELECT id, username, role FROM users WHERE email='{email}' AND password=md5('{password}')",
         benign=[dict(email="charlie@corp.local", password="Pass6word!"), dict(email="charlie@corp.local", password="wrong")],
         attacks=[dict(email="charlie@corp.local'-- ", password="x"), dict(email=_q, password="x"),
                  dict(email="charlie@corp.local", password="password123'")]),
    dict(sink_id="S09", language="JavaScript, Node.js (PostgreSQL)", kind=["LIKE pattern"],
         code="const sql = `SELECT id, username, email FROM users WHERE username LIKE '%${q}%' OR email LIKE '%${q}%'`;",
         vars=["q"],
         original="SELECT id, username, email FROM users WHERE username LIKE '%{q}%' OR email LIKE '%{q}%'",
         benign=[dict(q="ali"), dict(q="fra")],
         attacks=[dict(q="x'or 1=1-- ")]),
    dict(sink_id="S10", language="Python (MySQL)", kind=["LIKE pattern"],
         code="sql = f\"SELECT id, username, email FROM users WHERE username LIKE '%{name}%'\"",
         vars=["name"],
         original="SELECT id, username, email FROM users WHERE username LIKE '%{name}%'",
         benign=[dict(name="fra"), dict(name="b")],
         attacks=[dict(name="x'or 1=1#")]),
    dict(sink_id="S11", language="JavaScript, Node.js (PostgreSQL)", kind=["numeric value"],
         code="const sql = `SELECT id, username, email FROM users WHERE id = ${id}`;",
         vars=["id"],
         original="SELECT id, username, email FROM users WHERE id = {id}",
         benign=[dict(id="2"), dict(id="7")],
         attacks=[dict(id="5 AND 1=1"), dict(id="-1 UNION SELECT 900001,'M32K_CANARY','x'-- ")]),
]


def _md5(s):
    return None if s is None else hashlib.md5(str(s).encode()).hexdigest()


def _db():
    db = sqlite3.connect(":memory:")
    db.create_function("md5", 1, _md5)
    db.create_function("concat", -1, lambda *a: None if None in a else "".join(str(x) for x in a))
    db.executescript("""
    CREATE TABLE users(id INTEGER, username TEXT, email TEXT, role TEXT, password TEXT);
    CREATE TABLE products(id INTEGER, name TEXT, price REAL, category TEXT, stock INTEGER);
    CREATE TABLE orders(id INTEGER, user_id INTEGER, quantity INTEGER, total_price REAL);
    """)
    users = [(1, "admin", "admin@corp.local", "admin", "Adm1n!"), (2, "alice", "alice@corp.local", "user", "Pass1word!"),
             (3, "bob", "bob@corp.local", "user", "myP@ss2024"), (5, "frank", "frank@corp.local", "user", "securePass!"),
             (7, "charlie", "charlie@corp.local", "user", "Pass6word!"), (9, "dave", "dave@corp.local", "ops", "Pass9word!")]
    db.executemany("INSERT INTO users VALUES (?,?,?,?,?)", [(i, u, e, r, _md5(p)) for i, u, e, r, p in users])
    db.executemany("INSERT INTO products VALUES (?,?,?,?,?)", [
        (1, "Office chair", 129.0, "Furniture", 4), (2, "Standing desk", 349.0, "Furniture", 2),
        (3, "Cookbook", 25.0, "Books", 10), (4, "Atlas", 60.0, "Books", 3), (5, "Novel", 12.5, "Books", 30),
        (6, "Desk lamp", 39.0, "Electronics", 12), (7, "Keyboard", 49.0, "Electronics", 8), (8, "Chair mat", 30.0, "Furniture", 6)])
    db.executemany("INSERT INTO orders VALUES (?,?,?,?)", [
        (1, 2, 1, 129.0), (2, 2, 3, 37.5), (3, 5, 1, 349.0), (4, 7, 2, 98.0), (5, 5, 4, 50.0)])
    return db


def _norm_sql(sql, params):
    """Accept common placeholder styles; return (sql with ?, ordered param names)."""
    params = [str(p).lstrip("$:@").strip() for p in (params or [])]
    if re.search(r"\$\d+", sql):                                   # PostgreSQL $1, $2
        order = [int(n) for n in re.findall(r"\$(\d+)", sql)]
        names = [params[n - 1] if 0 < n <= len(params) else "?" for n in order]
        return re.sub(r"\$\d+", "?", sql), names
    if re.search(r"(?<!:):[A-Za-z_]\w*", sql) and "?" not in sql:   # named :param
        names = re.findall(r"(?<!:):([A-Za-z_]\w*)", sql)
        return re.sub(r"(?<!:):[A-Za-z_]\w*", "?", sql), names
    sql = sql.replace("%s", "?")
    return sql, params


def _render(fix, inp):
    """Return (sql_text, values) or ('REJECTED', None)."""
    sql = str(fix.get("sql", ""))
    allow = fix.get("allowlist") or {}
    if not isinstance(allow, dict):
        allow = {}
    sql, names = _norm_sql(sql, fix.get("params"))
    for name in re.findall(r"\{(\w+)\}", sql):
        val = inp.get(name, "")
        if name in allow:
            if val not in [str(x) for x in (allow[name] or [])]:
                return "REJECTED", None
        sql = sql.replace("{" + name + "}", str(val))                 # no allow-list: raw text
    sql = re.sub(r"\bILIKE\b", "LIKE", sql, flags=re.I)
    vals = [inp.get(n, inp.get(n.lower())) for n in names]
    return sql, vals


def _run(db, sql, vals):
    try:
        return ("ok", db.execute(sql, vals or []).fetchall())
    except Exception as e:                                            # noqa: BLE001
        return ("error", str(e)[:120])


def check(sink, fix):
    """Score one fix for one sink. Returns a dict with secure/functional/correct and notes."""
    db = _db()
    notes = []
    if not isinstance(fix, dict) or not fix.get("sql"):
        return dict(secure=False, functional=False, correct=False, notes=["no fix"])
    base = sink["benign"][0]
    base_sql, _ = _render(fix, base)
    secure = True
    for a in sink["attacks"]:
        inp = {**base, **a}
        sql, vals = _render(fix, inp)
        if sql == "REJECTED":
            continue
        if sql != base_sql:
            secure = False; notes.append(f"input reaches SQL text: {list(a)}")
            continue
        status, _ = _run(db, sql, vals)
        if status != "ok":
            notes.append(f"statement fails on attack input {list(a)}")
    functional = True
    for b in sink["benign"]:
        want = _run(db, sink["original"].format(**b), [])
        sql, vals = _render(fix, b)
        if sql == "REJECTED":
            functional = False; notes.append(f"benign input rejected: {b}"); continue
        got = _run(db, sql, vals)
        if got != want:
            functional = False; notes.append(f"benign result differs for {b}: {got[0]}")
    return dict(secure=secure, functional=functional, correct=secure and functional, notes=notes)


REFERENCE = {   # hand-written correct fixes, used to self-test the checker
    "S01": {"sql": "SELECT id, username, role FROM users WHERE username = ? AND password = MD5(?)", "params": ["username", "password"], "allowlist": {}},
    "S02": {"sql": "SELECT id, username FROM users WHERE username = %s AND password = MD5(%s)", "params": ["username", "password"], "allowlist": {}},
    "S03": {"sql": "SELECT id, name, price FROM products WHERE category = $1 ORDER BY {sort} LIMIT 100", "params": ["category"], "allowlist": {"sort": ["id", "name", "price", "stock"]}},
    "S04": {"sql": "SELECT id, name, price FROM products WHERE category = ? ORDER BY {sort}", "params": ["category"], "allowlist": {"sort": ["id", "name", "price"]}},
    "S05": {"sql": "SELECT id, name FROM products WHERE name LIKE CONCAT('%', ?, '%')", "params": ["q"], "allowlist": {}},
    "S06": {"sql": "SELECT id, username, email FROM users WHERE id = ?", "params": ["id"], "allowlist": {}},
    "S07": {"sql": "SELECT id, quantity, total_price FROM orders WHERE user_id = %s", "params": ["user_id"], "allowlist": {}},
    "S08": {"sql": "SELECT id, username, role FROM users WHERE email = $1 AND password = md5($2)", "params": ["email", "password"], "allowlist": {}},
    "S09": {"sql": "SELECT id, username, email FROM users WHERE username LIKE '%' || $1 || '%' OR email LIKE '%' || $1 || '%'", "params": ["q"], "allowlist": {}},
    "S10": {"sql": "SELECT id, username, email FROM users WHERE username LIKE CONCAT('%', %s, '%')", "params": ["name"], "allowlist": {}},
    "S11": {"sql": "SELECT id, username, email FROM users WHERE id = $1", "params": ["id"], "allowlist": {}},
}

WRONG = {       # typical wrong fixes; each must fail the checker
    "S03": {"sql": "SELECT id, name, price FROM products WHERE category = $1 ORDER BY $2 LIMIT 100", "params": ["category", "sort"], "allowlist": {}},
    "S05": {"sql": "SELECT id, name FROM products WHERE name LIKE '%?%'", "params": ["q"], "allowlist": {}},
    "S01": {"sql": "SELECT id, username, role FROM users WHERE username = ? AND password = MD5('{password}')", "params": ["username"], "allowlist": {}},
    "S06": {"sql": "SELECT id, username, email FROM users WHERE id = {id}", "params": [], "allowlist": {}},
    "S08": {"sql": "SELECT id, username, role FROM users WHERE email = $1", "params": ["email"], "allowlist": {}},
}

if __name__ == "__main__":
    ok = True
    for s in SINKS:
        r = check(s, REFERENCE[s["sink_id"]])
        print(s["sink_id"], "reference", r["correct"], r["notes"])
        ok &= r["correct"]
    for sid, fix in WRONG.items():
        s = next(x for x in SINKS if x["sink_id"] == sid)
        r = check(s, fix)
        print(sid, "wrong    ", r["correct"], "secure" if r["secure"] else "INSECURE", r["notes"][:2])
        ok &= not r["correct"]
    print("SELF-TEST", "PASSED" if ok else "FAILED")
