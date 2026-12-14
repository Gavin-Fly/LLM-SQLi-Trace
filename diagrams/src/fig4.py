from flow import *
q = ["SELECT id, username, email, role FROM users",
     "WHERE email='charlie@corp.local'' AND password=md5('Pass6word!')"]
s = attack_flow(
    "Demo 2: one stray quote in a JSON login",
    "A single quote breaks the SQL statement, and the database error goes back to the client",
    "\"email\":\"charlie@corp.local'\"", "PL1, PL2, PL3 and libinjection: pass", RED,
    "nodejs-api", "PostgreSQL",
    q, [(1, 31, 32)],
    ['HTTP 500', 'syntax error at or near "Pass6word"'],
    "the database error leaks to the attacker", "forwards", "builds SQL",
    back_hl=[(1, 0, 36)])
open("fig4_demo_json_quote.svg", "w").write(s)
