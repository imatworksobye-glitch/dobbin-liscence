#!/usr/bin/env python3
import sqlite3,hashlib,secrets,string,sys,time,os
DB=os.environ.get("LICENCE_DB",os.path.join(os.path.dirname(__file__),"licences.db"))
c=sqlite3.connect(DB);c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created REAL,activated REAL,note TEXT)")
def h(x): return hashlib.sha256(x.strip().upper().encode()).hexdigest()
cmd=sys.argv[1] if len(sys.argv)>1 else "help"
if cmd=="generate":
    n=int(sys.argv[2]) if len(sys.argv)>2 else 1;note=sys.argv[3] if len(sys.argv)>3 else ""
    for _ in range(n):
        a="ABCDEFGHJKMNPQRSTUVWXYZ23456789";code="DOBB-"+"-".join("".join(secrets.choice(a) for _ in range(4)) for _ in range(3))
        c.execute("INSERT INTO licences VALUES(?,NULL,'unused',?,NULL,?)",(h(code),time.time(),note));print(code)
    c.commit()
elif cmd=="revoke": c.execute("UPDATE licences SET status='revoked' WHERE code_hash=?",(h(sys.argv[2]),));c.commit();print("revoked")
elif cmd=="reset": c.execute("UPDATE licences SET device_id=NULL,status='unused',activated=NULL WHERE code_hash=?",(h(sys.argv[2]),));c.commit();print("reset")
elif cmd=="list":
    for r in c.execute("SELECT substr(code_hash,1,8),device_id,status,note FROM licences"): print(r)
else: print("generate [n] [note] | revoke CODE | reset CODE | list")
