#!/usr/bin/env python3
# Local SQLite admin, or remote admin when LICENCE_URL+ADMIN_TOKEN set.
import hashlib,json,os,secrets,sqlite3,sys,time,urllib.request
URL=os.environ.get("LICENCE_URL","").rstrip("/");TOKEN=os.environ.get("ADMIN_TOKEN","")
def h(x):return hashlib.sha256(x.strip().upper().encode()).hexdigest()
def remote(path,payload):
    req=urllib.request.Request(URL+path,data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","X-Admin-Token":TOKEN})
    print(urllib.request.urlopen(req,timeout=90).read().decode())
cmd=sys.argv[1] if len(sys.argv)>1 else "help"
if URL and TOKEN:
    if cmd=="generate":remote("/admin/generate",{"count":int(sys.argv[2]) if len(sys.argv)>2 else 1,"note":sys.argv[3] if len(sys.argv)>3 else ""})
    elif cmd=="import-hashes":remote("/admin/import",{"hashes":[l.strip() for l in open(sys.argv[2]) if l.strip()]})
    elif cmd in ("revoke","reset"):remote("/admin/"+cmd,{"code":sys.argv[2]})
    elif cmd=="stats":remote("/admin/stats",{})
    else:print("generate [n] [note] | import-hashes FILE | revoke CODE | reset CODE | stats")
    raise SystemExit
DB=os.environ.get("LICENCE_DB",os.path.join(os.path.dirname(__file__),"licences.db"))
c=sqlite3.connect(DB);c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created REAL,activated REAL,note TEXT)")
if cmd=="generate":
    n=int(sys.argv[2]) if len(sys.argv)>2 else 1;note=sys.argv[3] if len(sys.argv)>3 else ""
    for _ in range(n):
        a="ABCDEFGHJKMNPQRSTUVWXYZ23456789";code="DOBB-"+"-".join("".join(secrets.choice(a) for _ in range(4)) for _ in range(3))
        c.execute("INSERT INTO licences VALUES(?,NULL,'unused',?,NULL,?)",(h(code),time.time(),note));print(code)
    c.commit()
elif cmd=="revoke":c.execute("UPDATE licences SET status='revoked' WHERE code_hash=?",(h(sys.argv[2]),));c.commit();print("revoked")
elif cmd=="reset":c.execute("UPDATE licences SET device_id=NULL,status='unused',activated=NULL WHERE code_hash=?",(h(sys.argv[2]),));c.commit();print("reset")
elif cmd=="list":
    for r in c.execute("SELECT substr(code_hash,1,8),device_id,status,note FROM licences"):print(r)
else:print("generate [n] [note] | revoke CODE | reset CODE | list  (or set LICENCE_URL+ADMIN_TOKEN)")
