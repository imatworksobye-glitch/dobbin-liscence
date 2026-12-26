#!/usr/bin/env python3
import hashlib,hmac,json,os,secrets,sqlite3,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
DATABASE_URL=os.environ.get("DATABASE_URL","").strip()
DB=os.environ.get("LICENCE_DB",os.path.join(os.path.dirname(__file__),"licences.db"))
SECRET=os.environ.get("LICENCE_SECRET","")
ADMIN_TOKEN=os.environ.get("ADMIN_TOKEN","")
if not SECRET:
    p=os.path.join(os.path.dirname(__file__),".secret")
    SECRET=open(p).read().strip() if os.path.exists(p) else secrets.token_hex(32)
    if not os.path.exists(p):
        open(p,"w").write(SECRET);os.chmod(p,0o600)
PG=bool(DATABASE_URL)
def db():
    if PG:
        import psycopg
        from psycopg.rows import dict_row
        c=psycopg.connect(DATABASE_URL,row_factory=dict_row,autocommit=True)
        c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created DOUBLE PRECISION,activated DOUBLE PRECISION,note TEXT)")
        return c
    os.makedirs(os.path.dirname(DB) or ".",exist_ok=True)
    c=sqlite3.connect(DB);c.row_factory=sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created REAL,activated REAL,note TEXT)")
    return c
def q(sql): return sql.replace("?","%s") if PG else sql
def h(code): return hashlib.sha256(code.strip().upper().encode()).hexdigest()
def token(code,dev): return hmac.new(SECRET.encode(),f"{h(code)}:{dev}".encode(),hashlib.sha256).hexdigest()
def make_code():
    a="ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "DOBB-"+"-".join("".join(secrets.choice(a) for _ in range(4)) for _ in range(3))
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def sendj(self,o,code=200):
        b=json.dumps(o).encode();self.send_response(code);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if self.path=="/health":
            try:
                c=db();c.execute("SELECT 1");c.close()
                self.sendj({"ok":True,"service":"dobbin-licence","storage":"postgres" if PG else "sqlite","persistent":PG,"secret_configured":bool(os.environ.get("LICENCE_SECRET")),"admin_configured":bool(ADMIN_TOKEN)})
            except Exception as e: self.sendj({"ok":False,"error":type(e).__name__},500)
        elif self.path=="/":
            b=b"DOBBIN Screen licence service. Download page coming soon."
            self.send_response(200);self.send_header("Content-Type","text/plain");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
        else: self.sendj({"ok":False,"error":"not found"},404)
    def admin_ok(self):
        return bool(ADMIN_TOKEN) and hmac.compare_digest(self.headers.get("X-Admin-Token",""),ADMIN_TOKEN)
    def do_POST(self):
        try: d=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        except: return self.sendj({"ok":False,"error":"bad json"},400)
        if self.path.startswith("/admin/"):
            if not self.admin_ok(): return self.sendj({"ok":False,"error":"unauthorized"},401)
            c=db()
            if self.path=="/admin/generate":
                n=max(1,min(100,int(d.get("count",1))));codes=[]
                for _ in range(n):
                    code=make_code();c.execute(q("INSERT INTO licences(code_hash,device_id,status,created,activated,note) VALUES(?,NULL,'unused',?,NULL,?)"),(h(code),time.time(),str(d.get("note",""))));codes.append(code)
                if not PG:c.commit()
                return self.sendj({"ok":True,"codes":codes})
            if self.path=="/admin/import":
                added=0
                for x in d.get("hashes",[]):
                    if isinstance(x,str) and len(x)==64:
                        try:c.execute(q("INSERT INTO licences(code_hash,device_id,status,created,activated,note) VALUES(?,NULL,'unused',?,NULL,?)"),(x.lower(),time.time(),"imported"));added+=1
                        except Exception: pass
                if not PG:c.commit()
                return self.sendj({"ok":True,"added":added})
            if self.path in ("/admin/revoke","/admin/reset"):
                code=str(d.get("code",""))
                if self.path.endswith("revoke"):c.execute(q("UPDATE licences SET status='revoked' WHERE code_hash=?"),(h(code),))
                else:c.execute(q("UPDATE licences SET device_id=NULL,status='unused',activated=NULL WHERE code_hash=?"),(h(code),))
                if not PG:c.commit()
                return self.sendj({"ok":True})
            if self.path=="/admin/stats":
                rows=c.execute("SELECT status,COUNT(*) AS n FROM licences GROUP BY status").fetchall()
                return self.sendj({"ok":True,"stats":{r["status"]:r["n"] for r in rows},"persistent":PG})
            return self.sendj({"ok":False,"error":"not found"},404)
        code=str(d.get("code","")).strip().upper();dev=str(d.get("device_id","")).strip()
        if not code or not dev:return self.sendj({"ok":False,"error":"code and device_id required"},400)
        c=db();r=c.execute(q("SELECT * FROM licences WHERE code_hash=?"),(h(code),)).fetchone()
        if not r:return self.sendj({"ok":False,"error":"invalid code"},403)
        if r["status"]=="revoked":return self.sendj({"ok":False,"error":"revoked"},403)
        if self.path=="/activate":
            if r["device_id"] and r["device_id"]!=dev:return self.sendj({"ok":False,"error":"already used on another TV"},403)
            c.execute(q("UPDATE licences SET device_id=?,status='active',activated=COALESCE(activated,?) WHERE code_hash=?"),(dev,time.time(),h(code)))
            if not PG:c.commit()
            return self.sendj({"ok":True,"token":token(code,dev)})
        if self.path=="/validate":
            if r["device_id"]!=dev:return self.sendj({"ok":False,"error":"device mismatch"},403)
            return self.sendj({"ok":True,"token":token(code,dev)})
        self.sendj({"ok":False,"error":"not found"},404)
if __name__=="__main__":
    db().close();port=int(os.environ.get("PORT","8765"));print(f"listening {port} storage={'postgres' if PG else 'sqlite'}",flush=True)
    ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
