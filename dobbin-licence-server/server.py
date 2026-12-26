#!/usr/bin/env python3
import sqlite3,hashlib,secrets,string,json,os,hmac,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
DB=os.environ.get("LICENCE_DB",os.path.join(os.path.dirname(__file__),"licences.db"))
SECRET=os.environ.get("LICENCE_SECRET","")
if not SECRET:
    p=os.path.join(os.path.dirname(__file__),".secret")
    SECRET=open(p).read().strip() if os.path.exists(p) else secrets.token_hex(32)
    if not os.path.exists(p): open(p,"w").write(SECRET); os.chmod(p,0o600)
def db():
    c=sqlite3.connect(DB);c.row_factory=sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created REAL,activated REAL,note TEXT)")
    return c
def h(code): return hashlib.sha256(code.strip().upper().encode()).hexdigest()
def token(code,dev): return hmac.new(SECRET.encode(),f"{h(code)}:{dev}".encode(),hashlib.sha256).hexdigest()
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def sendj(self,o,code=200):
        b=json.dumps(o).encode();self.send_response(code);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if self.path=="/health": self.sendj({"ok":True,"service":"dobbin-licence"})
        else: self.sendj({"ok":False,"error":"not found"},404)
    def do_POST(self):
        try: d=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        except: return self.sendj({"ok":False,"error":"bad json"},400)
        code=str(d.get("code","")).strip().upper();dev=str(d.get("device_id","")).strip()
        if not code or not dev: return self.sendj({"ok":False,"error":"code and device_id required"},400)
        c=db();r=c.execute("SELECT * FROM licences WHERE code_hash=?",(h(code),)).fetchone()
        if not r: return self.sendj({"ok":False,"error":"invalid code"},403)
        if r["status"]=="revoked": return self.sendj({"ok":False,"error":"revoked"},403)
        if self.path=="/activate":
            if r["device_id"] and r["device_id"]!=dev: return self.sendj({"ok":False,"error":"already used on another TV"},403)
            c.execute("UPDATE licences SET device_id=?,status='active',activated=COALESCE(activated,?) WHERE code_hash=?",(dev,time.time(),h(code)));c.commit()
            return self.sendj({"ok":True,"token":token(code,dev)})
        if self.path=="/validate":
            if r["device_id"]!=dev: return self.sendj({"ok":False,"error":"device mismatch"},403)
            return self.sendj({"ok":True,"token":token(code,dev)})
        self.sendj({"ok":False,"error":"not found"},404)
if __name__=="__main__":
    db().close();port=int(os.environ.get("PORT","8765"));print(f"listening {port}",flush=True)
    ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
