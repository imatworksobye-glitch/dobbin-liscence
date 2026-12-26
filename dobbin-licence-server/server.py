#!/usr/bin/env python3
"""DOBBIN licence + orders service.

Licence: POST /activate, /validate; admin generate/import/revoke/reset/stats.
Orders:  GET /order (public form), POST /orders (no account),
         GET /owner (password page), POST /owner/login,
         GET /admin/orders, POST /admin/orders/update.
Storage: Neon Postgres via DATABASE_URL (persistent), SQLite fallback for local tests.
Optional email: set SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS/SMTP_FROM + OWNER_EMAIL.
Owner password is stored only as a PBKDF2 hash below (override with
OWNER_PASSWORD_HASH env to rotate); other secrets come from environment.
"""
import hashlib,hmac,json,os,re,secrets,smtplib,sqlite3,threading,time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs

DATABASE_URL=os.environ.get("DATABASE_URL","").strip()
DB=os.environ.get("LICENCE_DB",os.path.join(os.path.dirname(__file__),"licences.db"))
SECRET=os.environ.get("LICENCE_SECRET","")
ADMIN_TOKEN=os.environ.get("ADMIN_TOKEN","")
# PBKDF2-HMAC-SHA256 hash of the owner password (plaintext never stored).
OWNER_PASSWORD_HASH=os.environ.get("OWNER_PASSWORD_HASH",
    "pbkdf2_sha256$600000$48a97cae1a0f8841e6dfa8fe62144833$30bd99873687da7194dce9fd1c8bfeb7f0ef0f082fbce615bdb6bcaf556d8f51").strip()
OWNER_EMAIL=os.environ.get("OWNER_EMAIL","").strip()
ALLOWED_ORIGIN=os.environ.get("ALLOWED_ORIGIN","https://imatworksobye-glitch.github.io").strip()
if not SECRET:
    p=os.path.join(os.path.dirname(__file__),".secret")
    SECRET=open(p).read().strip() if os.path.exists(p) else secrets.token_hex(32)
    if not os.path.exists(p):
        open(p,"w").write(SECRET);os.chmod(p,0o600)
PG=bool(DATABASE_URL)
PACKAGES={"file":("File",15),"custom":("Custom",30)}
STATUSES={"new","contacted","paid","done","cancelled"}
EMAIL_RE=re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_hits={};_hits_lock=threading.Lock()
# Calendar pairing: in-memory ONLY, never DB/disk. 10-min expiry, one-time.
_pair={};_pair_lock=threading.Lock();PAIR_TTL=600
def pair_cleanup(now=None):
    now=now or time.time()
    with _pair_lock:
        for k in [k for k,v in _pair.items() if v["exp"]<now]: del _pair[k]
def valid_ical(raw):
    u=str(raw or "").strip()
    if u.lower().startswith("webcal://"): u="https://"+u[9:]
    if len(u)>2000 or any(c.isspace() for c in u): return None
    if "@" in u and "/" not in u and ":" not in u:
        from urllib.parse import quote
        return "https://calendar.google.com/calendar/ical/"+quote(u,safe="")+"/public/basic.ics"
    try:
        from urllib.parse import urlparse as _up
        x=_up(u)
    except Exception: return None
    if x.scheme!="https" or not x.hostname: return None
    if x.hostname=="calendar.google.com" or x.path.lower().endswith(".ics") or "/ical/" in x.path:
        return u
    return None


def db():
    real="DOUBLE PRECISION" if PG else "REAL"
    if PG:
        import psycopg
        from psycopg.rows import dict_row
        c=psycopg.connect(DATABASE_URL,row_factory=dict_row,autocommit=True)
    else:
        os.makedirs(os.path.dirname(DB) or ".",exist_ok=True)
        c=sqlite3.connect(DB);c.row_factory=sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS licences(code_hash TEXT PRIMARY KEY,device_id TEXT,status TEXT DEFAULT 'unused',created %s,activated %s,note TEXT)"%(real,real))
    c.execute("CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY,created %s,updated %s,name TEXT,email TEXT,package TEXT,price INTEGER,tv TEXT,notes TEXT,status TEXT DEFAULT 'new',email_status TEXT)"%(real,real))
    if not PG:c.commit()
    return c
def q(sql): return sql.replace("?","%s") if PG else sql
def h(code): return hashlib.sha256(code.strip().upper().encode()).hexdigest()
def token(code,dev): return hmac.new(SECRET.encode(),f"{h(code)}:{dev}".encode(),hashlib.sha256).hexdigest()
def make_code():
    a="ABCDEFGHJKMNPQRSTUVWXYZ"
    return "DOBB-"+"-".join("".join(secrets.choice(a) for _ in range(4)) for _ in range(3))
def make_order_id():
    a="ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "DOB-"+"".join(secrets.choice(a) for _ in range(6))
def owner_password_ok(pw):
    try:
        algo,iters,salt_hex,hash_hex=OWNER_PASSWORD_HASH.split("$")
        if algo!="pbkdf2_sha256":return False
        dk=hashlib.pbkdf2_hmac("sha256",str(pw).encode(),bytes.fromhex(salt_hex),int(iters))
        return hmac.compare_digest(dk.hex(),hash_hex)
    except Exception:
        return False
def owner_session_token():
    exp=str(int(time.time())+12*3600)
    sig=hmac.new(SECRET.encode(),f"owner:{exp}".encode(),hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"
def owner_session_ok(token):
    try:
        exp,sig=str(token).split(".",1)
        if int(exp)<time.time():return False
        want=hmac.new(SECRET.encode(),f"owner:{exp}".encode(),hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig,want)
    except Exception:
        return False
_login_hits={}
def login_rate_limited(ip):
    now=time.time()
    with _hits_lock:
        _login_hits[ip]=[t for t in _login_hits.get(ip,[]) if now-t<3600]
        if len(_login_hits[ip])>=10:return True
        _login_hits[ip].append(now);return False

def smtp_configured():
    return bool(os.environ.get("SMTP_HOST") and os.environ.get("SMTP_FROM") and OWNER_EMAIL)
def send_mail(to,subject,body):
    msg=EmailMessage();msg["From"]=os.environ["SMTP_FROM"];msg["To"]=to;msg["Subject"]=subject;msg.set_content(body)
    host=os.environ["SMTP_HOST"];port=int(os.environ.get("SMTP_PORT","587"))
    with smtplib.SMTP(host,port,timeout=15) as s:
        if os.environ.get("SMTP_TLS","1")!="0":s.starttls()
        if os.environ.get("SMTP_USER"):s.login(os.environ["SMTP_USER"],os.environ.get("SMTP_PASS",""))
        s.send_message(msg)
def email_order(order):
    """Owner alert + buyer confirmation. Never sends a code/download before payment."""
    status="not_configured"
    if smtp_configured():
        try:
            label,price=PACKAGES[order["package"]]
            send_mail(OWNER_EMAIL,f"New DOBBIN order {order['id']} — {label} ${price}",
                f"Name: {order['name']}\nEmail: {order['email']}\nPackage: {label} ${price}\nTV: {order['tv'] or '-'}\nNotes: {order['notes'] or '-'}\n\nManage: /owner on the licence server. Reply to the buyer to arrange payment, then send download + one code.")
            send_mail(order["email"],f"Your DOBBIN Screen order {order['id']}",
                f"Thanks {order['name']} — your {label} (${price}) order is in.\nWe'll email you back to arrange payment, then send your download link and one-TV activation code.\nReference: {order['id']}")
            status="sent"
        except Exception:
            status="failed"
    try:
        c=db();c.execute(q("UPDATE orders SET email_status=? WHERE id=?"),(status,order["id"]))
        if not PG:c.commit()
        c.close()
    except Exception:pass

# Embedded fallback so /c never 500s if the html file is missing from the image.
CALENDAR_PAIR_HTML='''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Link calendar to DOBBIN Screen</title>
<style>body{font-family:-apple-system,system-ui,sans-serif;background:#0b1220;color:#fff;margin:0;padding:24px}main{max-width:560px;margin:auto}h1{font-size:28px}p,li{line-height:1.5;color:#dbe4f3}textarea{width:100%;box-sizing:border-box;min-height:90px;border-radius:12px;padding:14px;font-size:16px}button,a.btn{display:block;width:100%;box-sizing:border-box;text-align:center;background:#2563eb;color:#fff;border:0;border-radius:12px;padding:16px;font-size:18px;margin:14px 0;text-decoration:none}button{background:#16a34a}.warn{color:#fbbf24}#msg{font-weight:700}</style></head>
<body><main><h1>Link your calendar 📅</h1>
<p>Your TV is waiting. Paste your calendar's <b>secret iCal address</b> below and tap Send — it goes straight to your TV and is deleted from the server.</p>
<ol><li>Tap the button below and sign in (use <b>Desktop mode</b> if it opens the app).</li>
<li>Gear ⚙️ → Settings → Settings for my calendars → your calendar.</li>
<li>Scroll to <b>Integrate calendar</b> → copy <b>“Secret address in iCal format”</b>.</li>
<li>Come back here, paste it, tap Send to TV.</li></ol>
<details open style="margin:20px 0"><summary style="font-size:20px;font-weight:800;cursor:pointer">📸 Picture guide — tap each circled button</summary><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step1-desktop.jpg" alt="Step 1 — Tap Desktop" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 1 — Tap Desktop</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step2-gear.jpg" alt="Step 2 — Tap the gear" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 2 — Tap the gear</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step3-settings.jpg" alt="Step 3 — Tap Settings" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 3 — Tap Settings</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step4-your-calendar.jpg" alt="Step 4 — Choose your calendar" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 4 — Choose your calendar</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step5-integrate.jpg" alt="Step 5 — Tap Integrate calendar" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 5 — Tap Integrate calendar</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step6-secret-copy.jpg" alt="Step 6 — Copy the secret address" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 6 — Copy the secret address</figcaption></figure><figure style="margin:18px 0"><img src="https://imatworksobye-glitch.github.io/dobbin-liscence/ical-guide/step7-paste-send.jpg" alt="Step 7 — Paste it and tap Send to TV" loading="lazy" style="width:100%;border-radius:14px;display:block"><figcaption style="margin-top:8px;font-weight:700">Step 7 — Paste it and tap Send to TV</figcaption></figure></details><a class="btn" href="https://calendar.google.com/calendar/u/0/r/settings" target="_blank" rel="noopener">Open Google Calendar settings</a>
<textarea id="ical" placeholder="Paste secret iCal address here (https://calendar.google.com/calendar/ical/…)"></textarea>
<button id="send">Send to TV</button><p id="msg"></p>
<p class="warn">⚠️ The secret address is like a password — anyone with it can read your calendar. It's sent once to your TV, never stored on the server, and this link expires in 10 minutes.</p>
<script>
const pair=new URLSearchParams(location.search).get('pair')||'';
const msg=document.getElementById('msg');
if(!pair)msg.textContent='Missing pairing code — scan the QR on your TV again.';
document.getElementById('send').onclick=async()=>{
 const v=document.getElementById('ical').value.trim();
 if(!v){msg.textContent='Paste the secret iCal address first.';return;}
 msg.textContent='Sending…';
 try{const r=await fetch('/calendar/pair/submit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pair:pair,ical_url:v})});
 const j=await r.json();
 if(j.ok){msg.textContent='✅ Sent! Check your TV — calendar should connect now.';document.getElementById('ical').value='';}
 else msg.textContent='❌ '+(j.error||'Failed — scan the TV QR again.');
 }catch(e){msg.textContent='❌ Could not reach server. Try again.';}
};
</script></main></body></html>
'''

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    @property
    def route(self): return urlparse(self.path).path.rstrip("/") or "/"
    def cors(self):
        if self.headers.get("Origin")==ALLOWED_ORIGIN:
            self.send_header("Access-Control-Allow-Origin",ALLOWED_ORIGIN)
            self.send_header("Access-Control-Allow-Methods","GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers","Content-Type,X-Admin-Token,Authorization")
            self.send_header("Vary","Origin")
    def sendj(self,o,code=200):
        b=json.dumps(o).encode();self.send_response(code);self.cors()
        self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def send_html_bytes(self,b):
        if isinstance(b,str):b=b.encode()
        self.send_response(200);self.cors();self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def send_html_file(self,name,fallback=None):
        path=os.path.join(os.path.dirname(__file__),name)
        try:b=open(path,"rb").read()
        except OSError:
            if fallback is None:return self.sendj({"ok":False,"error":"page missing"},500)
            b=fallback
        return self.send_html_bytes(b)
    def do_OPTIONS(self):
        self.send_response(204);self.cors();self.send_header("Content-Length","0");self.end_headers()
    def admin_ok(self):
        return bool(ADMIN_TOKEN) and hmac.compare_digest(self.headers.get("X-Admin-Token",""),ADMIN_TOKEN)
    def owner_ok(self):
        auth=self.headers.get("Authorization","")
        return self.admin_ok() or (auth.startswith("Bearer ") and owner_session_ok(auth[7:].strip()))
    def do_GET(self):
        if self.route=="/health":
            try:
                c=db();c.execute("SELECT 1");c.close()
                self.sendj({"ok":True,"service":"dobbin-licence","storage":"postgres" if PG else "sqlite","persistent":PG,
                            "secret_configured":bool(os.environ.get("LICENCE_SECRET")),"admin_configured":bool(ADMIN_TOKEN),
                            "owner_password_configured":bool(OWNER_PASSWORD_HASH),
                            "orders":True,"email_configured":smtp_configured(),"calendar_pair":True})
            except Exception as e:self.sendj({"ok":False,"error":type(e).__name__},500)
        elif self.route in ("/order","/orders"):self.send_html_file("order.html")
        elif self.route in ("/owner","/admin"):self.send_html_file("owner.html")
        elif self.route in ("/calendar/link","/c"):self.send_html_file("calendar_pair.html",fallback=CALENDAR_PAIR_HTML)
        elif self.route=="/admin/orders":
            if not self.owner_ok():return self.sendj({"ok":False,"error":"unauthorized"},401)
            status=(parse_qs(urlparse(self.path).query).get("status") or [""])[0]
            c=db()
            if status in STATUSES:
                rows=c.execute(q("SELECT * FROM orders WHERE status=? ORDER BY created DESC LIMIT 500"),(status,)).fetchall()
            else:
                rows=c.execute("SELECT * FROM orders ORDER BY created DESC LIMIT 500").fetchall()
            c.close()
            orders=[]
            for r in rows:
                o=dict(r);o["package_label"]=PACKAGES.get(o["package"],(o["package"],o["price"]))[0];orders.append(o)
            self.sendj({"ok":True,"orders":orders})
        elif self.route=="/":
            b=b"DOBBIN Screen licence + orders service. Order: /order  Owner: /owner  Health: /health"
            self.send_response(200);self.send_header("Content-Type","text/plain");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
        else:self.sendj({"ok":False,"error":"not found"},404)
    def rate_limited(self,bucket="orders",limit=5,window=3600):
        # Separate buckets: pairing must not share the strict 5/hour order
        # limit (TV retries/reopens exhausted it and pairing got 429s).
        ip=(self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        key=(bucket,ip);now=time.time()
        with _hits_lock:
            if len(_hits)>10000:  # bound memory: drop fully-expired buckets
                for k in [k for k,v in _hits.items() if not v or now-max(v)>=3600]: del _hits[k]
            _hits[key]=[t for t in _hits.get(key,[]) if now-t<window]
            if len(_hits[key])>=limit:return True
            _hits[key].append(now);return False
    def create_order(self,d):
        if str(d.get("website","")).strip():  # honeypot: pretend success, store nothing
            return self.sendj({"ok":True,"order_id":make_order_id()})
        name=str(d.get("name","")).strip()[:80]
        email=str(d.get("email","")).strip()[:160]
        package=str(d.get("package","")).strip()
        tv=str(d.get("tv","")).strip()[:120]
        notes=str(d.get("notes","")).strip()[:1000]
        if not name:return self.sendj({"ok":False,"error":"Please enter your name"},400)
        if not EMAIL_RE.match(email):return self.sendj({"ok":False,"error":"Please enter a valid email"},400)
        if package not in PACKAGES:return self.sendj({"ok":False,"error":"Please choose a package"},400)
        if self.rate_limited():return self.sendj({"ok":False,"error":"Too many orders from this connection — try again later"},429)
        label,price=PACKAGES[package];now=time.time()
        c=db()
        for _ in range(5):
            oid=make_order_id()
            try:
                c.execute(q("INSERT INTO orders(id,created,updated,name,email,package,price,tv,notes,status,email_status) VALUES(?,?,?,?,?,?,?,?,?,'new','pending')"),
                          (oid,now,now,name,email,package,price,tv,notes));break
            except Exception:
                if PG:continue
                c.rollback();continue
        else:
            c.close();return self.sendj({"ok":False,"error":"Could not save order"},500)
        if not PG:c.commit()
        c.close()
        order={"id":oid,"name":name,"email":email,"package":package,"tv":tv,"notes":notes}
        threading.Thread(target=email_order,args=(order,),daemon=True).start()
        self.sendj({"ok":True,"order_id":oid,"package":label,"price":price})
    def do_POST(self):
        try:d=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        except Exception:return self.sendj({"ok":False,"error":"bad json"},400)
        if not isinstance(d,dict):return self.sendj({"ok":False,"error":"bad json"},400)
        if self.route=="/calendar/pair/start":
            # Generous: reopening Calendar / Render-wake retries mint fresh
            # codes. 30 starts per 10 min per IP still bounds abuse.
            if self.rate_limited("pair_start",30,600):return self.sendj({"ok":False,"error":"too many pairing attempts — wait a few minutes and reopen Calendar","retry_after":600},429)
            pair_cleanup();tok=secrets.token_hex(8)
            with _pair_lock:
                if len(_pair)>=2000:return self.sendj({"ok":False,"error":"pairing busy — try again shortly","retry_after":60},429)
                _pair[tok]={"exp":time.time()+PAIR_TTL,"ical":None}
            return self.sendj({"ok":True,"pair":tok,"expires_in":PAIR_TTL,"url":"https://dobbin-licence.onrender.com/c?pair="+tok})
        if self.route=="/calendar/pair/submit":
            if self.rate_limited("pair_submit",60,600):return self.sendj({"ok":False,"error":"too many attempts — scan the TV QR again shortly","retry_after":600},429)
            pair_cleanup();tok=str(d.get("pair",""))
            ical=valid_ical(d.get("ical_url",""))
            if not ical:return self.sendj({"ok":False,"error":"That does not look like a secret iCal address"},400)
            with _pair_lock:
                e=_pair.get(tok)
                if not e:return self.sendj({"ok":False,"error":"Pairing expired — scan the TV QR code again"},410)
                if e["ical"]:return self.sendj({"ok":False,"error":"Already submitted"},409)
                e["ical"]=ical
            return self.sendj({"ok":True})
        if self.route=="/calendar/pair/poll":
            # TV polls every ~3s (200/10min); allow several TVs/retries on
            # one household IP. 900/10min still slows token guessing.
            if self.rate_limited("pair_poll",900,600):return self.sendj({"ok":False,"error":"too many attempts","retry_after":600},429)
            pair_cleanup();tok=str(d.get("pair",""))
            with _pair_lock:
                e=_pair.get(tok)
                if not e:return self.sendj({"ok":False,"error":"expired"},410)
                if not e["ical"]:return self.sendj({"ok":True,"status":"waiting"})
                ical=e["ical"];del _pair[tok]  # one-time: delete on delivery
            return self.sendj({"ok":True,"status":"ready","ical_url":ical})
        if self.route in ("/orders","/api/orders"):return self.create_order(d)
        if self.route=="/owner/login":
            ip=(self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
            if login_rate_limited(ip):return self.sendj({"ok":False,"error":"too many attempts — try again later"},429)
            if not owner_password_ok(d.get("password","")):return self.sendj({"ok":False,"error":"wrong password"},401)
            return self.sendj({"ok":True,"token":owner_session_token(),"expires_in":12*3600})
        if self.route.startswith("/admin/"):
            # Owner password session may manage orders; licence admin stays token-only.
            allowed=self.owner_ok() if self.route=="/admin/orders/update" else self.admin_ok()
            if not allowed:return self.sendj({"ok":False,"error":"unauthorized"},401)
            c=db()
            if self.route=="/admin/orders/update":
                oid=str(d.get("id","")).strip();status=str(d.get("status","")).strip()
                if status not in STATUSES:c.close();return self.sendj({"ok":False,"error":"bad status"},400)
                cur=c.execute(q("UPDATE orders SET status=?,updated=? WHERE id=?"),(status,time.time(),oid))
                if not PG:c.commit()
                changed=getattr(cur,"rowcount",0);c.close()
                if not changed:return self.sendj({"ok":False,"error":"order not found"},404)
                return self.sendj({"ok":True,"id":oid,"status":status})
            if self.route=="/admin/generate":
                n=max(1,min(100,int(d.get("count",1))));codes=[]
                for _ in range(n):
                    code=make_code();c.execute(q("INSERT INTO licences(code_hash,device_id,status,created,activated,note) VALUES(?,NULL,'unused',?,NULL,?)"),(h(code),time.time(),str(d.get("note",""))));codes.append(code)
                if not PG:c.commit()
                c.close();return self.sendj({"ok":True,"codes":codes})
            if self.route=="/admin/import":
                added=0
                for x in d.get("hashes",[]):
                    if isinstance(x,str) and len(x)==64:
                        try:c.execute(q("INSERT INTO licences(code_hash,device_id,status,created,activated,note) VALUES(?,NULL,'unused',?,NULL,?)"),(x.lower(),time.time(),"imported"));added+=1
                        except Exception:pass
                if not PG:c.commit()
                c.close();return self.sendj({"ok":True,"added":added})
            if self.route in ("/admin/revoke","/admin/reset"):
                code=str(d.get("code",""))
                if self.route.endswith("revoke"):c.execute(q("UPDATE licences SET status='revoked' WHERE code_hash=?"),(h(code),))
                else:c.execute(q("UPDATE licences SET device_id=NULL,status='unused',activated=NULL WHERE code_hash=?"),(h(code),))
                if not PG:c.commit()
                c.close();return self.sendj({"ok":True})
            if self.route=="/admin/stats":
                rows=c.execute("SELECT status,COUNT(*) AS n FROM licences GROUP BY status").fetchall()
                orows=c.execute("SELECT status,COUNT(*) AS n FROM orders GROUP BY status").fetchall();c.close()
                return self.sendj({"ok":True,"stats":{r["status"]:r["n"] for r in rows},
                                  "orders":{r["status"]:r["n"] for r in orows},"persistent":PG})
            c.close();return self.sendj({"ok":False,"error":"not found"},404)
        code=str(d.get("code","")).strip().upper();dev=str(d.get("device_id","")).strip()
        if not code or not dev:return self.sendj({"ok":False,"error":"code and device_id required"},400)
        c=db();r=c.execute(q("SELECT * FROM licences WHERE code_hash=?"),(h(code),)).fetchone()
        if not r:c.close();return self.sendj({"ok":False,"error":"invalid code"},403)
        if r["status"]=="revoked":c.close();return self.sendj({"ok":False,"error":"revoked"},403)
        if self.route=="/activate":
            if r["device_id"] and r["device_id"]!=dev:c.close();return self.sendj({"ok":False,"error":"already used on another TV"},403)
            c.execute(q("UPDATE licences SET device_id=?,status='active',activated=COALESCE(activated,?) WHERE code_hash=?"),(dev,time.time(),h(code)))
            if not PG:c.commit()
            c.close();return self.sendj({"ok":True,"token":token(code,dev)})
        if self.route=="/validate":
            if r["device_id"]!=dev:c.close();return self.sendj({"ok":False,"error":"device mismatch"},403)
            c.close();return self.sendj({"ok":True,"token":token(code,dev)})
        c.close();self.sendj({"ok":False,"error":"not found"},404)
if __name__=="__main__":
    db().close();port=int(os.environ.get("PORT","8765"));print(f"listening {port} storage={'postgres' if PG else 'sqlite'}",flush=True)
    ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
