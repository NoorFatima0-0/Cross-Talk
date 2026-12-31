import os, json, sqlite3, hashlib, secrets, re, time, urllib.parse, urllib.request, asyncio, mimetypes
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, Header, HTTPException, Request
from fastapi.responses import JSONResponse, FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

BASE = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("CROSSTALK_DATA", BASE / "data")); DATA.mkdir(parents=True, exist_ok=True)
UPLOADS = DATA / "uploads"; UPLOADS.mkdir(exist_ok=True)
DB = DATA / "crosstalk.db"
app = FastAPI(title="CrossTalk")

DATABASE_URL=os.environ.get("DATABASE_URL","").strip().strip('"').strip("'")
IS_PG=DATABASE_URL.startswith(("postgres://","postgresql://"))
DB_ERROR="none"
def db():
    if IS_PG:
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(DATABASE_URL.replace("postgres://","postgresql://",1),row_factory=dict_row,connect_timeout=5)
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c
def _sql(q): return q.replace("?","%s") if IS_PG else q
def qexec(q,params=(),one=False,ret_id=False):
    """Run one statement on Postgres or SQLite; returns dict row(s) or new id."""
    c=db()
    try:
        cur=c.cursor()
        if ret_id and IS_PG: q=q.rstrip().rstrip(";")+" RETURNING id"
        cur.execute(_sql(q),params)
        if ret_id:
            rid=cur.fetchone()["id"] if IS_PG else cur.lastrowid
            c.commit(); return rid
        rows=cur.fetchall() if cur.description else []
        c.commit()
        rows=[dict(r) for r in rows]
        return (rows[0] if rows else None) if one else rows
    finally: c.close()
def init():
    pk="SERIAL PRIMARY KEY" if IS_PG else "INTEGER PRIMARY KEY"
    blob="BYTEA" if IS_PG else "BLOB"
    stmts=[
     f"CREATE TABLE IF NOT EXISTS users(id {pk},email TEXT UNIQUE,name TEXT,pass TEXT,settings TEXT,created REAL)",
     "CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY,user_id INTEGER,created REAL,expires REAL)",
     f"CREATE TABLE IF NOT EXISTS history(id {pk},user_id INTEGER,code TEXT,title TEXT,ended REAL,duration INTEGER,participants TEXT,transcript TEXT,recorded INTEGER DEFAULT 0,summary TEXT)",
     f"CREATE TABLE IF NOT EXISTS files(id {pk},user_id INTEGER,name TEXT,path TEXT,size INTEGER,created REAL,kind TEXT,content {blob})",
    ]
    c=db()
    try:
        cur=c.cursor()
        for st in stmts: cur.execute(st)
        # migrations for existing SQLite/Postgres tables
        for table,col,typ in [("users","settings","TEXT"),("users","created","REAL"),
                              ("tokens","created","REAL"),("tokens","expires","REAL"),
                              ("history","summary","TEXT"),("files","content",blob)]:
            # PG: IF NOT EXISTS avoids an error that would roll back the CREATEs above
            try: cur.execute(f"ALTER TABLE {table} ADD COLUMN {'IF NOT EXISTS ' if IS_PG else ''}{col} {typ}")
            except Exception: c.rollback() if IS_PG else None
        c.commit()
    finally: c.close()

def hashpw(p, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"
def checkpw(p, stored):
    try: return secrets.compare_digest(hashpw(p, stored.split("$")[0]), stored)
    except Exception: return False
# Startup must never crash the whole app: if Postgres is unreachable/misconfigured,
# retry briefly (database may still be booting), then fall back to SQLite and report
# the category in /api/health instead of dying on import.
for _attempt in range(4):
    try:
        init(); DB_ERROR="none"; break
    except Exception as _e:
        DB_ERROR=type(_e).__name__
        print(f"[db] init failed attempt {_attempt+1}: {DB_ERROR}",flush=True)
        if not IS_PG: break
        if _attempt<3: time.sleep(3)
        else:
            IS_PG=False
            try: init()
            except Exception as _e2: DB_ERROR=type(_e2).__name__; print(f"[db] sqlite fallback failed: {DB_ERROR}",flush=True)

TOKEN_TTL=30*24*3600
def _issue_token(uid):
    tok=secrets.token_urlsafe(32); now=time.time()
    qexec("INSERT INTO tokens(token,user_id,created,expires) VALUES(?,?,?,?)",(tok,uid,now,now+TOKEN_TTL))
    return tok
def auth_user(authorization=""):
    tok = authorization.replace("Bearer ","").strip()
    if not tok: raise HTTPException(401, "Please log in again.")
    r=qexec("SELECT u.*,t.expires AS token_expires FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?",(tok,),one=True)
    if not r: raise HTTPException(401, "Please log in again.")
    if r.get("token_expires") and r["token_expires"]<time.time():
        qexec("DELETE FROM tokens WHERE token=?",(tok,)); raise HTTPException(401,"Session expired. Please log in again.")
    return r

@app.get("/api/health")
def health(): return {"ok": True, "app": "CrossTalk", "time": time.time(),
    "database":"postgres" if IS_PG else "sqlite",
    "persistent":IS_PG or bool(os.environ.get("CROSSTALK_PERSISTENT_VOLUME")),"db_error":DB_ERROR,
    "version":"db-crash-fix-1"}
@app.get("/api/ice")
def ice_config():
    servers=[{"urls":"stun:stun.l.google.com:19302"},{"urls":"stun:stun1.l.google.com:19302"}]
    urls=[u.strip() for u in os.environ.get("TURN_URLS","").split(",") if u.strip()]
    if urls and os.environ.get("TURN_USERNAME") and os.environ.get("TURN_CREDENTIAL"):
        servers.append({"urls":urls,"username":os.environ["TURN_USERNAME"],"credential":os.environ["TURN_CREDENTIAL"]})
    return {"iceServers":servers,"turn":bool(urls)}

@app.post("/api/auth/signup")
async def signup(req: Request):
    b = await req.json(); email=(b.get("email") or "").strip().lower(); name=(b.get("name") or "").strip(); pw=b.get("password") or ""
    if not name: return JSONResponse({"error":"Please enter your name."},400)
    if "@" not in email or "." not in email.split("@")[-1]: return JSONResponse({"error":"Please enter a valid email address."},400)
    if len(pw)<6: return JSONResponse({"error":"Password must be at least 6 characters."},400)
    if qexec("SELECT id FROM users WHERE email=?",(email,),one=True):
        return JSONResponse({"error":"Account already exists. Please log in."},400)
    try: uid=qexec("INSERT INTO users(email,name,pass,settings,created) VALUES(?,?,?,?,?)",(email,name,hashpw(pw),"{}",time.time()),ret_id=True)
    except Exception: return JSONResponse({"error":"Account already exists. Please log in."},400)
    return {"token":_issue_token(uid),"user":{"id":uid,"name":name,"email":email}}

@app.post("/api/auth/login")
async def login(req: Request):
    b=await req.json(); email=(b.get("email") or "").strip().lower(); pw=b.get("password") or ""
    r=qexec("SELECT * FROM users WHERE email=?",(email,),one=True)
    if not r or not checkpw(pw,r["pass"]): return JSONResponse({"error":"Email or password is incorrect."},401)
    return {"token":_issue_token(r["id"]),"user":{"id":r["id"],"name":r["name"],"email":email}}

@app.get("/api/auth/me")
def me(authorization: str = Header(default="")):
    u=auth_user(authorization)
    try: settings=json.loads(u.get("settings") or "{}")
    except Exception: settings={}
    return {"user":{"id":u["id"],"name":u["name"],"email":u["email"]},"settings":settings,
            "tokenExpires":u.get("token_expires")}

@app.post("/api/auth/refresh")
def refresh(authorization: str = Header(default="")):
    u=auth_user(authorization); old=authorization.replace("Bearer ","").strip()
    tok=_issue_token(u["id"]); qexec("DELETE FROM tokens WHERE token=?",(old,))
    return {"token":tok,"user":{"id":u["id"],"name":u["name"],"email":u["email"]}}

@app.post("/api/auth/logout")
def logout(authorization: str = Header(default="")):
    tok=authorization.replace("Bearer ","").strip()
    if tok: qexec("DELETE FROM tokens WHERE token=?",(tok,))
    return {"ok":True}

@app.get("/api/settings")
def get_settings(authorization: str = Header(default="")):
    u=auth_user(authorization)
    try: return json.loads(u.get("settings") or "{}")
    except Exception: return {}

@app.put("/api/settings")
async def put_settings(req: Request, authorization: str = Header(default="")):
    u=auth_user(authorization); b=await req.json()
    keep={k:b.get(k) for k in ("hear","name","captions","mic","cam","translatedVoice") if k in b}
    qexec("UPDATE users SET settings=? WHERE id=?",(json.dumps(keep),u["id"]))
    return keep

# ---------- translation (backend only; optional owner key via env, keyless fallback) ----------
LANGS={"ur":"Urdu","en":"English","ja":"Japanese","es":"Spanish","ar":"Arabic","hi":"Hindi","fr":"French","de":"German","zh":"Chinese","ko":"Korean","tr":"Turkish","fa":"Persian","ru":"Russian","it":"Italian","pt":"Portuguese","bn":"Bengali","pa":"Punjabi","ps":"Pashto","la":"Latin"}
def detect_local(text):
    if any("\u3040"<=c<="\u30ff" for c in text): return "ja"
    if any("\u0600"<=c<="\u06ff" for c in text): return "ur"
    if any("\u4e00"<=c<="\u9fff" for c in text): return "zh"
    if any("\uac00"<=c<="\ud7af" for c in text): return "ko"
    if any("\u0900"<=c<="\u097f" for c in text): return "hi"
    return "auto"
# ---------- natural spoken style (Roman Urdu mix; other languages colloquial) ----------
# Noor's rule: NOT pure formal Urdu. Captions for Urdu are Roman Urdu mixed with
# English words (meeting, report, budget stay English); spoken voice keeps Urdu
# script for correct pronunciation but with common spoken words. Other languages:
# natural wording, common English technical terms kept. Best-effort: Urdu script
# omits short vowels, so transliteration uses a common-word dictionary first and
# letter mapping after; Google romanization is used when the provider returns it.
_UR_SPOKEN=[("براہ کرم","پلیز"),("براہِ کرم","پلیز"),("برائے مہربانی","پلیز"),("جلسہ","meeting"),("آغاز","شروع"),("اختتام","ختم"),
("ارسال کریں","بھیج دیں"),("ارسال کر دیں","بھیج دیں"),("موصول ہوا","مل گیا"),("موصول ہوئی","مل گئی"),
("فراہم کریں","دے دیں"),("ملاقات","meeting"),("اجلاس","meeting"),("پیشکش","presentation"),("میٹنگ","meeting"),("رپورٹ","report"),("بجٹ","budget"),
("ای میل","email"),("ایمیل","email"),("فائل","file"),("لنک","link"),("اسکرین شیئر","screen share"),
("اسکرین","screen"),("کیمرہ","camera"),("چیٹ","chat"),("سمری","summary"),("خلاصہ","summary"),
("پروجیکٹ","project"),("پریزنٹیشن","presentation"),("ڈیڈ لائن","deadline"),("ٹیم","team"),
("کلائنٹ","client"),("آن لائن","online"),("اپ ڈیٹ","update"),("اپڈیٹ","update"),("ڈاؤن لوڈ","download"),
("اپ لوڈ","upload"),("لاگ ان","login"),("پاس ورڈ","password"),("کوڈ","code"),("ویڈیو","video"),
("آڈیو","audio"),("مائیک","mic"),("کمپیوٹر","computer"),("موبائل","mobile"),("انٹرنیٹ","internet"),
("ویب سائٹ","website"),("ایپ","app"),("سافٹ ویئر","software"),("ہارڈ ویئر","hardware"),("ڈیٹا","data"),
("سسٹم","system"),("نیٹ ورک","network"),("سرور","server"),("اکاؤنٹ","account"),("میسج","message"),
("پیغام","message"),("کال","call"),("شیئر","share"),("سلائیڈ","slide"),("ڈاکومنٹ","document"),
("دستاویز","document"),("ٹاسک","task"),("کام","kaam")]
_UR_WORDS={"ہے":"hai","ہیں":"hain","ہوں":"hun","ہو":"ho","ہوگا":"hoga","ہوگی":"hogi","ہوئے":"hue",
"کا":"ka","کی":"ki","کے":"ke","کو":"ko","میں":"mein","سے":"se","پر":"par","اور":"aur","یا":"ya",
"یہ":"ye","وہ":"wo","اس":"is","اُس":"us","ان":"in","اُن":"un","نہیں":"nahi","نہ":"na","بھی":"bhi",
"تو":"to","کہ":"ke","جو":"jo","جب":"jab","اب":"ab","ابھی":"abhi","پھر":"phir","بہت":"bohat",
"اچھا":"acha","ٹھیک":"theek","شکریہ":"shukriya","براہ":"barah","کرم":"karam","پلیز":"please",
"کر":"kar","کرو":"karo","کریں":"karein","کرنا":"karna","کرتا":"karta","کرتی":"karti","کرتے":"karte",
"کیا":"kya","کیوں":"kyun","کیسے":"kaise","کب":"kab","کہاں":"kahan","کون":"kaun","کتنا":"kitna",
"میرا":"mera","میری":"meri","میرے":"mere","تمہارا":"tumhara","آپ":"aap","آپکا":"aapka","ہم":"hum",
"تم":"tum","میں نے":"mein ne","نے":"ne","لیے":"liye","ساتھ":"saath","بعد":"baad","پہلے":"pehle",
"آج":"aaj","کل":"kal","وقت":"waqt","دن":"din","رات":"raat","صبح":"subha","شام":"shaam",
"شروع":"shuru","ختم":"khatam","بھیج":"bhej","بھیجیں":"bhejein","دیں":"dein","دو":"do","دے":"de",
"لیں":"lein","لو":"lo","آؤ":"aao","جاؤ":"jao","رکو":"ruko","سنو":"suno","دیکھو":"dekho","بتاؤ":"batao",
"بتائیں":"batayein","سمجھ":"samajh","سمجھایا":"samjhaya","بات":"baat","باتیں":"baatein","لوگ":"log",
"بندہ":"banda","دوست":"dost","سر":"sir","استاد":"teacher","طالب":"student","علم":"ilm",
"ضروری":"zaroori","مسئلہ":"masla","حل":"hal","سوال":"sawal","جواب":"jawab","مثال":"misal",
"جیسے":"jaise","ایسے":"aise","ویسے":"waise","لیکن":"lekin","مگر":"magar","اگر":"agar","ورنہ":"warna",
"چاہیے":"chahiye","چاہتا":"chahta","چاہتی":"chahti","سکتا":"sakta","سکتی":"sakti","سکتے":"sakte",
"رہا":"raha","رہی":"rahi","رہے":"rahe","گیا":"gaya","گئی":"gayi","گئے":"gaye","آیا":"aya","آئی":"ayi",
"مل":"mil","ملا":"mila","ملی":"mili","دیا":"diya","دی":"di","لیا":"liya","لی":"li",
"بڑا":"bara","بڑی":"bari","چھوٹا":"chhota","چھوٹی":"chhoti","نیا":"naya","نئی":"nayi","پرانا":"purana",
"سب":"sab","ہر":"har","کچھ":"kuch","کوئی":"koi","ایک":"ek","دو":"do","تین":"teen","چار":"chaar",
"پانچ":"paanch","پیسے":"paise","پیسہ":"paisa","قیمت":"qeemat","مہنگا":"mehnga","سستا":"sasta",
"گھر":"ghar","شہر":"sheher","ملک":"mulk","زبان":"zuban","انگریزی":"English","اردو":"Urdu",
"جاپانی":"Japanese","ہسپانوی":"Spanish","عربی":"Arabic","ترجمہ":"translation","آواز":"awaz",
"سننا":"sunna","بولنا":"bolna","بولیں":"bolein","سنیں":"sunein","دکھاؤ":"dikhao","دکھائیں":"dikhayein",
"تیار":"tayyar","مکمل":"complete","نامکمل":"incomplete","صحیح":"sahi","غلط":"ghalat","آسان":"asaan",
"مشکل":"mushkil","جلدی":"jaldi","آہستہ":"aahista","دیر":"dair","فوراً":"foran","ہمیشہ":"hamesha",
"کبھی":"kabhi","شاید":"shayad","ضرور":"zaroor","بس":"bas","صرف":"sirf","زیادہ":"zyada","کم":"kam",
"اوپر":"upar","نیچے":"neeche","اندر":"andar","باہر":"bahar","یہاں":"yahan","وہاں":"wahan",
"ادھر":"idhar","ادھر":"udhar","قریب":"qareeb","دور":"door","سامنے":"samne","پیچھے":"peeche",
"کے لیے":"ke liye","کے ساتھ":"ke saath","کے بعد":"ke baad","ہو گیا":"ho gaya","ہو گئی":"ho gayi",
"کر دیا":"kar diya","کر دیں":"kar dein","بھیج دیں":"bhej dein","بھیج دو":"bhej do","مل گیا":"mil gaya",
"مل گئی":"mil gayi","چل رہا":"chal raha","چل رہی":"chal rahi","آ رہا":"aa raha","جا رہا":"ja raha",
"دیکھ لو":"dekh lo","سن لو":"sun lo","بتا دو":"bata do","بتا دیں":"bata dein","سمجھ آئی":"samajh ayi","ہیلو":"hello","انتظار":"intazar","فیصلہ":"faisla","فیصلہ کیا":"faisla kiya","ہیلو":"hello"}
_UR_CHARS={"ا":"a","آ":"aa","ب":"b","پ":"p","ت":"t","ٹ":"t","ث":"s","ج":"j","چ":"ch","ح":"h","خ":"kh",
"د":"d","ڈ":"d","ذ":"z","ر":"r","ڑ":"r","ز":"z","ژ":"zh","س":"s","ش":"sh","ص":"s","ض":"z","ط":"t",
"ظ":"z","ع":"a","غ":"gh","ف":"f","ق":"q","ک":"k","گ":"g","ل":"l","م":"m","ن":"n","ں":"n","و":"o",
"ہ":"h","ھ":"h","ء":"","ی":"i","ے":"e","ؤ":"o","ئ":"i","ۃ":"t","ٰ":"a","ً":"an","ٌ":"un","ٍ":"in",
"َ":"a","ُ":"u","ِ":"i","ّ":"","ْ":"","ٔ":"","ٓ":"","۔":".","؟":"?","،":",","؛":";","٪":"%"}
def _roman_word(w):
    if w in _UR_WORDS: return _UR_WORDS[w]
    if all(ord(c)<128 for c in w): return w
    out=""; chars=list(w)
    for i,c in enumerate(chars):
        if c=="و" and i>0 and chars[i-1] not in "اآ": out+="o"
        elif c=="ی" and i==len(chars)-1 and i>0: out+="i"
        elif c=="ے": out+="e"
        else: out+=_UR_CHARS.get(c,c)
    out=re.sub(r"(.)\1{2,}",r"\1\1",out)
    return out
def roman_urdu(text):
    # multi-word phrases first
    for ur,ro in sorted(_UR_WORDS.items(),key=lambda x:-len(x[0])):
        if " " in ur: text=text.replace(ur,ro)
    parts=re.split(r"(\s+)",text)
    return "".join(p if p.isspace() else _roman_word(p.strip("۔؟،"))+("." if p.endswith("۔") else "?" if p.endswith("؟") else "," if p.endswith("،") else "") for p in parts).strip()
# other languages: keep common English tech terms (post-replace translated forms)
_TECH_POST={
 "ar":[("اجتماع","meeting"),("تقرير","report"),("ميزانية","budget"),("بريد إلكتروني","email"),("ملف","file"),("رابط","link"),("شاشة","screen"),("كاميرا","camera"),("دردشة","chat"),("مشروع","project"),("عرض تقديمي","presentation"),("فريق","team"),("عميل","client"),("فيديو","video"),("صوت","audio"),("حاسوب","computer"),("هاتف","mobile"),("مشاركة","share")],
 "hi":[("बैठक","meeting"),("रिपोर्ट","report"),("बजट","budget"),("ईमेल","email"),("फ़ाइल","file"),("लिंक","link"),("स्क्रीन","screen"),("कैमरा","camera"),("चैट","chat"),("प्रोजेक्ट","project"),("प्रेज़ेंटेशन","presentation"),("टीम","team"),("क्लाइंट","client"),("वीडियो","video"),("ऑडियो","audio"),("कंप्यूटर","computer"),("मोबाइल","mobile"),("शेयर","share")],
 "ja":[("会議","meeting"),("レポート","report"),("予算","budget"),("メール","email"),("ファイル","file"),("リンク","link"),("画面","screen"),("カメラ","camera"),("チャット","chat"),("プロジェクト","project"),("プレゼンテーション","presentation"),("チーム","team"),("クライアント","client"),("ビデオ","video"),("音声","audio"),("共有","share")],
 "es":[("reunión","meeting"),("informe","report"),("presupuesto","budget"),("correo electrónico","email"),("archivo","file"),("enlace","link"),("pantalla","screen"),("cámara","camera"),("chat","chat"),("proyecto","project"),("presentación","presentation"),("equipo","team"),("cliente","client"),("compartir","share")],
 "fr":[("réunion","meeting"),("rapport","report"),("budget","budget"),("e-mail","email"),("fichier","file"),("lien","link"),("écran","screen"),("caméra","camera"),("projet","project"),("présentation","presentation"),("équipe","team"),("partager","share")],
 "de":[("Besprechung","meeting"),("Bericht","report"),("Budget","budget"),("E-Mail","email"),("Datei","file"),("Link","link"),("Bildschirm","screen"),("Kamera","camera"),("Projekt","project"),("Präsentation","presentation"),("Team","team"),("teilen","share")],
}
def style_translation(out,target,roman_hint=""):
    """Return (caption_text, spoken_text). Urdu caption = Roman Urdu mix;
    spoken = natural Urdu script. Others: colloquial with English tech terms."""
    if target=="ur":
        spoken=out
        for a,b in _UR_SPOKEN: spoken=spoken.replace(a,b)
        spoken=spoken.replace("kaam","کام")
        if roman_hint and re.search(r"[A-Za-z]",roman_hint):
            cap=roman_hint
            for a,b in [("barah-e-karam","please"),("barah e karam","please"),("barah karm","please"),
                        ("barah-e-karm","please"),("aaghaz","shuru"),("ikhtitam","khatam"),
                        ("mulaqat","meeting"),("ajalas","meeting"),("ijlas","meeting"),("ajlas","meeting"),
                        ("khulasa","summary"),("paigham","message"),("dastaveez","document"),
                        ("taakheer","dair"),("helo","hello"),("majhe","mujhe"),("apani","apni"),
                        ("kise","kaise"),("hen","hain"),("jalsah","meeting"),("jalsa","meeting"),
                        ("sharo","shuru"),("baraye maharbani","please"),("baraye meharbani","please"),
                        ("maharbani","please"),("meharbani","please"),("bhejen","bhej dein"),
                        ("tyar","tayyar"),("karin","karein"),("bhegen","bhej dein"),("bhejein","bhej dein"),
                        ("parizntation","presentation"),("peshkash","presentation"),("peshakash","presentation")]:
                cap=re.sub(r"\b"+re.escape(a)+r"\b",b,cap,flags=re.I)
            # ensure English tech terms from spoken replacements appear in caption
            for a,b in _UR_SPOKEN:
                if b.isascii() and a in out: cap=re.sub(r"\b"+re.escape(roman_urdu(a))+r"\b",b,cap,flags=re.I)
        else:
            cap=roman_urdu(spoken)
        return cap,spoken
    text=out
    for a,b in _TECH_POST.get(target,[]): text=text.replace(a,b)
    return text,text
def translate_sync(text,target):
    # Optional owner key in server env only (never sent to frontend)
    gkey=os.environ.get("GOOGLE_TRANSLATE_API_KEY")
    if gkey:
        try:
            body=json.dumps({"q":text,"target":target,"format":"text"}).encode()
            req=urllib.request.Request(f"https://translation.googleapis.com/language/translate/v2?key={gkey}",data=body,headers={"Content-Type":"application/json"})
            d=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())["data"]["translations"][0]
            return d["translatedText"],d.get("detectedSourceLanguage","auto"),"online",""
        except Exception: pass
    libre=os.environ.get("LIBRETRANSLATE_URL")
    if libre:
        try:
            body=json.dumps({"q":text,"source":"auto","target":target,"api_key":os.environ.get("LIBRETRANSLATE_API_KEY","")}).encode()
            req=urllib.request.Request(libre.rstrip("/")+"/translate",data=body,headers={"Content-Type":"application/json"})
            d=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())
            det=d.get("detectedLanguage",{}).get("language","auto") if isinstance(d.get("detectedLanguage"),dict) else "auto"
            return d["translatedText"],det,"online",""
        except Exception: pass
    # Keyless chain: Google gtx -> MyMemory
    q=urllib.parse.quote(text)
    url=f"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl={target}&dt=t&dt=rm&q={q}"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0"})
        data=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())
        out="".join(seg[0] for seg in data[0] if seg and seg[0])
        roman=""
        for seg in data[0]:
            if seg and not seg[0]:
                for cand in seg[1:]:
                    if isinstance(cand,str) and cand and all(ord(c)<128 for c in cand): roman=cand
        detected=data[2] if len(data)>2 else "auto"
        if out: return out,detected,"online",roman
    except Exception: pass
    try:
        url2=f"https://api.mymemory.translated.net/get?q={q}&langpair=autodetect|{target}"
        data=json.loads(urllib.request.urlopen(url2,timeout=4).read().decode())
        out=data["responseData"]["translatedText"]
        if out and "MYMEMORY WARNING" not in out: return out,detect_local(text),"online",""
    except Exception: pass
    return text,detect_local(text),"unavailable",""

_translate_cache={}; _translate_inflight={}
@app.post("/api/translate")
async def translate(req: Request):
    b=await req.json(); text=(b.get("text") or "").strip(); target=(b.get("target") or "ur").split("-")[0]
    if not text: return {"translated":"","detected":"auto"}
    key=(target,text)
    if key in _translate_cache: return _translate_cache[key]
    task=_translate_inflight.get(key)
    if task is None:
        async def run():
            out,det,src,roman=await asyncio.to_thread(translate_sync,text,target)
            cap,spoken=style_translation(out,target,roman) if src=="online" else (out,out)
            return {"translated":cap,"spoken":spoken,"detected":det,"detectedName":LANGS.get(det,det),"source":src}
        task=asyncio.ensure_future(run()); _translate_inflight[key]=task
    try:
        result=await task
    finally:
        _translate_inflight.pop(key,None)
    if result.get("source")=="online":
        _translate_cache[key]=result
        if len(_translate_cache)>500: _translate_cache.pop(next(iter(_translate_cache)))
    return result

VOICES={"ur":"ur-PK-UzmaNeural","en":"en-US-AriaNeural","ja":"ja-JP-NanamiNeural","es":"es-ES-ElviraNeural","ar":"ar-SA-ZariyahNeural","hi":"hi-IN-SwaraNeural","fr":"fr-FR-DeniseNeural","de":"de-DE-KatjaNeural","zh":"zh-CN-XiaoxiaoNeural","ko":"ko-KR-SunHiNeural","tr":"tr-TR-EmelNeural","fa":"fa-IR-DilaraNeural","ru":"ru-RU-SvetlanaNeural","it":"it-IT-ElsaNeural","pt":"pt-BR-FranciscaNeural","bn":"bn-IN-TanishaaNeural"}
async def _tts_first_chunk(text,lang):
    import edge_tts
    comm=edge_tts.Communicate(text,VOICES.get(lang,"en-US-AriaNeural"))
    stream=comm.stream(); first=b""
    async for chunk in stream:
        if chunk["type"]=="audio" and chunk["data"]:
            first=chunk["data"]; break
    return first,stream
@app.get("/api/tts")
async def tts_stream(text: str = "", lang: str = "ur"):
    text=(text or "").strip()[:500]; lang=(lang or "ur").split("-")[0]
    if not text: return JSONResponse({"error":"No text."},400)
    try:
        first,stream=await _tts_first_chunk(text,lang)  # peek so failures still return 503 for browser fallback
        if not first: raise RuntimeError("no audio")
        async def gen():
            yield first
            async for chunk in stream:
                if chunk["type"]=="audio": yield chunk["data"]
        return StreamingResponse(gen(),media_type="audio/mpeg",headers={"Cache-Control":"no-store"})
    except Exception:
        return JSONResponse({"error":"Voice unavailable right now.","fallback":"browser"},503)
@app.post("/api/tts")
async def tts(req: Request):
    b=await req.json(); text=(b.get("text") or "").strip()[:500]; lang=(b.get("lang") or "ur").split("-")[0]
    if not text: return JSONResponse({"error":"No text."},400)
    try:
        first,stream=await _tts_first_chunk(text,lang); audio=first
        async for chunk in stream:
            if chunk["type"]=="audio": audio+=chunk["data"]
        if audio: return Response(audio,media_type="audio/mpeg")
    except Exception: pass
    return JSONResponse({"error":"Voice unavailable right now.","fallback":"browser"},503)

# ---------- AI Agent (performs work from transcript; optional LLM key in env) ----------
ACTION_WORDS=["will","must","need","please","send","prepare","finish","complete","deadline","tomorrow","karna","bhejna","tayyar","debe","deben","enviar","preparar","يجب","أرسل","حضّر","する","送る","準備"]
DECISION_WORDS=["decided","agreed","final","confirm","approved","manzoor","決定","同意","acordado","decidido","اتفقنا","قررنا"]
def _clean_lines(transcript):
    lines=[]; seen=set()
    for l in transcript or []:
        text=(l.get("text") or "").strip()
        if not text: continue
        key=(l.get("name",""),text,l.get("ts"))
        if l.get("id") and l["id"] in seen: continue
        if l.get("id"): seen.add(l["id"])
        lines.append({"name":l.get("name") or "Speaker","text":text,"kind":l.get("kind","speech")})
    return lines
def _action_items(lines):
    items=[]
    for l in lines:
        t=l["text"]; low=t.lower()
        if any(w in low for w in ACTION_WORDS):
            owner=None
            m=re.match(r"^([A-Z][a-zA-Z]+)\s+(will|must|should|needs to)\b",t)
            if m: owner=m.group(1)
            m2=re.search(r"\bplease\s+([A-Z][a-zA-Z]+)\b",t)
            if not owner and m2: owner=m2.group(1)
            if not owner and re.search(r"\b(I|main|mein)\s+(will|karunga|karungi)\b",t): owner=l["name"]
            when=None
            for w in ["today","tomorrow","tonight","kal","aaj","deadline","by friday","by monday","next week"]:
                if w in low: when=w; break
            items.append({"owner":owner or "Not mentioned","task":t,"saidBy":l["name"],"when":when})
    return items
def agent_local(task,transcript,question=""):
    lines=_clean_lines(transcript)[-80:]
    texts=[f"{l['name']}: {l['text']}" for l in lines]
    if not lines: return "Abhi meeting mein koi baat record nahi hui. Pehle kuch bolen ya chat karen, phir main summary bana dunga."
    participants=sorted(set(l["name"] for l in lines))
    if task in ("keypoints","decisions","topic"):
        if task=="topic":
            recent=[l["text"] for l in lines[-6:]]
            return "Abhi ki discussion ka topic:\n" + "\n".join(f"• {t}" for t in recent)
        if task=="decisions":
            dec=[t for t in texts if any(w in t.lower() for w in DECISION_WORDS)]
            return "Decisions:\n"+("\n".join(f"• {d}" for d in dec) if dec else "• Abhi koi final decision record nahi hua.")
        seen=set(); key=[]
        for l in lines:
            norm=re.sub(r"\W+","",l["text"].lower())
            if norm in seen or len(l["text"])<12: continue
            seen.add(norm); key.append(f"{l['name']}: {l['text']}")
        return "Key points:\n"+("\n".join(f"• {k}" for k in key[:12]) if key else "• (short meeting)")
    if task=="action":
        items=_action_items(lines)
        if not items: return "Action items:\n• Koi wazeh action item nahi mila. Jab koi kaam assign hoga (kis ne, kya, kab tak), main yahan likh dunga."
        out=["Action items:"]
        for i,it in enumerate(items,1):
            out.append(f"{i}. {it['task']}")
            out.append(f"   Owner: {it['owner']}  |  Said by: {it['saidBy']}"+(f"  |  When: {it['when']}" if it["when"] else ""))
        return "\n".join(out)
    if task=="explain":
        q=(question or "").lower(); words=[w for w in re.findall(r"\w+",q) if len(w)>3]
        hits=[t for t in texts if words and any(w in t.lower() for w in words)]
        recent=texts[-5:]
        chosen=hits[-5:] if hits else recent
        return ("Is point ki wazahat:\n"
                +"\n".join(f"• {h}" for h in chosen)
                +"\n\nSimple matlab: upar wali baat meeting ke isi hisse se li gayi hai. Agar koi lafz samajh na aye to woh lafz likh kar dobara pooch len, main usi line se samjha dunga.")
    if task in ("summary","report"):
        # key points: longest informative lines, de-duplicated, in meeting order
        seen=set(); key=[]
        for l in lines:
            norm=re.sub(r"\W+","",l["text"].lower())
            if norm in seen or len(l["text"])<12: continue
            seen.add(norm); key.append(f"{l['name']}: {l['text']}")
        key=key[:12]
        decisions=[t for t in texts if any(w in t.lower() for w in DECISION_WORDS)]
        items=_action_items(lines)
        summary=("Meeting Summary\n"+"="*28
                 +f"\nParticipants: {', '.join(participants)}"
                 +f"\nTotal lines recorded: {len(lines)} (speech + chat, all participants)"
                 +"\n\nKey points:\n"+("\n".join(f"• {k}" for k in key) if key else "• (short meeting)")
                 +"\n\nDecisions:\n"+("\n".join(f"• {d}" for d in decisions[:6]) if decisions else "• Koi final decision record nahi hua.")
                 +"\n\nAction items:\n"+("\n".join(f"• [{it['owner']}] {it['task']}" for it in items) if items else "• Koi wazeh action item nahi mila."))
        if task=="summary":
            if question:
                q=question.lower(); hits=[t for t in texts if any(w in t.lower() for w in q.split() if len(w)>3)]
                if hits: return "Meeting mein is baray mein ye kaha gaya:\n" +"\n".join(f"• {h}" for h in hits[:6])+"\n\n"+summary
            return summary
        return ("CrossTalk Meeting Report\n"+"="*28+"\n"+summary.split("\n",2)[-1]
                +"\n\nFull transcript (all participants):\n" +"\n".join(texts))
    return agent_local("summary",transcript,question)


# ---------- LLM brain (Groq, then Gemini on auth failure; rule-based fallback) ----------
_agent_diag={"last_error":"none","model":os.environ.get("GROQ_LLM_MODEL","openai/gpt-oss-120b"),
             "provider":"none","groq_last_error":"none","gemini_last_error":"none",
             "groq_http_code":None,"gemini_http_code":None,
             "gemini_model":os.environ.get("GEMINI_MODEL") or "gemini-3.5-flash-lite"}
def _env_key(name):
    return os.environ.get(name,"").strip().strip('"').strip("'")
def _agent_prompts(task,transcript,question,hear):
    lines=_clean_lines(transcript)[-80:]
    transcript_text="\n".join(f"{l['name']}: {l['text']}" for l in lines) or "(no meeting transcript yet)"
    style=("Reply in Roman Urdu mixed with common English words, natural spoken style, not pure formal Urdu."
           if hear=="ur" else f"Reply in the user's language ({LANGS.get(hear,hear)}), natural style, keep common English technical terms.")
    system=("You are CrossTalk AI Agent, a helpful assistant like ChatGPT inside a multilingual meeting app. "
            "You can answer general knowledge questions AND questions about the live meeting using the shared transcript below. "
            "Never invent meeting facts that are not in the transcript; say clearly if something was not discussed. "
            "Be clear and useful. Answer directly and concisely (a short paragraph) unless the user asks for detail, a summary or a report. "+style)
    if task=="summary":
        user="Summarize this meeting: main points, decisions, and anything important.\n\nTranscript:\n"+transcript_text
    elif task=="action":
        user="Extract action items from this meeting as a numbered list with owner and deadline if mentioned. If none, say so.\n\nTranscript:\n"+transcript_text
    elif task=="keypoints":
        user="Extract the key points of this meeting as short bullets. Only facts from the transcript.\n\nTranscript:\n"+transcript_text
    elif task=="decisions":
        user="List every decision made in this meeting, who agreed, and any deadline. If none, say so clearly.\n\nTranscript:\n"+transcript_text
    elif task=="topic":
        user="What is the current discussion topic? Answer in 2-3 lines using the latest part of the transcript.\n\nTranscript:\n"+transcript_text
    elif task=="report":
        user=("Write a professional meeting report: title, participants, summary, key points, decisions, action items, "
              "then the full transcript at the end.\n\nTranscript:\n"+transcript_text)
    else:  # explain / ask: general info or meeting point
        user=(f"Question: {question or 'Explain the last point discussed.'}\n\n"
              "If the question is about the meeting, answer from the transcript and explain simply. "
              "If it is a general question, answer it directly with full information.\n\nTranscript:\n"+transcript_text)
    return system,user
def _agent_limits(task):
    return {"explain":(700,15),"summary":(900,20),"action":(700,20),"report":(1600,25),
            "keypoints":(700,20),"decisions":(700,20),"topic":(300,15)}.get(task,(900,20))
def _groq_llm(system,user,task="explain"):
    key=_env_key("GROQ_API_KEY")
    if not key: _agent_diag["groq_last_error"]="auth"; return None
    base=os.environ.get("GROQ_BASE_URL","https://api.groq.com/openai/v1").rstrip("/")
    models=[os.environ.get("GROQ_LLM_MODEL","openai/gpt-oss-120b"),"openai/gpt-oss-20b"]
    for i,model in enumerate(models):
        body=json.dumps({"model":model,
            "messages":[{"role":"system","content":system},{"role":"user","content":user}],
            "temperature":0.4,"max_tokens":_agent_limits(task)[0]}).encode()
        req=urllib.request.Request(base+"/chat/completions",data=body,
            headers={"Content-Type":"application/json","Authorization":"Bearer "+key})
        try:
            d=json.loads(urllib.request.urlopen(req,timeout=_agent_limits(task)[1]).read().decode())
        except urllib.error.HTTPError as e:
            cat="auth" if e.code in (401,403) else "rate" if e.code==429 else "model" if e.code in (400,404) else "network"
            _agent_diag["groq_last_error"]=cat; _agent_diag["groq_http_code"]=e.code
            print(f"[agent] groq http {e.code} category={cat} model={model}",flush=True)
            if cat=="model" and i==0: continue
            raise
        except Exception as e:
            _agent_diag["groq_last_error"]="network"; _agent_diag["groq_http_code"]=None
            print(f"[agent] groq network error {type(e).__name__}",flush=True); raise
        _agent_diag["groq_last_error"]="none"; _agent_diag["groq_http_code"]=200
        _agent_diag["model"]=model; _agent_diag["provider"]="groq"
        out=d["choices"][0]["message"]["content"].strip()
        return out or None
    return None
def _gemini_llm(system,user,task="explain"):
    key=_env_key("GEMINI_API_KEY")
    if not key: _agent_diag["gemini_last_error"]="auth"; _agent_diag["gemini_http_code"]=None; return None
    # Fastest first: flash-lite is proven working live; heavier models are backup only.
    env_model=os.environ.get("GEMINI_MODEL","").strip()
    chain=([env_model] if env_model else [])+["gemini-3.5-flash-lite","gemini-3.8-flash","gemini-flash-latest"]
    models=list(dict.fromkeys(m for m in chain if m))
    tokens,timeout=_agent_limits(task)
    for i,model in enumerate(models):
        last=(i==len(models)-1)
        for thinking in (True,False):  # minimal thinking = faster; strip it if a model rejects it
            gen={"maxOutputTokens":tokens}
            if thinking: gen["thinkingConfig"]={"thinkingLevel":"minimal"}
            body=json.dumps({"systemInstruction":{"parts":[{"text":system}]},
                "contents":[{"role":"user","parts":[{"text":user}]}],
                "generationConfig":gen}).encode()
            req=urllib.request.Request(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                data=body,headers={"Content-Type":"application/json","x-goog-api-key":key})
            try:
                d=json.loads(urllib.request.urlopen(req,timeout=timeout).read().decode())
            except urllib.error.HTTPError as e:
                detail=""
                try: detail=e.read().decode(errors="ignore")
                except Exception: pass
                if e.code in (401,403) or "API_KEY_INVALID" in detail or "API key not valid" in detail: cat="auth"
                elif e.code==429: cat="rate"
                elif e.code in (400,404): cat="model"
                else: cat="network"
                _agent_diag["gemini_last_error"]=cat; _agent_diag["gemini_http_code"]=e.code
                _agent_diag["gemini_model"]=model; _agent_diag["provider"]="gemini"
                print(f"[agent] gemini http {e.code} category={cat} model={model} thinking={thinking}",flush=True)
                if e.code==400 and thinking: continue  # same model, no thinkingConfig
                if cat in ("model","rate","network") and not last: break  # next model
                raise
            except Exception as e:
                _agent_diag["gemini_last_error"]="network"; _agent_diag["gemini_http_code"]=None
                _agent_diag["gemini_model"]=model; _agent_diag["provider"]="gemini"
                print(f"[agent] gemini network error {type(e).__name__} model={model}",flush=True)
                if not last: break
                raise
            parts=(((d.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
            out="".join(part.get("text","") for part in parts).strip()
            if out:
                _agent_diag["gemini_last_error"]="none"; _agent_diag["gemini_http_code"]=200
                _agent_diag["gemini_model"]=model; _agent_diag["provider"]="gemini"
                return out
            _agent_diag["gemini_last_error"]="model"; _agent_diag["gemini_http_code"]=200
            _agent_diag["gemini_model"]=model; _agent_diag["provider"]="gemini"
            break  # empty answer: next model
    return None
def agent_llm(task,transcript,question="",hear="ur"):
    system,user=_agent_prompts(task,transcript,question,hear)
    groq_key=_env_key("GROQ_API_KEY"); gemini_key=_env_key("GEMINI_API_KEY")
    if groq_key:
        try:
            out=_groq_llm(system,user,task)
            if out: _agent_diag["last_error"]="none"; return out
        except Exception:
            if _agent_diag["groq_last_error"]!="auth" or not gemini_key:
                _agent_diag["last_error"]=_agent_diag["groq_last_error"]; raise
            print("[agent] groq auth failed, trying gemini",flush=True)
    if gemini_key:
        try:
            out=_gemini_llm(system,user,task)
            if out: _agent_diag["last_error"]="none"; return out
        except Exception:
            _agent_diag["last_error"]=_agent_diag["gemini_last_error"]; raise
    _agent_diag["last_error"]="auth"
    return None

@app.get("/api/agent/status")
def agent_status():
    key=_env_key("GROQ_API_KEY"); gkey=_env_key("GEMINI_API_KEY")
    return {"key_present":bool(key),"key_looks_valid":key.startswith("gsk_") and len(key)>20,
            "gemini_key_present":bool(gkey),
            "model":_agent_diag["model"],"gemini_model":_agent_diag["gemini_model"],
            "provider":_agent_diag["provider"],"last_error":_agent_diag["last_error"],
            "groq_last_error":_agent_diag["groq_last_error"],
            "gemini_last_error":_agent_diag["gemini_last_error"],
            "groq_http_code":_agent_diag["groq_http_code"],
            "gemini_http_code":_agent_diag["gemini_http_code"]}

@app.post("/api/agent")
async def agent(req: Request, authorization: str = Header(default="")):
    user=auth_user(authorization); b=await req.json()
    task=b.get("task","summary"); transcript=b.get("transcript") or []; question=b.get("question","")
    code_key=norm_code(b.get("code") or "")
    shared=[]
    if code_key in meetings: shared=meetings[code_key].get("transcript",[])
    elif code_key in archived_transcripts: shared=archived_transcripts[code_key]
    if shared:  # server copy has BOTH sides (speech+chat); merge any client-only lines
        ids={e.get("id") for e in shared}
        extra=[l for l in transcript if l.get("id") not in ids and (l.get("name"),l.get("text")) not in {(e.get("name"),e.get("text")) for e in shared}]
        transcript=list(shared)+extra
    result=None; brain="builtin"
    try:
        result=await asyncio.to_thread(agent_llm,task,transcript,question,(b.get("hear") or "ur").split("-")[0])
        if result: brain="llm"
    except Exception:
        result=None
    if not result:
        if task=="explain" and question and not _clean_lines(transcript):
            result=("Abhi mera full AI brain connect nahi hai (backend key baqi hai), is liye general sawalon ke jawab abhi nahi de sakta. "
                    "Meeting ke andar jo baat hogi, us ka summary, action items aur report main abhi bhi bana dunga.")
        else:
            result=agent_local(task,transcript,question)
    saved=None
    if task in ("report","summary","action","keypoints","decisions"):
        name=f"CrossTalk-{task}-{time.strftime('%Y%m%d-%H%M%S')}.txt"; path=UPLOADS/f"{user['id']}-{name}"
        data=result.encode("utf-8")
        try: path.write_bytes(data)
        except Exception: pass
        saved=qexec("INSERT INTO files(user_id,name,path,size,created,kind,content) VALUES(?,?,?,?,?,?,?)",
                    (user["id"],name,str(path),len(data),time.time(),task,data),ret_id=True)
    return {"result":result,"savedFileId":saved,"brain":brain}

# ---------- history & files ----------
@app.post("/api/history")
async def save_history(req: Request, authorization: str = Header(default="")):
    user=auth_user(authorization); b=await req.json()
    # dedupe: same user+code saved twice within 2 minutes = same meeting end
    recent=qexec("SELECT id FROM history WHERE user_id=? AND code=? AND ended>? ORDER BY ended DESC",
                 (user["id"],b.get("code",""),time.time()-120),one=True)
    if recent: return {"id":recent["id"],"deduped":True}
    hid=qexec("INSERT INTO history(user_id,code,title,ended,duration,participants,transcript,recorded,summary) VALUES(?,?,?,?,?,?,?,?,?)",
        (user["id"],b.get("code",""),b.get("title","Meeting"),time.time(),int(b.get("duration",0)),
         json.dumps(b.get("participants",[])),json.dumps(b.get("transcript",[])),
         1 if b.get("recorded") else 0,b.get("summary","")),ret_id=True)
    return {"id":hid}
@app.get("/api/history")
def history(authorization: str = Header(default="")):
    user=auth_user(authorization)
    rows=qexec("SELECT * FROM history WHERE user_id=? ORDER BY ended DESC LIMIT 50",(user["id"],))
    return [{"id":r["id"],"code":r["code"],"title":r["title"],"ended":r["ended"],"duration":r["duration"],
             "participants":json.loads(r["participants"] or "[]"),"transcript":json.loads(r["transcript"] or "[]"),
             "recorded":bool(r["recorded"]),"summary":r.get("summary") or ""} for r in rows]
@app.delete("/api/history/{hid}")
def del_history(hid:int, authorization: str = Header(default="")):
    user=auth_user(authorization); qexec("DELETE FROM history WHERE id=? AND user_id=?",(hid,user["id"])); return {"ok":True}
@app.post("/api/files")
async def upload(file: UploadFile = File(...), authorization: str = Header(default="")):
    user=auth_user(authorization); data=await file.read()
    if len(data)>25*1024*1024: return JSONResponse({"error":"File is too large (max 25 MB)."},400)
    safe=re.sub(r"[^A-Za-z0-9._-]","_",file.filename or "file"); path=UPLOADS/f"{user['id']}-{int(time.time())}-{safe}"
    try: path.write_bytes(data)
    except Exception: pass
    fid=qexec("INSERT INTO files(user_id,name,path,size,created,kind,content) VALUES(?,?,?,?,?,?,?)",
              (user["id"],file.filename,str(path),len(data),time.time(),"upload",data),ret_id=True)
    return {"id":fid,"name":file.filename,"size":len(data)}
@app.get("/api/files")
def files(authorization: str = Header(default="")):
    user=auth_user(authorization)
    return qexec("SELECT id,name,size,created,kind FROM files WHERE user_id=? ORDER BY created DESC",(user["id"],))
@app.get("/api/files/{fid}")
def download(fid:int, authorization: str = Header(default="")):
    user=auth_user(authorization)
    r=qexec("SELECT * FROM files WHERE id=? AND user_id=?",(fid,user["id"]),one=True)
    if not r: raise HTTPException(404,"File not found.")
    content=r.get("content")
    if content:
        return Response(bytes(content),media_type=mimetypes.guess_type(r["name"])[0] or "application/octet-stream",
                        headers={"Content-Disposition":f'attachment; filename="{r["name"]}"'})
    if r.get("path") and Path(r["path"]).exists():
        return FileResponse(r["path"],filename=r["name"],media_type=mimetypes.guess_type(r["name"])[0] or "application/octet-stream")
    raise HTTPException(404,"File not found.")
@app.delete("/api/files/{fid}")
def del_file(fid:int, authorization: str = Header(default="")):
    user=auth_user(authorization)
    r=qexec("SELECT * FROM files WHERE id=? AND user_id=?",(fid,user["id"]),one=True)
    if r:
        try: Path(r["path"]).unlink(missing_ok=True)
        except Exception: pass
        qexec("DELETE FROM files WHERE id=?",(fid,))
    return {"ok":True}

# ---------- meetings signalling ----------
meetings={}  # code -> {host:id, peers:{...}, transcript:[shared entries]}
archived_transcripts={}  # code -> transcript kept after meeting ends (agent/history)
RECONNECT_GRACE=180  # seconds a dropped peer (minimize/network) may rejoin same meeting
def norm_code(c): return re.sub(r"[^A-Z0-9]","",(c or "").upper())
@app.post("/api/meetings/create")
def create_meeting(authorization: str = Header(default="")):
    auth_user(authorization)
    for _ in range(50):
        code="-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(3)) for _ in range(2))
        if norm_code(code) not in meetings:
            meetings[norm_code(code)]={"host":None,"peers":{},"created":time.time(),"transcript":[]}
            return {"code":code}
    raise HTTPException(500,"Could not create meeting.")
@app.get("/api/meetings/{code}/exists")
def exists(code:str): return {"exists":norm_code(code) in meetings}

async def send(peer,msg):
    if not peer or peer.get("ws") is None: return
    try: await peer["ws"].send_json(msg)
    except Exception: pass
def add_transcript(m,name,text,kind):
    text=(text or "").strip()
    if not text: return None
    now=time.time()
    for e in reversed(m.get("transcript",[])[-8:]):  # duplicate final line within 4s
        if e["name"]==name and e["text"]==text and e["kind"]==kind and now-e.get("ts",0)<4: return e
    entry={"id":secrets.token_hex(6),"name":name,"text":text,"kind":kind,"ts":now}
    m.setdefault("transcript",[]).append(entry)
    return entry
def roster(m):
    return [{"id":pid,"name":p["name"],"hear":p["hear"],"muted":p["muted"],"hand":p["hand"],"host":p["host"],"online":p.get("ws") is not None} for pid,p in m["peers"].items() if p["admitted"]]
async def broadcast(m,msg,exclude=None):
    # parallel fan-out: one slow peer never delays lines to everyone else
    await asyncio.gather(*[send(p,msg) for pid,p in list(m["peers"].items())
                           if p["admitted"] and pid!=exclude],return_exceptions=True)

@app.websocket("/ws/{code}")
async def ws(websocket: WebSocket, code: str):
    await websocket.accept(); key=norm_code(code)
    m=meetings.get(key)
    if not m:
        await websocket.send_json({"type":"not_found","message":"Meeting not found. Please check the code and try again."}); await websocket.close(); return
    peer_id=None; explicit_leave=False
    try:
        while True:
            msg=await websocket.receive_json(); t=msg.get("type")
            if t in ("create","join"):
                peer_id=msg.get("clientId") or secrets.token_hex(6)
                is_host=(t=="create")
                if is_host and m["host"] and m["host"]!=peer_id:
                    await websocket.send_json({"type":"error","message":"Meeting already has a host."}); continue
                existing=m["peers"].get(peer_id)
                admitted=is_host or (existing["admitted"] if existing else False)
                if existing and existing.get("host"): is_host=True  # reconnecting host keeps host role
                m["peers"][peer_id]={"ws":websocket,"name":msg.get("name") or "Guest","hear":msg.get("hear","ur"),"muted":bool(msg.get("muted")),"hand":False,"admitted":admitted,"host":is_host}
                if is_host:
                    m["host"]=peer_id
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m),"transcript":m.get("transcript",[])})
                    await broadcast(m,{"type":"roster","roster":roster(m)},exclude=peer_id)
                    # guests who arrived before the host: surface their requests now
                    for pid,p in list(m["peers"].items()):
                        if not p["admitted"] and pid!=peer_id:
                            await websocket.send_json({"type":"join_request","id":pid,"name":p["name"],"hear":p["hear"]})
                elif admitted:
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m),"transcript":m.get("transcript",[])})
                else:
                    await websocket.send_json({"type":"waiting","message":"Waiting for the host to let you in..."})
                    host=m["peers"].get(m["host"] or "")
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":m["peers"][peer_id]["name"],"hear":m["peers"][peer_id]["hear"]})
                    # host created the code but may not be connected yet: guest stays
                    # in the waiting room; ping_status re-sends the request.
                    else: await websocket.send_json({"type":"waiting","message":"Waiting for the host to let you in..."})
                continue
            if not peer_id or peer_id not in m["peers"]: continue
            me=m["peers"][peer_id]
            if t=="ping_status":  # guest retry / ack handshake
                if me["admitted"]: await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m),"transcript":m.get("transcript",[])})
                else:
                    host=m["peers"].get(m["host"] or "")
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":me["name"],"hear":me["hear"]})
            elif t=="admit" and me["host"]:
                g=m["peers"].get(msg.get("id") or "")
                if g:
                    g["admitted"]=True
                    await send(g,{"type":"admitted","code":code,"you":msg.get("id"),"roster":roster(m),"transcript":m.get("transcript",[])})
                    await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="decline" and me["host"]:
                g=m["peers"].pop(msg.get("id") or "",None)
                if g: await send(g,{"type":"declined","message":"The host declined your request."})
            elif t=="admitted_ack":
                await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t in ("chat","line","hand","mute_state","hear","signal","file_share") and me["admitted"]:
                if t=="hand": me["hand"]=bool(msg.get("hand"))
                if t=="mute_state": me["muted"]=bool(msg.get("muted"))
                if t=="hear": me["hear"]=msg.get("hear",me["hear"])
                out=dict(msg); out["from"]=peer_id; out["name"]=me["name"]
                entry=None
                if t=="chat": entry=add_transcript(m,me["name"],msg.get("text"),"chat")
                if t=="line" and (msg.get("final") or (not msg.get("interim") and not msg.get("chunk"))):
                    entry=add_transcript(m,me["name"],msg.get("full") or msg.get("text"),"speech")
                if entry:
                    out["entry"]=entry
                    await websocket.send_json({"type":"transcript_entry","entry":entry})
                if t=="signal" and msg.get("to") in m["peers"]:
                    await send(m["peers"][msg["to"]],out)
                else:
                    await broadcast(m,out,exclude=peer_id)
                    if t in ("hand","mute_state","hear"): await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="host_mute" and me["host"]:
                g=m["peers"].get(msg.get("id") or "")
                if g: g["muted"]=True; await send(g,{"type":"force_mute"}); await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="host_remove" and me["host"]:
                g=m["peers"].pop(msg.get("id") or "",None)
                if g: await send(g,{"type":"removed","message":"The host removed you from the meeting."})
                await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="leave":
                explicit_leave=True
                break
    except WebSocketDisconnect:
        pass
    finally:
        if peer_id and key in meetings:
            peer=m["peers"].get(peer_id)
            if peer is not None and peer.get("ws") is websocket:
                if explicit_leave:
                    was_host=peer.get("host")
                    m["peers"].pop(peer_id,None)
                    if was_host:
                        archived_transcripts[key]=list(m.get("transcript",[]))
                        await broadcast(m,{"type":"ended","message":"The host ended the meeting."})
                        meetings.pop(key,None)
                    else:
                        await broadcast(m,{"type":"roster","roster":roster(m)})
                else:
                    # Minimize / app-switch / network drop: keep the seat (and host role)
                    # so the same clientId can reconnect into the SAME meeting.
                    peer["ws"]=None; peer["dropped_at"]=time.time()
                    await broadcast(m,{"type":"roster","roster":roster(m)})
                    async def _expire(pid=peer_id,k=key):
                        await asyncio.sleep(RECONNECT_GRACE)
                        mm=meetings.get(k)
                        if not mm: return
                        pp=mm["peers"].get(pid)
                        if pp is not None and pp.get("ws") is None:
                            was_host=pp.get("host"); mm["peers"].pop(pid,None)
                            if was_host:
                                archived_transcripts[k]=list(mm.get("transcript",[]))
                                await broadcast(mm,{"type":"ended","message":"The host ended the meeting."})
                                meetings.pop(k,None)
                            else:
                                await broadcast(mm,{"type":"roster","roster":roster(mm)})
                    asyncio.ensure_future(_expire())

# frontend
FRONT=BASE/"frontend"
if FRONT.exists(): app.mount("/",StaticFiles(directory=str(FRONT),html=True),name="static")
