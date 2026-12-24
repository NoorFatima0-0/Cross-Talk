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

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,name TEXT,pass TEXT);
    CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY,user_id INTEGER);
    CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,user_id INTEGER,code TEXT,title TEXT,ended REAL,duration INTEGER,participants TEXT,transcript TEXT,recorded INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY,user_id INTEGER,name TEXT,path TEXT,size INTEGER,created REAL,kind TEXT);
    """)
    if not c.execute("SELECT id FROM users WHERE email='demo@crosstalk.app'").fetchone():
        c.execute("INSERT INTO users(email,name,pass) VALUES(?,?,?)", ("demo@crosstalk.app","Noor",hashpw("demo1234")))
    c.commit(); c.close()

def hashpw(p, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"
def checkpw(p, stored):
    try: return secrets.compare_digest(hashpw(p, stored.split("$")[0]), stored)
    except Exception: return False
init()

def auth_user(authorization=""):
    tok = authorization.replace("Bearer ","").strip()
    c = db(); r = c.execute("SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?", (tok,)).fetchone(); c.close()
    if not r: raise HTTPException(401, "Please log in again.")
    return dict(r)

@app.get("/api/health")
def health(): return {"ok": True, "app": "CrossTalk", "time": time.time()}

@app.post("/api/auth/signup")
async def signup(req: Request):
    b = await req.json(); email=(b.get("email") or "").strip().lower(); name=(b.get("name") or "").strip(); pw=b.get("password") or ""
    if not name: return JSONResponse({"error":"Please enter your name."},400)
    if "@" not in email: return JSONResponse({"error":"Please enter a valid email address."},400)
    if len(pw)<6: return JSONResponse({"error":"Password must be at least 6 characters."},400)
    c=db()
    try: cur=c.execute("INSERT INTO users(email,name,pass) VALUES(?,?,?)",(email,name,hashpw(pw))); c.commit(); uid=cur.lastrowid
    except sqlite3.IntegrityError: return JSONResponse({"error":"Account already exists. Please log in."},400)
    tok=secrets.token_urlsafe(32); c.execute("INSERT INTO tokens VALUES(?,?)",(tok,uid)); c.commit(); c.close()
    return {"token":tok,"user":{"id":uid,"name":name,"email":email}}

@app.post("/api/auth/login")
async def login(req: Request):
    b=await req.json(); email=(b.get("email") or "").strip().lower(); pw=b.get("password") or ""
    c=db(); r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
    if not r or not checkpw(pw,r["pass"]): return JSONResponse({"error":"Email or password is incorrect."},401)
    tok=secrets.token_urlsafe(32); c.execute("INSERT INTO tokens VALUES(?,?)",(tok,r["id"])); c.commit(); c.close()
    return {"token":tok,"user":{"id":r["id"],"name":r["name"],"email":email}}

# ---------- translation (backend only; optional owner key via env, keyless fallback) ----------
LANGS={"ur":"Urdu","en":"English","ja":"Japanese","es":"Spanish","ar":"Arabic","hi":"Hindi","fr":"French","de":"German","zh":"Chinese","ko":"Korean","tr":"Turkish","fa":"Persian","ru":"Russian","it":"Italian","pt":"Portuguese","bn":"Bengali","pa":"Punjabi","ps":"Pashto","la":"Latin"}
def detect_local(text):
    if any("\u3040"<=c<="\u30ff" for c in text): return "ja"
    if any("\u0600"<=c<="\u06ff" for c in text): return "ur"
    if any("\u4e00"<=c<="\u9fff" for c in text): return "zh"
    if any("\uac00"<=c<="\ud7af" for c in text): return "ko"
    if any("\u0900"<=c<="\u097f" for c in text): return "hi"
    return "auto"
def translate_sync(text,target):
    # Optional owner key in server env only (never sent to frontend)
    gkey=os.environ.get("GOOGLE_TRANSLATE_API_KEY")
    if gkey:
        try:
            body=json.dumps({"q":text,"target":target,"format":"text"}).encode()
            req=urllib.request.Request(f"https://translation.googleapis.com/language/translate/v2?key={gkey}",data=body,headers={"Content-Type":"application/json"})
            d=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())["data"]["translations"][0]
            return d["translatedText"],d.get("detectedSourceLanguage","auto"),"online"
        except Exception: pass
    libre=os.environ.get("LIBRETRANSLATE_URL")
    if libre:
        try:
            body=json.dumps({"q":text,"source":"auto","target":target,"api_key":os.environ.get("LIBRETRANSLATE_API_KEY","")}).encode()
            req=urllib.request.Request(libre.rstrip("/")+"/translate",data=body,headers={"Content-Type":"application/json"})
            d=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())
            det=d.get("detectedLanguage",{}).get("language","auto") if isinstance(d.get("detectedLanguage"),dict) else "auto"
            return d["translatedText"],det,"online"
        except Exception: pass
    # Keyless chain: Google gtx -> MyMemory
    q=urllib.parse.quote(text)
    url=f"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl={target}&dt=t&q={q}"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0"})
        data=json.loads(urllib.request.urlopen(req,timeout=4).read().decode())
        out="".join(seg[0] for seg in data[0] if seg and seg[0])
        detected=data[2] if len(data)>2 else "auto"
        if out: return out,detected,"online"
    except Exception: pass
    try:
        url2=f"https://api.mymemory.translated.net/get?q={q}&langpair=autodetect|{target}"
        data=json.loads(urllib.request.urlopen(url2,timeout=4).read().decode())
        out=data["responseData"]["translatedText"]
        if out and "MYMEMORY WARNING" not in out: return out,detect_local(text),"online"
    except Exception: pass
    return text,detect_local(text),"unavailable"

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
            out,det,src=await asyncio.to_thread(translate_sync,text,target)
            return {"translated":out,"detected":det,"detectedName":LANGS.get(det,det),"source":src}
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
def agent_local(task,transcript,question=""):
    lines=[l for l in transcript if (l.get("text") or "").strip()]
    texts=[f"{l.get('name','Speaker')}: {l.get('text','')}" for l in lines]
    if not lines: return "Abhi meeting mein koi baat record nahi hui. Pehle kuch bolen ya chat karen, phir main summary bana dunga."
    if task=="action":
        items=[t for t in texts if any(w in t.lower() for w in ACTION_WORDS)]
        return "Action items:\n"+("\n".join(f"• {i}" for i in items) if items else "• Koi wazeh action item nahi mila.")
    if task=="report":
        acts=agent_local("action",transcript)
        return ("CrossTalk Meeting Report\n"+"="*28+f"\nParticipants: {', '.join(sorted(set(l.get('name','') for l in lines)))}\n\nSummary:\n"+"\n".join(f"• {t}" for t in texts[:12])+f"\n\n{acts}\n\nTranscript:\n"+"\n".join(texts))
    if task=="explain":
        q=question.lower(); hits=[t for t in texts if any(w in t.lower() for w in q.split() if len(w)>3)]
        return "Is point ki wazahat:\n"+"\n".join(f"• {h}" for h in (hits or texts[-3:]))
    # summary / ask
    if question:
        q=question.lower(); hits=[t for t in texts if any(w in t.lower() for w in q.split() if len(w)>3)]
        if hits: return "Meeting mein is baray mein ye kaha gaya:\n"+"\n".join(f"• {h}" for h in hits[:6])
    return "Meeting summary:\n"+"\n".join(f"• {t}" for t in texts[:10])

@app.post("/api/agent")
async def agent(req: Request, authorization: str = Header(default="")):
    user=auth_user(authorization); b=await req.json()
    task=b.get("task","summary"); transcript=b.get("transcript") or []; question=b.get("question","")
    result=agent_local(task,transcript,question)
    saved=None
    if task in ("report","summary","action"):
        name=f"CrossTalk-{task}-{time.strftime('%Y%m%d-%H%M%S')}.txt"; path=UPLOADS/f"{user['id']}-{name}"
        path.write_text(result,encoding="utf-8")
        c=db(); cur=c.execute("INSERT INTO files(user_id,name,path,size,created,kind) VALUES(?,?,?,?,?,?)",(user["id"],name,str(path),path.stat().st_size,time.time(),task)); c.commit(); saved=cur.lastrowid; c.close()
    return {"result":result,"savedFileId":saved}

# ---------- history & files ----------
@app.post("/api/history")
async def save_history(req: Request, authorization: str = Header(default="")):
    user=auth_user(authorization); b=await req.json(); c=db()
    cur=c.execute("INSERT INTO history(user_id,code,title,ended,duration,participants,transcript,recorded) VALUES(?,?,?,?,?,?,?,?)",
        (user["id"],b.get("code",""),b.get("title","Meeting"),time.time(),int(b.get("duration",0)),json.dumps(b.get("participants",[])),json.dumps(b.get("transcript",[])),1 if b.get("recorded") else 0))
    c.commit(); hid=cur.lastrowid; c.close(); return {"id":hid}
@app.get("/api/history")
def history(authorization: str = Header(default="")):
    user=auth_user(authorization); c=db(); rows=c.execute("SELECT * FROM history WHERE user_id=? ORDER BY ended DESC LIMIT 50",(user["id"],)).fetchall(); c.close()
    return [{"id":r["id"],"code":r["code"],"title":r["title"],"ended":r["ended"],"duration":r["duration"],"participants":json.loads(r["participants"] or "[]"),"transcript":json.loads(r["transcript"] or "[]"),"recorded":bool(r["recorded"])} for r in rows]
@app.delete("/api/history/{hid}")
def del_history(hid:int, authorization: str = Header(default="")):
    user=auth_user(authorization); c=db(); c.execute("DELETE FROM history WHERE id=? AND user_id=?",(hid,user["id"])); c.commit(); c.close(); return {"ok":True}
@app.post("/api/files")
async def upload(file: UploadFile = File(...), authorization: str = Header(default="")):
    user=auth_user(authorization); data=await file.read()
    safe=re.sub(r"[^A-Za-z0-9._-]","_",file.filename or "file"); path=UPLOADS/f"{user['id']}-{int(time.time())}-{safe}"; path.write_bytes(data)
    c=db(); cur=c.execute("INSERT INTO files(user_id,name,path,size,created,kind) VALUES(?,?,?,?,?,?)",(user["id"],file.filename,str(path),len(data),time.time(),"upload")); c.commit(); fid=cur.lastrowid; c.close()
    return {"id":fid,"name":file.filename,"size":len(data)}
@app.get("/api/files")
def files(authorization: str = Header(default="")):
    user=auth_user(authorization); c=db(); rows=c.execute("SELECT id,name,size,created,kind FROM files WHERE user_id=? ORDER BY created DESC",(user["id"],)).fetchall(); c.close()
    return [dict(r) for r in rows]
@app.get("/api/files/{fid}")
def download(fid:int, authorization: str = Header(default="")):
    user=auth_user(authorization); c=db(); r=c.execute("SELECT * FROM files WHERE id=? AND user_id=?",(fid,user["id"])).fetchone(); c.close()
    if not r or not Path(r["path"]).exists(): raise HTTPException(404,"File not found.")
    return FileResponse(r["path"],filename=r["name"],media_type=mimetypes.guess_type(r["name"])[0] or "application/octet-stream")
@app.delete("/api/files/{fid}")
def del_file(fid:int, authorization: str = Header(default="")):
    user=auth_user(authorization); c=db(); r=c.execute("SELECT * FROM files WHERE id=? AND user_id=?",(fid,user["id"])).fetchone()
    if r:
        try: Path(r["path"]).unlink(missing_ok=True)
        except Exception: pass
        c.execute("DELETE FROM files WHERE id=?",(fid,)); c.commit()
    c.close(); return {"ok":True}

# ---------- meetings signalling ----------
meetings={}  # code -> {host:id, peers:{id:{ws,name,hear,muted,hand,admitted,host}}}
def norm_code(c): return re.sub(r"[^A-Z0-9]","",(c or "").upper())
@app.post("/api/meetings/create")
def create_meeting(authorization: str = Header(default="")):
    auth_user(authorization)
    for _ in range(50):
        code="-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(3)) for _ in range(2))
        if norm_code(code) not in meetings:
            meetings[norm_code(code)]={"host":None,"peers":{},"created":time.time()}
            return {"code":code}
    raise HTTPException(500,"Could not create meeting.")
@app.get("/api/meetings/{code}/exists")
def exists(code:str): return {"exists":norm_code(code) in meetings}

async def send(peer,msg):
    try: await peer["ws"].send_json(msg)
    except Exception: pass
def roster(m):
    return [{"id":pid,"name":p["name"],"hear":p["hear"],"muted":p["muted"],"hand":p["hand"],"host":p["host"]} for pid,p in m["peers"].items() if p["admitted"]]
async def broadcast(m,msg,exclude=None):
    for pid,p in list(m["peers"].items()):
        if p["admitted"] and pid!=exclude: await send(p,msg)

@app.websocket("/ws/{code}")
async def ws(websocket: WebSocket, code: str):
    await websocket.accept(); key=norm_code(code)
    m=meetings.get(key)
    if not m:
        await websocket.send_json({"type":"not_found","message":"Meeting not found. Please check the code and try again."}); await websocket.close(); return
    peer_id=None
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
                m["peers"][peer_id]={"ws":websocket,"name":msg.get("name") or "Guest","hear":msg.get("hear","ur"),"muted":bool(msg.get("muted")),"hand":False,"admitted":admitted,"host":is_host}
                if is_host:
                    m["host"]=peer_id
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m)})
                    await broadcast(m,{"type":"roster","roster":roster(m)},exclude=peer_id)
                elif admitted:
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m)})
                else:
                    await websocket.send_json({"type":"waiting","message":"Waiting for the host to let you in..."})
                    host=m["peers"].get(m["host"] or "")
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":m["peers"][peer_id]["name"],"hear":m["peers"][peer_id]["hear"]})
                    else: await websocket.send_json({"type":"not_found","message":"Meeting not found. Please check the code and try again."})
                continue
            if not peer_id or peer_id not in m["peers"]: continue
            me=m["peers"][peer_id]
            if t=="ping_status":  # guest retry / ack handshake
                if me["admitted"]: await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m)})
                else:
                    host=m["peers"].get(m["host"] or "")
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":me["name"],"hear":me["hear"]})
            elif t=="admit" and me["host"]:
                g=m["peers"].get(msg.get("id") or "")
                if g:
                    g["admitted"]=True
                    await send(g,{"type":"admitted","code":code,"you":msg.get("id"),"roster":roster(m)})
                    await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="decline" and me["host"]:
                g=m["peers"].pop(msg.get("id") or "",None)
                if g: await send(g,{"type":"declined","message":"The host declined your request."})
            elif t=="admitted_ack":
                await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t in ("chat","line","hand","mute_state","hear","signal","file_share"):
                if t=="hand": me["hand"]=bool(msg.get("hand"))
                if t=="mute_state": me["muted"]=bool(msg.get("muted"))
                if t=="hear": me["hear"]=msg.get("hear",me["hear"])
                out=dict(msg); out["from"]=peer_id; out["name"]=me["name"]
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
                break
    except WebSocketDisconnect:
        pass
    finally:
        if peer_id and key in meetings:
            was_host=m["peers"].get(peer_id,{}).get("host")
            m["peers"].pop(peer_id,None)
            if was_host:
                await broadcast(m,{"type":"ended","message":"The host ended the meeting."})
                meetings.pop(key,None)
            else:
                await broadcast(m,{"type":"roster","roster":roster(m)})

# frontend
FRONT=BASE/"frontend"
if FRONT.exists(): app.mount("/",StaticFiles(directory=str(FRONT),html=True),name="static")
