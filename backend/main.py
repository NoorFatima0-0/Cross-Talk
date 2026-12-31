import os, json, sqlite3, hashlib, secrets, re, time, urllib.parse, urllib.request, asyncio, mimetypes
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, Form, Header, HTTPException, Request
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
     f"CREATE TABLE IF NOT EXISTS files(id {pk},user_id INTEGER,name TEXT,path TEXT,size INTEGER,created REAL,kind TEXT,content {blob},meeting_code TEXT,meeting_id INTEGER,source TEXT,note TEXT)",
    ]
    c=db()
    try:
        cur=c.cursor()
        for st in stmts: cur.execute(st)
        # migrations for existing SQLite/Postgres tables
        for table,col,typ in [("users","settings","TEXT"),("users","created","REAL"),
                              ("tokens","created","REAL"),("tokens","expires","REAL"),
                              ("history","summary","TEXT"),("history","attendance","TEXT"),("files","content",blob),
                              ("files","meeting_code","TEXT"),("files","meeting_id","INTEGER"),
                              ("files","source","TEXT"),("files","note","TEXT"),("files","hash","TEXT")]:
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
    "version":"transcript-fix-1"}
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
    settings.pop("hear",None)  # legacy field, no longer used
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
    try:
        settings=json.loads(u.get("settings") or "{}"); settings.pop("hear",None); return settings
    except Exception: return {}

@app.put("/api/settings")
async def put_settings(req: Request, authorization: str = Header(default="")):
    u=auth_user(authorization); b=await req.json()
    keep={k:b.get(k) for k in ("name","mic","cam") if k in b}
    qexec("UPDATE users SET settings=? WHERE id=?",(json.dumps(keep),u["id"]))
    return keep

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
            dm=re.search(r"\b(by|before|tak|on)\s+((?:mon|tues|wednes|thurs|fri|satur|sun)day|tomorrow|today|tonight|kal|aaj|next week|\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*|\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?)\b",low)
            if dm: when=dm.group(0)
            else:
                for w in ["today","tomorrow","tonight","kal","aaj","deadline","next week","in 2 days","in 3 days","do din","teen din"]:
                    if w in low: when=w; break
            items.append({"owner":owner or "Not mentioned","task":t,"saidBy":l["name"],"when":when})
    return items
def agent_local(task,transcript,question="",user_name="",attendance=None):
    lines=_clean_lines(transcript)[-80:]
    texts=[f"{l['name']}: {l['text']}" for l in lines]
    if not lines: return "No discussion has been recorded in this meeting yet. Please speak or send a chat message first, and I will prepare the summary."
    participants=sorted(set(l["name"] for l in lines))
    if task in ("keypoints","decisions","topic"):
        if task=="topic":
            recent=[l["text"] for l in lines[-6:]]
            return "Current discussion topic:\n" + "\n".join(f"• {t}" for t in recent)
        if task=="decisions":
            dec=[t for t in texts if any(w in t.lower() for w in DECISION_WORDS)]
            return "Decisions only:\n"+("\n".join(f"{i}. {d}" for i,d in enumerate(dec,1)) if dec else "No decisions were recorded.")
        seen=set(); key=[]
        for l in lines:
            norm=re.sub(r"\W+","",l["text"].lower())
            if norm in seen or len(l["text"])<12: continue
            seen.add(norm); key.append(f"{l['name']}: {l['text']}")
        return "Key points:\n"+("\n".join(f"• {k}" for k in key[:12]) if key else "• (short meeting)")
    if task=="attendance":
        rows=attendance or []
        if not rows:
            rows=[{"name":n,"joined":None,"left":None} for n in participants]
        out=["Attendance:"]
        for r in rows:
            mins=""
            if r.get("joined") is not None and r.get("left") is not None: mins=f" — {max(0,round((r['left']-r['joined'])/60))} min"
            elif r.get("joined") is not None: mins=" — still in meeting"
            out.append(f"• {r.get('name','Guest')}{mins}")
        return "\n".join(out)
    if task=="mytasks":
        me=(user_name or "").strip().lower(); first=me.split()[0] if me else ""
        mine=[]
        for it in _action_items(lines):
            blob=(it["owner"]+" "+it["task"]).lower()
            if first and (first in blob or it["owner"].lower()==me): mine.append(it)
        if not mine: return f"My tasks:\n• No clear task was assigned to {user_name or 'you'} in this meeting."
        return "My tasks:\n" + "\n".join(f"{i}. {it['task']}"+(f"  (Deadline: {it['when']})" if it["when"] else "") for i,it in enumerate(mine,1))
    if task=="action":
        items=_action_items(lines)
        if not items: return "Action items:\n• No clear action items were found. When a task is assigned with an owner and a deadline, it will appear here."
        out=["Action items:","Owner | Task | Deadline"]
        for it in items: out.append(f"{it['owner']} | {it['task']} | {it['when'] or 'not mentioned'}")
        return "\n".join(out)
    if task=="explain":
        q=(question or "").lower(); words=[w for w in re.findall(r"\w+",q) if len(w)>3]
        hits=[t for t in texts if words and any(w in t.lower() for w in words)]
        recent=texts[-5:]
        chosen=hits[-5:] if hits else recent
        return ("Explanation of this point:\n"
                +"\n".join(f"• {h}" for h in chosen)
                +"\n\nIn simple terms: the points above are taken directly from this part of the meeting. If any term is unclear, type that term and ask again, and I will explain it from the same discussion.")
    if task in ("summary","report"):
        topics=[]
        for l in lines:
            if len(l["text"])>=12 and l["text"] not in topics: topics.append(l["text"])
        para=(f"This meeting was attended by {', '.join(participants)}. "
              +(" ".join(topics[:4]) if topics else "The discussion was brief.")
              +f" A total of {len(lines)} lines were recorded in the transcript.")
        if task=="summary":
            if question:
                q=question.lower(); hits=[t for t in texts if any(w in t.lower() for w in q.split() if len(w)>3)]
                if hits: return "The meeting covered the following on this topic:\n" +"\n".join(f"• {h}" for h in hits[:6])
            return "Summary:\n"+para
        decisions=[t for t in texts if any(w in t.lower() for w in DECISION_WORDS)]
        items=_action_items(lines)
        return ("CrossTalk Meeting Report\n"+"="*28+f"\nParticipants: {', '.join(participants)}"
                +"\n\nSummary:\n"+para
                +"\n\nDecisions:\n"+("\n".join(f"• {d}" for d in decisions) if decisions else "• No final decisions were recorded.")
                +"\n\nAction items:\n"+("\n".join(f"• Owner: {it['owner']} | Task: {it['task']} | Deadline: {it['when'] or 'not mentioned'}" for it in items) if items else "• No clear action items were found.")
                +"\n\nFull transcript:\n"+"\n".join(texts))
    return agent_local("summary",transcript,question)

# ---------- LLM brain (Groq, then Gemini on auth failure; rule-based fallback) ----------
_agent_diag={"last_error":"none","model":os.environ.get("GROQ_LLM_MODEL","openai/gpt-oss-120b"),
             "provider":"none","groq_last_error":"none","gemini_last_error":"none",
             "groq_http_code":None,"gemini_http_code":None,
             "gemini_model":os.environ.get("GEMINI_MODEL") or "gemini-3.5-flash-lite"}
def _env_key(name):
    return os.environ.get(name,"").strip().strip('"').strip("'")
def _agent_prompts(task,transcript,question,user_name="",attendance=None):
    lines=_clean_lines(transcript)[-80:]
    transcript_text="\n".join(f"{l['name']}: {l['text']}" for l in lines) or "(no meeting transcript yet)"
    style=("Always reply in clear, professional English, even if the user writes in Roman Urdu or another language. ""Use professional headings and formatting. Quote meeting lines exactly as spoken when needed, but write all explanations in English.")
    system=("You are CrossTalk AI Agent, a helpful assistant like ChatGPT inside a meeting app. "
            "You can answer general knowledge questions AND questions about the live meeting using the shared transcript below. "
            "Never invent meeting facts that are not in the transcript; say clearly if something was not discussed. "
            "Be clear and useful. Answer directly and concisely (a short paragraph) unless the user asks for detail, a summary or a report. "+style)
    if task=="summary":
        user="Write ONLY a Summary: one short paragraph (4-6 sentences) headed Summary:. Do NOT include key points, decisions or action items sections.\n\nTranscript:\n"+transcript_text
    elif task=="action":
        user="Output ONLY Action items as a table with columns Owner | Task | Deadline, headed Action items:. No summary or decisions. Deadline exactly as mentioned or not mentioned. If none, say: No action items were found.\n\nTranscript:\n"+transcript_text
    elif task=="mytasks":
        user=f"List only tasks assigned to {user_name or 'the current user'} (by name or clearly to them), each with deadline if mentioned. If none, say clearly that no task was assigned to them.\n\nTranscript:\n"+transcript_text
    elif task=="attendance":
        user="Make a clean attendance list from this data (name and minutes present if given). Do not invent times.\nAttendance data: "+json.dumps(attendance or [])+"\n\nTranscript:\n"+transcript_text
    elif task=="pastqa":
        user=f"Answer this question about a PREVIOUS meeting using only its transcript below. If not discussed, say so.\nQuestion: {question}\n\nPast meeting transcript:\n"+transcript_text
    elif task=="keypoints":
        user="Output ONLY Key points: 3-7 short bullets headed Key points:. No summary paragraph, no decisions, no action items.\n\nTranscript:\n"+transcript_text
    elif task=="decisions":
        user="Output ONLY Decisions: numbered list of decisions actually agreed/finalised, headed Decisions only:. No summary, no key points, no tasks. If none, write exactly: No decisions were recorded.\n\nTranscript:\n"+transcript_text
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
            "keypoints":(700,20),"decisions":(700,20),"topic":(300,15),
            "mytasks":(700,20),"attendance":(500,15),"pastqa":(700,20)}.get(task,(900,20))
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
def agent_llm(task,transcript,question="",user_name="",attendance=None):
    system,user=_agent_prompts(task,transcript,question,user_name,attendance)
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
    attendance=None
    if code_key in meetings: attendance=list(meetings[code_key].get("attendance",{}).values())
    elif code_key in archived_attendance: attendance=archived_attendance[code_key]
    if task=="pastqa" and not shared:
        hid=b.get("history_id")
        row=qexec("SELECT * FROM history WHERE user_id=? AND id=?",(user["id"],hid),one=True) if hid else qexec("SELECT * FROM history WHERE user_id=? ORDER BY ended DESC",(user["id"],),one=True)
        if row:
            transcript=json.loads(row["transcript"] or "[]")
            try: attendance=json.loads(row.get("attendance") or "null")
            except Exception: attendance=None
        else:
            return {"result":"No previous meeting has been saved yet. Please complete a meeting and leave it first, and I will be able to answer questions about it.","savedFileId":None,"brain":"builtin"}
    if shared:  # server copy has BOTH sides (speech+chat); merge any client-only lines
        ids={e.get("id") for e in shared}
        extra=[l for l in transcript if l.get("id") not in ids and (l.get("name"),l.get("text")) not in {(e.get("name"),e.get("text")) for e in shared}]
        transcript=list(shared)+extra
    result=None; brain="builtin"
    try:
        result=await asyncio.to_thread(agent_llm,task,transcript,question,user["name"],attendance)
        if result: brain="llm"
    except Exception:
        result=None
    if not result:
        if task=="explain" and question and not _clean_lines(transcript):
            result=("The AI Agent is not fully connected yet, so general questions cannot be answered at the moment. "
                    "I can still prepare the summary, action items and report from your meeting discussion.")
        else:
            result=agent_local(task,transcript,question,user["name"],attendance)
    saved=None
    if task in ("report","summary","action","keypoints","decisions"):
        name=f"CrossTalk-{task}-{time.strftime('%Y%m%d-%H%M%S')}.txt"; data=result.encode("utf-8")
        saved,_dup=insert_file(user["id"],name,data,task,code_key or None,None,"AI Agent")
    return {"result":result,"savedFileId":saved,"brain":brain}


def _file_hash(data): return hashlib.sha256(data or b"").hexdigest()
def insert_file(user_id,name,data,kind,meeting_code=None,meeting_id=None,source=None,note=None):
    h=_file_hash(data)
    rows=qexec("SELECT id,name,size,hash,meeting_code,meeting_id FROM files WHERE user_id=?",(user_id,))
    for r in rows:
        same_meeting=(norm_code(r.get("meeting_code") or "")==norm_code(meeting_code or "")) or (meeting_id and r.get("meeting_id")==meeting_id)
        # agent/auto reports: same content+kind is a duplicate regardless of timestamped name
        if r.get("hash")==h and r.get("size")==len(data) and (same_meeting or kind in ("summary","action","keypoints","decisions","report","auto-report")) and (r.get("name")==name or kind in ("summary","action","keypoints","decisions","report","auto-report")):
            return r["id"],True
    path=UPLOADS/f"{user_id}-{int(time.time()*1000)}-{re.sub(r'[^A-Za-z0-9._-]','_',name)}"
    try: path.write_bytes(data)
    except Exception: pass
    fid=qexec("INSERT INTO files(user_id,name,path,size,created,kind,content,meeting_code,meeting_id,source,note,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (user_id,name,str(path),len(data),time.time(),kind,data,norm_code(meeting_code) or None,meeting_id,source,(note or "")[:200] if note else None,h),ret_id=True)
    return fid,False
def dedupe_rows(rows):
    seen=set(); out=[]
    for r in rows:
        k=(r.get("meeting_id"),norm_code(r.get("meeting_code") or ""),r.get("name"),r.get("size"),r.get("hash"))
        if k in seen: continue
        seen.add(k); out.append({kk:vv for kk,vv in r.items() if kk!="hash"})
    return out

# ---------- history & files ----------
@app.post("/api/history")
async def save_history(req: Request, authorization: str = Header(default="")):
    user=auth_user(authorization); b=await req.json()
    # dedupe: same user+code saved twice within 2 minutes = same meeting end
    recent=qexec("SELECT id FROM history WHERE user_id=? AND code=? AND ended>? ORDER BY ended DESC",
                 (user["id"],b.get("code",""),time.time()-120),one=True)
    if recent: return {"id":recent["id"],"deduped":True}
    code_key=norm_code(b.get("code") or "")
    attendance=b.get("attendance")
    if not attendance and code_key in meetings: attendance=list(meetings[code_key].get("attendance",{}).values())
    if not attendance and code_key in archived_attendance: attendance=archived_attendance[code_key]
    hid=qexec("INSERT INTO history(user_id,code,title,ended,duration,participants,transcript,recorded,summary,attendance) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (user["id"],b.get("code",""),b.get("title","Meeting"),time.time(),int(b.get("duration",0)),
         json.dumps(b.get("participants",[])),json.dumps(b.get("transcript",[])),
         1 if b.get("recorded") else 0,b.get("summary",""),json.dumps(attendance or [])),ret_id=True)
    # link files attached during the live meeting to this history record
    if code_key: qexec("UPDATE files SET meeting_id=? WHERE user_id=? AND meeting_code=? AND meeting_id IS NULL",(hid,user["id"],code_key))
    report_id=None
    transcript=b.get("transcript") or []
    if _clean_lines(transcript):
        # auto post-meeting report, no button needed (rule-based = instant + reliable)
        text=agent_local("report",transcript,"",user["name"],attendance)
        if attendance: text+="\n\n"+agent_local("attendance",transcript,"",user["name"],attendance)
        data=text.encode("utf-8"); name=f"CrossTalk-auto-report-{time.strftime('%Y%m%d-%H%M%S')}.txt"
        report_id,_dup=insert_file(user["id"],name,data,"auto-report",code_key or None,hid,"AI Agent")
    return {"id":hid,"reportFileId":report_id}
@app.get("/api/history")
def history(authorization: str = Header(default="")):
    user=auth_user(authorization)
    rows=qexec("SELECT * FROM history WHERE user_id=? ORDER BY ended DESC LIMIT 50",(user["id"],))
    out=[]
    for r in rows:
        att=[]
        try: att=json.loads(r.get("attendance") or "[]")
        except Exception: pass
        frows=dedupe_rows(qexec("SELECT id,name,size,created,kind,meeting_code,meeting_id,source,note,hash FROM files WHERE user_id=? AND (meeting_id=? OR (meeting_code=? AND meeting_code<>'')) ORDER BY created DESC",
                    (user["id"],r["id"],norm_code(r["code"] or ""))))
        out.append({"id":r["id"],"code":r["code"],"title":r["title"],"ended":r["ended"],"duration":r["duration"],
             "participants":json.loads(r["participants"] or "[]"),"transcript":json.loads(r["transcript"] or "[]"),
             "recorded":bool(r["recorded"]),"summary":r.get("summary") or "","attendance":att,"files":frows})
    return out
@app.delete("/api/history/{hid}")
def del_history(hid:int, authorization: str = Header(default="")):
    user=auth_user(authorization); qexec("DELETE FROM history WHERE id=? AND user_id=?",(hid,user["id"])); return {"ok":True}
SOURCES={"WhatsApp","Email","Other","In meeting","Upload","AI Agent"}
@app.post("/api/files")
async def upload(file: UploadFile = File(...), meeting_code: str = Form(default=""),
                 meeting_id: int = Form(default=0), source: str = Form(default="Upload"),
                 note: str = Form(default=""), authorization: str = Header(default="")):
    user=auth_user(authorization); data=await file.read()
    if len(data)>25*1024*1024: return JSONResponse({"error":"File is too large (max 25 MB)."},400)
    if source not in SOURCES: source="Other"
    mid=None
    if meeting_id:
        row=qexec("SELECT id,code FROM history WHERE id=? AND user_id=?",(meeting_id,user["id"]),one=True)
        if not row: return JSONResponse({"error":"Meeting not found."},404)
        mid=row["id"]; meeting_code=meeting_code or row["code"]
    kind="meeting-file" if (meeting_code or mid) else "upload"
    fid,dup=insert_file(user["id"],file.filename,data,kind,meeting_code,mid,source,note)
    return {"id":fid,"name":file.filename,"size":len(data),"meeting_code":norm_code(meeting_code) or None,
            "meeting_id":mid,"source":source,"note":(note or "")[:200],"deduped":dup}
@app.get("/api/meeting-files")
def meeting_files(code: str = "", meeting_id: int = 0, authorization: str = Header(default="")):
    user=auth_user(authorization)
    if meeting_id:
        return dedupe_rows(qexec("SELECT id,name,size,created,kind,meeting_code,meeting_id,source,note,hash FROM files WHERE user_id=? AND meeting_id=? ORDER BY created DESC",(user["id"],meeting_id)))
    return dedupe_rows(qexec("SELECT id,name,size,created,kind,meeting_code,meeting_id,source,note,hash FROM files WHERE user_id=? AND meeting_code=? ORDER BY created DESC",(user["id"],norm_code(code))))
@app.get("/api/files")
def files(authorization: str = Header(default="")):
    user=auth_user(authorization)
    return dedupe_rows(qexec("SELECT id,name,size,created,kind,meeting_code,meeting_id,source,note,hash FROM files WHERE user_id=? ORDER BY created DESC",(user["id"],)))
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
        rows=qexec("SELECT id,path,name,size,hash,meeting_code,meeting_id FROM files WHERE user_id=?",(user["id"],))
        for x in rows:
            if x["id"]==fid or (r.get("hash") and x.get("hash")==r["hash"] and x.get("name")==r.get("name") and norm_code(x.get("meeting_code") or "")==norm_code(r.get("meeting_code") or "")):
                try: Path(x["path"]).unlink(missing_ok=True)
                except Exception: pass
                qexec("DELETE FROM files WHERE id=?",(x["id"],))
    return {"ok":True}

# ---------- meetings signalling ----------
meetings={}  # code -> {host:id, peers:{...}, transcript:[shared entries]}
archived_transcripts={}  # code -> transcript kept after meeting ends (agent/history)
archived_attendance={}
def _attend(m,pid,name):
    a=m.setdefault("attendance",{})
    if pid not in a: a[pid]={"name":name,"joined":time.time(),"left":None}
    else: a[pid]["left"]=None
RECONNECT_GRACE=180  # seconds a dropped peer (minimize/network) may rejoin same meeting
def norm_code(c): return re.sub(r"[^A-Z0-9]","",(c or "").upper())
@app.post("/api/meetings/create")
def create_meeting(authorization: str = Header(default="")):
    auth_user(authorization)
    for _ in range(50):
        code="-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(3)) for _ in range(2))
        if norm_code(code) not in meetings:
            meetings[norm_code(code)]={"host":None,"peers":{},"created":time.time(),"transcript":[],"attendance":{}}
            return {"code":code}
    raise HTTPException(500,"Could not create meeting.")
@app.get("/api/meetings/{code}/exists")
def exists(code:str): return {"exists":norm_code(code) in meetings}

async def send(peer,msg):
    if not peer or peer.get("ws") is None: return
    try: await peer["ws"].send_json(msg)
    except Exception: pass
def add_transcript(m,name,text,kind,uid=None,peer=None):
    text=(text or "").strip()
    if not text: return None
    now=time.time()
    seen=m.setdefault("_seen_uids",set())
    if uid is not None and peer:
        k=(peer,uid)
        if k in seen: return None
        seen.add(k)
    else:
        for e in reversed(m.get("transcript",[])[-4:]):  # exact resend only, distinct repeats kept
            if e["name"]==name and e["text"]==text and e["kind"]==kind and now-e.get("ts",0)<1.5: return e
    entry={"id":secrets.token_hex(6),"name":name,"text":text,"kind":kind,"ts":now}
    m.setdefault("transcript",[]).append(entry)
    return entry
def roster(m):
    return [{"id":pid,"name":p["name"],"muted":p["muted"],"hand":p["hand"],"host":p["host"],"online":p.get("ws") is not None} for pid,p in m["peers"].items() if p["admitted"]]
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
                m["peers"][peer_id]={"ws":websocket,"name":msg.get("name") or "Guest","muted":bool(msg.get("muted")),"hand":False,"admitted":admitted,"host":is_host}
                if is_host:
                    m["host"]=peer_id; _attend(m,peer_id,m["peers"][peer_id]["name"])
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m),"transcript":m.get("transcript",[])})
                    await broadcast(m,{"type":"roster","roster":roster(m)},exclude=peer_id)
                    # guests who arrived before the host: surface their requests now
                    for pid,p in list(m["peers"].items()):
                        if not p["admitted"] and pid!=peer_id:
                            await websocket.send_json({"type":"join_request","id":pid,"name":p["name"]})
                elif admitted:
                    _attend(m,peer_id,m["peers"][peer_id]["name"])
                    await websocket.send_json({"type":"admitted","code":code,"you":peer_id,"roster":roster(m),"transcript":m.get("transcript",[])})
                else:
                    await websocket.send_json({"type":"waiting","message":"Waiting for the host to let you in..."})
                    host=m["peers"].get(m["host"] or "")
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":m["peers"][peer_id]["name"]})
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
                    if host: await send(host,{"type":"join_request","id":peer_id,"name":me["name"]})
            elif t=="admit" and me["host"]:
                g=m["peers"].get(msg.get("id") or "")
                if g:
                    g["admitted"]=True; _attend(m,msg.get("id"),g["name"])
                    await send(g,{"type":"admitted","code":code,"you":msg.get("id"),"roster":roster(m),"transcript":m.get("transcript",[])})
                    await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t=="decline" and me["host"]:
                g=m["peers"].pop(msg.get("id") or "",None)
                if g: await send(g,{"type":"declined","message":"The host declined your request."})
            elif t=="admitted_ack":
                await broadcast(m,{"type":"roster","roster":roster(m)})
            elif t in ("chat","line","hand","mute_state","signal","file_share") and me["admitted"]:
                if t=="hand": me["hand"]=bool(msg.get("hand"))
                if t=="mute_state": me["muted"]=bool(msg.get("muted"))
                out=dict(msg); out["from"]=peer_id; out["name"]=me["name"]
                entry=None
                if t=="chat": entry=add_transcript(m,me["name"],msg.get("text"),"chat")
                if t=="line" and (msg.get("final") or (not msg.get("interim") and not msg.get("chunk"))):
                    entry=add_transcript(m,me["name"],msg.get("full") or msg.get("text"),"speech",uid=msg.get("uid"),peer=peer_id)
                if entry:
                    out["entry"]=entry
                    await websocket.send_json({"type":"transcript_entry","entry":entry})
                if t=="signal" and msg.get("to") in m["peers"]:
                    await send(m["peers"][msg["to"]],out)
                else:
                    await broadcast(m,out,exclude=peer_id)
                    if t in ("hand","mute_state"): await broadcast(m,{"type":"roster","roster":roster(m)})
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
                    if peer_id in m.get("attendance",{}): m["attendance"][peer_id]["left"]=time.time()
                    was_host=peer.get("host")
                    m["peers"].pop(peer_id,None)
                    if was_host:
                        archived_transcripts[key]=list(m.get("transcript",[]))
                        archived_attendance[key]=list(m.get("attendance",{}).values())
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
                                archived_attendance[k]=list(mm.get("attendance",{}).values())
                                await broadcast(mm,{"type":"ended","message":"The host ended the meeting."})
                                meetings.pop(k,None)
                            else:
                                await broadcast(mm,{"type":"roster","roster":roster(mm)})
                    asyncio.ensure_future(_expire())

# frontend
FRONT=BASE/"frontend"
if FRONT.exists(): app.mount("/",StaticFiles(directory=str(FRONT),html=True),name="static")
