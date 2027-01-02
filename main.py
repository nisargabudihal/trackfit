import hashlib, hmac, io, json, os, re, secrets, smtplib, sqlite3, time, urllib.request
from contextlib import closing
from email.message import EmailMessage
from typing import Literal
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pypdf import PdfReader
from pydantic import BaseModel, Field

app = FastAPI(title="TrackFit")
SKILLS = ["python","java","javascript","typescript","html","css","react","node","express",
  "mongodb","mysql","sql","fastapi","django","flutter","dart","git","rest api","postman",
  "power bi","excel","tableau","aws","docker","testing","data analysis","pandas"]
Status = Literal["Applied","Interview","Offer","Rejected"]

def query(sql, args=()):
    with closing(sqlite3.connect("trackfit.db")) as db:
        db.row_factory = sqlite3.Row
        with db:
            cur = db.execute(sql, args)
            return [dict(r) for r in cur.fetchall()]

query("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, salt BLOB, hash BLOB, token TEXT)")
query("CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, user_id INT, company TEXT, role TEXT, status TEXT, score INT, missing TEXT)")

if "matched" not in [c["name"] for c in query("PRAGMA table_info(jobs)")]:
    query("ALTER TABLE jobs ADD COLUMN matched TEXT DEFAULT ''")

query("CREATE TABLE IF NOT EXISTS resumes(user_id INTEGER PRIMARY KEY, name TEXT, text TEXT)")

for column in ("description", "ai"):
    if column not in [c["name"] for c in query("PRAGMA table_info(jobs)")]:
        query(f"ALTER TABLE jobs ADD COLUMN {column} TEXT DEFAULT ''")

class Auth(BaseModel):
    email: str = Field(min_length=5)
    password: str = Field(min_length=6)

class Update(BaseModel):
    status: Status

def hashed(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)

def found(text):
    return {s for s in SKILLS if re.search(rf"(?<!\w){re.escape(s)}(?!\w)", text.lower())}

def user(authorization: str = Header("")):
    rows = query("SELECT id FROM users WHERE token=?", (authorization,))
    if not rows: raise HTTPException(401, "Please log in again")
    return rows[0]["id"]

@app.get("/")
def home(): return FileResponse(os.path.join(os.path.dirname(__file__), "static/index.html"))

@app.post("/api/signup")
def signup(a: Auth):
    salt = os.urandom(16)
    try:
        query("INSERT INTO users(email,salt,hash) VALUES(?,?,?)", (a.email.lower(), salt, hashed(a.password, salt)))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "This email already has an account. Log in instead.")
    return login(a)

@app.post("/api/login")
def login(a: Auth):
    rows = query("SELECT * FROM users WHERE email=?", (a.email.lower(),))
    if not rows or not hmac.compare_digest(rows[0]["hash"], hashed(a.password, rows[0]["salt"])):
        raise HTTPException(401, "Wrong email or password")
    token = secrets.token_hex(24)
    query("UPDATE users SET token=? WHERE id=?", (token, rows[0]["id"]))
    return {"token": token}

codes = {}  # email -> [code, expiry time, tries left]

class Email(BaseModel):
    email: str

class Reset(Auth):
    code: str

def send_code(to, code):
    sender = os.getenv("SMTP_EMAIL")
    password = os.getenv("SMTP_APP_PASSWORD", "").replace(" ", "")
    if not sender or not password:
        print("Email is not set up: set SMTP_EMAIL and SMTP_APP_PASSWORD")
        return
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "Your TrackFit reset code", sender, to
    msg.set_content(f"Your password reset code is {code}. It expires in 10 minutes.")
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30) as server:
            server.login(sender, password)
            server.send_message(msg)
        print("Reset email sent")
    except Exception as error:
        print("Email error:", error)

@app.post("/api/forgot")
def forgot(e: Email, tasks: BackgroundTasks):
    email = e.email.lower()
    if query("SELECT id FROM users WHERE email=?", (email,)):
        code = f"{secrets.randbelow(1_000_000):06d}"
        codes[email] = [code, time.time() + 600, 5]
        tasks.add_task(send_code, email, code)
    return {"ok": True}

@app.post("/api/reset")
def reset(r: Reset):
    email = r.email.lower()
    item = codes.get(email)
    if not item or time.time() > item[1] or item[2] < 1:
        raise HTTPException(400, "Code expired. Ask for a new one.")
    item[2] -= 1
    if not hmac.compare_digest(item[0].encode(), r.code.encode()):
        raise HTTPException(400, "Wrong code")
    salt = os.urandom(16)
    query("UPDATE users SET salt=?, hash=?, token=NULL WHERE email=?", (salt, hashed(r.password, salt), email))
    del codes[email]
    return {"ok": True}

@app.get("/api/jobs")
def jobs(uid=Depends(user)):
    return query("SELECT * FROM jobs WHERE user_id=? ORDER BY id DESC", (uid,))

@app.get("/api/resume")
def saved_resume(uid=Depends(user)):
    rows = query("SELECT name FROM resumes WHERE user_id=?", (uid,))
    return {"name": rows[0]["name"] if rows else None}

@app.post("/api/jobs")
def add(company: str = Form(...), role: str = Form(...), description: str = Form(...),
        resume: UploadFile = File(None), uid=Depends(user)):
    if resume is None:
        rows = query("SELECT text FROM resumes WHERE user_id=?", (uid,))
        if not rows:
            raise HTTPException(400, "Upload your resume PDF first")
        return save(uid, company, role, description, rows[0]["text"])
    data = resume.file.read(5_000_001)
    if len(data) > 5_000_000:
        raise HTTPException(400, "Upload a PDF smaller than 5 MB")
    try:
        text = " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(data)).pages)
    except Exception:
        raise HTTPException(400, "Could not read that file. Upload a PDF resume.")
    if not text.strip():
        raise HTTPException(400, "This PDF has no readable text. Export it from Word or Docs, not as a scan.")
    query("INSERT OR REPLACE INTO resumes VALUES(?,?,?)", (uid, resume.filename, text))
    return save(uid, company, role, description, text)

def save(uid, company, role, description, text):
    need, have = found(description), found(text)
    score = round(100 * len(need & have) / len(need)) if need else None
    query("INSERT INTO jobs(user_id,company,role,status,score,missing,matched) VALUES(?,?,?,?,?,?,?)",
          (uid, company, role, "Applied", score, ", ".join(sorted(need - have)), ", ".join(sorted(need & have))))
    query("UPDATE jobs SET description=? WHERE id=(SELECT MAX(id) FROM jobs WHERE user_id=?)", (description, uid))
    return {"ok": True}

def ask_ai(prompt):
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        raise HTTPException(400, "Set GEMINI_API_KEY in the terminal, then restart the app")
    model = os.getenv("GEMINI_MODEL", "gemini-3.7-flash")
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            parts = json.load(r)["candidates"][0]["content"]["parts"]
        return "".join(p.get("text", "") for p in parts)
    except Exception as e:
        print("AI error:", e)
        raise HTTPException(502, "AI request failed. Check your key, internet and the terminal message.")

@app.post("/api/jobs/{job_id}/ai")
def coach(job_id: int, uid=Depends(user)):
    jobs = query("SELECT * FROM jobs WHERE id=? AND user_id=?", (job_id, uid))
    resume = query("SELECT text FROM resumes WHERE user_id=?", (uid,))
    if not jobs or not resume or not jobs[0]["description"]:
        raise HTTPException(400, "Add this job again to use AI")
    # remove emails and phone numbers before sending
    text = re.sub(r"\S+@\S+|\+?\d[\d\s-]{8,}\d", "[removed]", resume[0]["text"])
    answer = ask_ai("You are a resume coach for a fresher. Using plain text without markdown, give "
        "3 short resume tips and 5 likely interview questions. Never invent experience.\n"
        f"JOB:\n{jobs[0]['description'][:6000]}\nRESUME:\n{text[:8000]}")
    query("UPDATE jobs SET ai=? WHERE id=?", (answer, job_id))
    return {"ok": True}

@app.patch("/api/jobs/{job_id}")
def update(job_id: int, u: Update, uid=Depends(user)):
    query("UPDATE jobs SET status=? WHERE id=? AND user_id=?", (u.status, job_id, uid))
    return {"ok": True}

@app.delete("/api/jobs/{job_id}")
def delete(job_id: int, uid=Depends(user)):
    query("DELETE FROM jobs WHERE id=? AND user_id=?", (job_id, uid))
    return {"ok": True}