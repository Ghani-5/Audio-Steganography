import os, shutil, tempfile, threading, time, uuid
from pathlib import Path

import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from steganography import engine

BASE = Path(__file__).resolve().parent.parent
ROOT = Path(tempfile.gettempdir()) / "astg_web"
MAX_WAV, MAX_FILES, TTL = 300 * 2**20, 50 * 2**20, 20 * 60
JOBS = {}
shutil.rmtree(ROOT, ignore_errors=True)
ROOT.mkdir(parents=True)
app = FastAPI(title="Audio Steganography")


def cleaner():  # temporary files never outlive TTL
    while True:
        time.sleep(60)
        for k, j in list(JOBS.items()):
            if time.time() - j["t"] > TTL:
                JOBS.pop(k, None)
                shutil.rmtree(j["dir"], ignore_errors=True)


threading.Thread(target=cleaner, daemon=True).start()


async def save(up: UploadFile, dest: Path, limit: int):
    n = 0
    with open(dest, "wb") as f:
        while chunk := await up.read(1 << 20):
            n += len(chunk)
            if n > limit:
                raise HTTPException(413, "File is too large.")
            f.write(chunk)
    return n


def new_job():
    jid = uuid.uuid4().hex
    d = ROOT / jid
    d.mkdir()
    JOBS[jid] = dict(dir=d, pct=0, stage="Queued", status="running", t=time.time(), error=None, result=None)
    return jid, d


def run(jid, fn):
    job = JOBS[jid]

    def prog(v):
        job["pct"] = max(job["pct"], min(int(v), 99))
        job["stage"] = ("Building payload" if v < 22 else "Encrypting" if v < 36 else "Embedding bits" if v < 90 else "Finalising")

    def go():
        try:
            job["result"] = fn(prog)
            job["pct"], job["stage"], job["status"] = 100, "Complete", "done"
        except Exception as e:  # message is user-facing; passwords are never included
            job["error"], job["status"] = str(e), "error"
    threading.Thread(target=go, daemon=True).start()


def wav_ok(name):
    if not (name or "").lower().endswith(".wav"):
        raise HTTPException(400, "Please upload a .wav file.")


@app.get("/api/info")
def info():
    return engine.info()


@app.post("/api/capacity")
async def capacity(audio: UploadFile = File(...)):
    wav_ok(audio.filename)
    jid, d = new_job()
    try:
        await save(audio, d / "probe.wav", MAX_WAV)
        cap, ch, rate, bits = engine.capacity(d / "probe.wav")
        return dict(capacity=cap, channels=ch, rate=rate, bits=bits)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "Not a valid uncompressed PCM WAV file.")
    finally:
        JOBS.pop(jid, None)
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/encode")
async def encode(audio: UploadFile = File(...), password: str = Form(...), message: str = Form(""),
                 files: list[UploadFile] = File(default=[]), compression: int = Form(6), verify: bool = Form(True),
                 timeout: int = Form(60), include_password: bool = Form(True), send: bool = Form(False),
                 recipient: str = Form(""), gmail: str = Form(""), app_password: str = Form(""),
                 subject: str = Form(""), body: str = Form("")):
    wav_ok(audio.filename)
    if len(password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters.")
    if compression not in (1, 6, 9) or timeout not in (15, 30, 60, 120, 180, 300):
        raise HTTPException(400, "Invalid settings.")
    if send and not ("@" in recipient and "@" in gmail and app_password):
        raise HTTPException(400, "Enter the recipient, your Gmail and the Gmail app password.")
    if send and os.environ.get("RENDER"):
        raise HTTPException(400, "Email sending is blocked on this hosted server. Download the WAV and send it yourself, or run the app on your computer.")
    files = [f for f in files if f.filename]
    if not message and not files:
        raise HTTPException(400, "Enter a message or choose files to hide.")
    jid, d = new_job()
    try:
        (d / "in").mkdir()
        (d / "files").mkdir()
        wav = d / "in" / Path(audio.filename).name
        await save(audio, wav, MAX_WAV)
        saved, budget = [], MAX_FILES
        for i, f in enumerate(files):
            sub = d / "files" / str(i)
            sub.mkdir()
            p = sub / Path(f.filename.replace("\\", "/")).name
            budget -= await save(f, p, budget)
            saved.append(p)
    except HTTPException:
        shutil.rmtree(d, ignore_errors=True); JOBS.pop(jid, None)
        raise

    def work(prog):
        out = engine.encode(d, wav, password, message, saved, prog, compression, verify)
        shutil.rmtree(d / "files", ignore_errors=True)
        res = dict(file=Path(out).name, size=Path(out).stat().st_size, email=None, email_error=None)
        if send:  # credentials are used once, never stored or logged
            job = JOBS[jid]

            def mprog(p, t):
                job["pct"] = max(job["pct"], min(int(p), 99))
                job["stage"] = t.replace("\u00e2\u20ac\u00a6", "\u2026")
            ok, err = engine.send_email(gmail.strip(), app_password, recipient.strip(), password, out,
                                        subject or "Encoded audio file", body, include_password, timeout, mprog)
            res["email"], res["email_error"] = ("sent", None) if ok else ("failed", err)
        return res
    run(jid, work)
    return dict(job=jid)


@app.post("/api/decode")
async def decode(audio: UploadFile = File(...), password: str = Form(...)):
    wav_ok(audio.filename)
    jid, d = new_job()
    try:
        wav = d / "encoded.wav"
        await save(audio, wav, MAX_WAV)
    except HTTPException:
        shutil.rmtree(d, ignore_errors=True); JOBS.pop(jid, None)
        raise
    run(jid, lambda prog: engine.decode(d, wav, password, prog))
    return dict(job=jid)


@app.get("/api/jobs/{jid}")
def job(jid: str):
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "Job expired or not found.")
    return {k: j[k] for k in ("pct", "stage", "status", "error", "result")}


@app.get("/api/jobs/{jid}/download/{kind}/{name}")
def download(jid: str, kind: str, name: str):
    j = JOBS.get(jid)
    if not j or kind not in ("out", "decoded"):
        raise HTTPException(404, "Not found.")
    d = j["dir"] / kind
    match = next((p for p in d.glob("*") if p.is_file() and p.name == name), None)
    if not match:
        raise HTTPException(404, "File not found.")
    return FileResponse(match, filename=match.name)


app.mount("/assets", StaticFiles(directory=BASE / "assets"), name="assets")
app.mount("/", StaticFiles(directory=BASE / "frontend", html=True), name="site")

if __name__ == "__main__":
    print("\n  Open http://localhost:8000 in your browser\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)