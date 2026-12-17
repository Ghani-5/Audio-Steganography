# ============================================================
# Audio Steganography â€” Speed + Multi-File + Progress
# Single-file Tkinter application
#
# Required packages:
#   pip install cryptography tkinterdnd2
#   pip install numpy           â† optional but recommended (10-50x faster LSB)
#
# SPEED IMPROVEMENTS (v5):
#   â€¢ numpy vectorised LSB embed/extract (auto-detected, Python fallback)
#   â€¢ zlib compression level 9 â†’ 6  (30-40% faster with similar ratio)
#   â€¢ get_lsb_positions uses range() object â€” no list allocation
#   â€¢ positions array converted to np.array once, not per-bit
#
# NEW FEATURES (v5):
#   â€¢ Multi-file selection (Ctrl/Shift in dialog)
#   â€¢ File count, names, total size preview
#   â€¢ All selected files decoded to Decoded_Output/ with unique names
#   â€¢ Real progress bar: payloadâ†’compressâ†’encryptâ†’LSBâ†’writeâ†’email
#   â€¢ Buttons disabled during background tasks, re-enabled after
#
# BACKWARD COMPATIBLE:
#   â€¢ Reads v1/v2 (no compression), v3 (compression), v4+ payloads
#   â€¢ New version byte 0x04 for multi-file payloads
# ============================================================

# PATCH NOTES (v6 format)
#   1. Position seed now comes from the PBKDF2 output (not a fast SHA-256),
#      so guessing a password costs a full PBKDF2 run again.
#   2. Position order is a keyed non-linear Feistel permutation
#      (cycle-walking), replacing the linear affine pattern.
#   5. numpy is used for the NEW format too (chunked, constant memory);
#      pure-Python fallback gives identical results.
#   6. A bad embedded filename skips that file instead of aborting decode.
#   8. Capacity errors are raised eagerly (not lazily from a generator).
#   9. Relative output folders resolve under ~/AudioSteganography/.
#  10. grab_set() is wrapped (wait_visibility + TclError guard) for Linux.
#  Files written by the previous build (format byte 5) still decode.

import sys

# â”€â”€ Hard dependency: cryptography â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    import tkinter as tk
    from tkinter import messagebox
    _r = tk.Tk(); _r.withdraw()
    messagebox.showerror("Missing Dependency",
        "The 'cryptography' package is not installed.\n\n"
        "Run:  pip install cryptography\n\nThen restart.")
    sys.exit(1)

# â”€â”€ Optional: numpy for 10-50x faster LSB operations â”€â”€â”€â”€â”€â”€â”€â”€â”€
try:
    import numpy as _np
    _NUMPY = True
except ImportError:
    _NUMPY = False

# â”€â”€ Soft dependency: tkinterdnd2 â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
DND_AVAILABLE = False
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    DND_AVAILABLE = True
except ImportError:
    DND_AVAILABLE = False

import tkinter as tk
from tkinter import messagebox, filedialog, ttk, scrolledtext
import os, threading, wave, smtplib, random, json
import hashlib, hmac, base64, zlib, string, secrets, ssl
import math, tempfile, time, itertools, socket, queue, re
from pathlib import Path

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.audio import MIMEAudio

# â”€â”€ Constants â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
MAGIC             = b"ASTEG"
VERSION_LEGACY    = 0x03   # v4 single-file + compression
VERSION_MULTIFILE = 0x04   # v5 multi-file  + compression  (new)
HEADER_BYTES      = 26
PBKDF2_ITERS      = 100_000
FERNET_OVERHEAD   = 100
ZLIB_LEVEL        = 6      # was 9; level 6 is 30-40% faster, similar ratio


# New format: sample LSB header, keyed permutation, versioned KDF.
LEGACY_AFFINE_FORMAT = 5   # previous build: affine positions, SHA-256 seed (read-only)
NEW_FORMAT = 6             # keyed Feistel positions, seed from PBKDF2 output
NEW_STYLE_FORMATS = (LEGACY_AFFINE_FORMAT, NEW_FORMAT)   # sample-LSB header
PBKDF2_ITERS_NEW = 600_000
MAX_PAYLOAD = 50_000_000
MAX_RAW = 100_000_000
SETTINGS_PATH = Path.home() / ".audio_steganography_settings.json"
DEFAULTS = dict(compression=6, password_length=20, output="Output", decoded="Decoded_Output", verify=True, timeout=120, include_password=True, numpy=True)
settings = DEFAULTS.copy()
try:
    loaded = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    for k,v in DEFAULTS.items():
        if type(loaded.get(k)) is type(v): settings[k] = loaded[k]
    if settings['compression'] not in (1,6,9): settings['compression']=6
    if settings['password_length'] not in (8,12,16,20,24,32): settings['password_length']=20
    if settings['timeout'] not in (15,30,60,120,180,300): settings['timeout']=30
except (OSError, ValueError, AttributeError): pass

BASE_DIR = Path.home() / "AudioSteganography"

def resolve_dir(p):
    """Relative output folders live under ~/AudioSteganography (not the CWD)."""
    p = os.path.expanduser(str(p))
    return p if os.path.isabs(p) else str(BASE_DIR / p)

def _use_np():
    return _NUMPY and bool(settings.get('numpy', True))

def safe_grab(win, wait=True):
    """grab_set() fails on X11 if the window is not yet viewable."""
    try:
        if wait: win.wait_visibility()
        win.grab_set()
    except tk.TclError:
        pass

def safe_output(folder, name):
    if (not isinstance(name,str) or not name or len(name)>200 or name in ('.','..')
            or any(c in name for c in '/\\:*?"<>|') or any(ord(c)<32 for c in name)
            or name.rstrip(' .') != name):
        raise ValueError("Unsafe embedded filename")
    if name.split('.')[0].upper() in {'CON','PRN','AUX','NUL', *('COM'+str(i) for i in range(1,10)), *('LPT'+str(i) for i in range(1,10))}: raise ValueError("Reserved filename")
    return unique_path(os.path.join(folder,name))

def save_extracted(path, data):
    with open(path,'xb') as f: f.write(data)

def _save_entry(outdir, fn, fb, expected_sha, results):
    """Verify + save one embedded file. A bad entry is skipped, never fatal."""
    if hashlib.sha256(fb).hexdigest() != expected_sha:
        results.append(f"âš  FILE SHA256 MISMATCH: {fn} â€” may be corrupted")
        return False
    try:
        op = safe_output(outdir, fn)
        save_extracted(op, fb)
    except (ValueError, OSError) as e:
        results.append(f"âš  Skipped '{fn}': {e}")
        return False
    results.append(f"âœ” Hidden File '{fn}' (SHA256 verified):\n   Saved: {op}")
    return True

def bounded_decompress(data):
    d=zlib.decompressobj(); out=d.decompress(data,MAX_RAW+1)
    if len(out)>MAX_RAW or not d.eof or d.unused_data: raise ValueError("Invalid or oversized compressed payload")
    return out

# â”€â”€ Keyed Feistel permutation of [0, n) with cycle-walking â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Non-linear (unlike the old affine map), unique positions, O(1) memory.
# The numpy and pure-Python versions compute identical results.
_M64 = 0xFFFFFFFFFFFFFFFF
_FEISTEL_ROUNDS = 6
_C1, _C2 = 0xBF58476D1CE4E5B9, 0x94D049BB133111EB

def _feistel_setup(pos_key, n):
    h = max(1, ((n - 1).bit_length() + 1) // 2)       # 2**(2h) >= n
    rks = [int.from_bytes(hashlib.sha256(pos_key + bytes([r])).digest()[:8], 'big')
           for r in range(_FEISTEL_ROUNDS)]
    return h, rks

def _mix_py(x, rk):
    z = (x + rk) & _M64
    z = ((z ^ (z >> 30)) * _C1) & _M64
    z = ((z ^ (z >> 27)) * _C2) & _M64
    return z ^ (z >> 31)

def _perm_py(i, n, h, rks):
    hm = (1 << h) - 1
    while True:
        l, r = i >> h, i & hm
        for rk in rks:
            l, r = r, l ^ (_mix_py(r, rk) & hm)
        i = (l << h) | r
        if i < n: return i

def _perm_np(idx, n, h, rks):
    np = _np
    u = np.uint64
    hm, hh, nn = u((1 << h) - 1), u(h), u(n)
    s30, s27, s31, c1, c2 = u(30), u(27), u(31), u(_C1), u(_C2)
    res = np.empty(len(idx), dtype=np.uint64)
    cur, where = idx.astype(np.uint64), np.arange(len(idx))
    while len(cur):
        l, r = cur >> hh, cur & hm
        for rk in rks:
            z = r + u(rk)
            z = (z ^ (z >> s30)) * c1
            z = (z ^ (z >> s27)) * c2
            z = z ^ (z >> s31)
            l, r = r, l ^ (z & hm)
        cur = (l << hh) | r
        done = cur < nn
        res[where[done]] = cur[done]
        cur, where = cur[~done], where[~done]
    return res

CHUNK = 1 << 18          # multiple of 8 so chunks stay byte-aligned

def chunked(it, size=CHUNK):
    it = iter(it)
    while True:
        c = list(itertools.islice(it, size))
        if not c: return
        yield c

def position_chunks(pos_key, count, total):
    """Eager capacity check (raises immediately), then lazy chunks of positions."""
    n = total - HEADER_BYTES*8
    if n <= 0 or count > n: raise ValueError("Insufficient audio capacity")
    h, rks = _feistel_setup(pos_key, n)
    base = HEADER_BYTES*8
    def gen():
        for st in range(0, count, CHUNK):
            en = min(count, st + CHUNK)
            if _use_np():
                idx = _np.arange(st, en, dtype=_np.uint64)
                yield (_perm_np(idx, n, h, rks) + _np.uint64(base)).astype(_np.intp)
            else:
                yield [base + _perm_py(i, n, h, rks) for i in range(st, en)]
    return gen()

def legacy_affine_positions(salt, password, count, total):
    """Positions used by the previous build (format byte 5). Read-only support."""
    n = total - HEADER_BYTES*8
    if count > n or n <= 0: raise ValueError("Insufficient audio capacity")
    seed = hashlib.sha256(salt+password.encode()).digest()
    a = int.from_bytes(seed[:16],'big') % n or 1
    while math.gcd(a,n) != 1: a = (a+1) % n or 1
    b = int.from_bytes(seed[16:],'big') % n
    return (HEADER_BYTES*8 + (a*i+b) % n for i in range(count))

def transfer_samples(frames, width, chunks, data=None, length=0, progress=None):
    """Embed `data` into / extract `length` bytes from sample LSBs.
    `chunks` yields lists/arrays of sample indices (multiples of 8 except never
    the last, because payload sizes are whole bytes)."""
    embed = data is not None
    nbits = len(data)*8 if embed else length*8
    out = None if embed else bytearray(length)
    use_np = _use_np()
    if use_np:
        fa  = _np.frombuffer(frames, dtype=_np.uint8)
        src = _np.frombuffer(data, dtype=_np.uint8) if embed else None
    done = 0
    for chunk in chunks:
        k = len(chunk)
        if k == 0: continue
        if done + k > nbits: raise ValueError("Position stream longer than payload")
        if use_np:
            idx = _np.asarray(chunk, dtype=_np.intp) * width
            if embed:
                bits = _np.unpackbits(src[done//8:(done+k+7)//8])[:k]
                fa[idx] = (fa[idx] & 0xFE) | bits
            else:
                pb = _np.packbits((fa[idx] & 1).astype(_np.uint8))
                out[done//8:done//8+len(pb)] = pb.tobytes()
        else:
            for j, p in enumerate(chunk):
                b = p*width; i = done + j
                if embed: frames[b] = (frames[b] & 254) | ((data[i>>3] >> (7-(i&7))) & 1)
                else: out[i>>3] |= (frames[b] & 1) << (7-(i&7))
        done += k
        if progress: progress(40 + int(30*done/max(1,nbits)))
    if done != nbits: raise ValueError("Position stream shorter than payload")
    return None if embed else bytes(out)

def header_chunks():
    return chunked(range(HEADER_BYTES*8))

def read_header(frames,width):
    if len(frames)//width >= HEADER_BYTES*8:
        h = transfer_samples(frames,width,header_chunks(),length=HEADER_BYTES)
        if h[:5]==MAGIC and h[5] in NEW_STYLE_FORMATS: return h
    return bytes(frames[:HEADER_BYTES])

# ============================================================
# KEY DERIVATION  (unchanged)
# ============================================================
def derive_key(password, salt, iterations=PBKDF2_ITERS):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def derive_keys_v6(password, salt):
    """One slow PBKDF2 run -> independent Fernet key and position key."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=PBKDF2_ITERS_NEW)
    master = kdf.derive(password.encode())
    fk = hmac.new(master, b'astg-v6-fernet',    hashlib.sha256).digest()
    pk = hmac.new(master, b'astg-v6-positions', hashlib.sha256).digest()
    return base64.urlsafe_b64encode(fk), pk


# ============================================================
# RANDOMIZED LSB POSITION GENERATOR
# Uses range() object directly â€” no large list allocation.
# ============================================================
def get_lsb_positions(salt, password, num_bits, total_frames):
    seed_int  = int.from_bytes(
        hashlib.sha256(salt + password.encode()).digest(), 'big')
    rng       = random.Random(seed_int)
    available = total_frames - HEADER_BYTES
    if num_bits > available:
        raise ValueError(
            f"Audio file is too short.\n\n"
            f"Bits needed : {num_bits:,}\nAvailable   : {available:,}")
    # range() avoids allocating a list of all frame indices
    return rng.sample(range(HEADER_BYTES, total_frames), num_bits)


# ============================================================
# FAST LSB EMBED / EXTRACT
# numpy path: vectorised uint8 array ops â€” up to 50x faster.
# Python path: chunked loop with progress callbacks.
# ============================================================
def _extract_lsb(frames_ba, positions, plen, progress_cb=None):
    """Extract plen encrypted bytes from frames_ba LSBs."""
    nbits = len(positions)
    if _NUMPY:
        pos_np = _np.asarray(positions, dtype=_np.intp)
        fa     = _np.frombuffer(frames_ba, dtype=_np.uint8)
        bits   = (fa[pos_np] & 1).astype(_np.uint8)
        pad    = (-nbits) % 8
        if pad:
            bits = _np.concatenate([bits, _np.zeros(pad, dtype=_np.uint8)])
        result = _np.packbits(bits).tobytes()[:plen]
        if progress_cb: progress_cb(70)
        return result
    else:
        enc   = bytearray(plen)
        chunk = max(nbits // 40, 1)
        for bi, fp in enumerate(positions):
            enc[bi >> 3] |= (frames_ba[fp] & 1) << (7 - (bi & 7))
            if progress_cb and bi % chunk == 0:
                progress_cb(30 + int(40 * bi / nbits))
        return bytes(enc)


# ============================================================
# COMPRESS + ENCRYPT / DECRYPT + DECOMPRESS
# ============================================================
def compress_and_encrypt(raw_bytes, password, salt):
    compressed = zlib.compress(raw_bytes, level=settings["compression"])
    fernet_key = derive_key(password, salt)
    return Fernet(fernet_key).encrypt(compressed)

def decrypt_and_decompress(enc_bytes, password, salt, version_byte, fernet_key=None):
    if fernet_key is None:
        fernet_key = derive_key(password, salt, PBKDF2_ITERS_NEW if version_byte in NEW_STYLE_FORMATS else PBKDF2_ITERS)
    decrypted  = Fernet(fernet_key).decrypt(enc_bytes)
    if version_byte >= 0x03:           # v3/v4/v5 â€” compressed
        return bounded_decompress(decrypted)
    return decrypted                   # v1/v2 â€” no compression


# ============================================================
# UNIQUE PATH HELPER  (unchanged)
# ============================================================
def unique_path(path):
    if not os.path.exists(path): return path
    base, ext = os.path.splitext(path)
    c = 1
    while True:
        p = f"{base}_{c}{ext}"
        if not os.path.exists(p): return p
        c += 1


# ============================================================
# THREAD-SAFE UI HELPERS  (unchanged)
# ============================================================
def ui_show_error(title, msg):
    root.after(0, lambda: messagebox.showerror(title, msg))

def ui_show_info(title, msg):
    root.after(0, lambda: messagebox.showinfo(title, msg))

def ui_destroy(window):
    root.after(0, window.destroy)

def ui_set_status(msg, color="#333333"):
    root.after(0, lambda: status_var.set(msg))
    root.after(0, lambda: status_label.config(fg=color))

def ui_set_integrity(msg, color="#333333"):
    root.after(0, lambda: integrity_var.set(msg))
    root.after(0, lambda: integrity_label.config(fg=color))

def ui_progress(value, mode="determinate"):
    """Update progress bar (0-100), thread-safe."""
    def _do():
        progress_bar.stop()
        progress_bar.config(mode=mode)
        if mode == "indeterminate":
            progress_bar.start(15)
        else:
            progress_bar.stop()
            progress_var.set(value)
    root.after(0, _do)

def ui_progress_stop():
    root.after(0, lambda: (progress_bar.stop(), progress_var.set(0)))

def ui_set_buttons(state):
    """Enable/disable all action buttons â€” thread-safe."""
    root.after(0, lambda: [btn.config(state=state) for btn in _action_buttons])


# ============================================================
# PASSWORD GENERATOR  (unchanged)
# ============================================================
def generate_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    pwd = ''.join(secrets.choice(alphabet) for _ in range(settings["password_length"]))
    encode_password_entry.delete(0, tk.END)
    encode_password_entry.insert(0, pwd)
    ui_set_status("Random password generated.", "#2e7d32")


# ============================================================
# MULTI-FILE STATE
# _selected_files holds the list of absolute paths chosen by
# the user.  browse_secret_files() populates it.
# ============================================================
_selected_files = []   # list[str] â€” absolute paths

def _refresh_file_preview():
    """Update file_info_var label to show count, names, total size."""
    if not _selected_files:
        file_info_var.set("")
        return
    total = sum(os.path.getsize(p) for p in _selected_files if os.path.exists(p))
    kb    = total // 1024
    names = [os.path.basename(p) for p in _selected_files]
    if len(names) == 1:
        ext  = os.path.splitext(_selected_files[0])[1] or "(no ext)"
        info = f"Name: {names[0]}  |  Size: {total:,} bytes ({kb} KB)  |  Type: {ext}"
    else:
        preview = ", ".join(names[:4])
        if len(names) > 4:
            preview += f"  â€¦ +{len(names)-4} more"
        info = (f"{len(names)} files: {preview}\n"
                f"Total size: {total:,} bytes ({kb} KB)")
    file_info_var.set(info)

def browse_secret_files():
    """Multi-select file dialog â€” populates _selected_files."""
    global _selected_files
    paths = filedialog.askopenfilenames(
        title="Select File(s) to Hide  (hold Ctrl / Shift for multiple)")
    if not paths:
        return
    _selected_files = list(paths)
    secret_file_entry.config(state='normal')
    secret_file_entry.delete(0, tk.END)
    if len(_selected_files) == 1:
        secret_file_entry.insert(0, _selected_files[0])
    else:
        secret_file_entry.insert(0, f"{len(_selected_files)} files selected")
    secret_file_entry.config(state='readonly')
    _refresh_file_preview()
    root.after(100, update_capacity_display)


# ============================================================
# PAYLOAD BUILD v5 â€” supports multiple files
# ============================================================
def build_payload_v5(mode, message_text, file_paths, progress_cb=None):
    """
    Build JSON payload with optional text and/or multiple files.
    Backward-compat fields (has_file/filename/file_data/file_sha256)
    are populated for single-file cases so v4 decoders still work.
    """
    payload = {
        "version":    5,
        "has_text":   False, "text_data":  "",  "text_sha256":  "",
        "has_file":   False, "filename":   "",  "file_data":    "", "file_sha256": "",
        "has_files":  False, "files":      []
    }
    if mode in ("text", "both") and message_text:
        tb = message_text.encode('utf-8')
        payload.update(has_text=True,
                       text_data=base64.b64encode(tb).decode('ascii'),
                       text_sha256=hashlib.sha256(tb).hexdigest())
    if progress_cb: progress_cb(8)

    if mode in ("file", "both") and file_paths:
        files_list = []
        n = len(file_paths)
        for idx, fp in enumerate(file_paths):
            with open(fp, 'rb') as fh:
                fb = fh.read()
            files_list.append({
                "filename":    os.path.basename(fp),
                "file_data":   base64.b64encode(fb).decode('ascii'),
                "file_sha256": hashlib.sha256(fb).hexdigest()
            })
            if progress_cb: progress_cb(8 + int(7 * (idx + 1) / n))
        payload["has_files"] = True
        payload["files"]     = files_list
        # Single-file backward compat fields
        if False:  # new format does not duplicate single-file data
            payload["has_file"]    = True
            payload["filename"]    = files_list[0]["filename"]
            payload["file_data"]   = files_list[0]["file_data"]
            payload["file_sha256"] = files_list[0]["file_sha256"]
    if progress_cb: progress_cb(15)
    return payload


# ============================================================
# CAPACITY ESTIMATOR  (updated for multi-file)
# ============================================================
def estimate_payload_size(mode, message_text, file_paths):
    try:
        raw = json.dumps(
            build_payload_v5(mode, message_text or "", file_paths or []),
            separators=(',', ':')).encode('utf-8')
        compressed = zlib.compress(raw, level=settings["compression"])
        estimated  = 4 * ((57 + ((len(compressed)//16)+1)*16 + 2)//3)
        return estimated, len(raw)
    except Exception:
        return None, None

_capacity_generation=0
_capacity_timer=None
_capacity_running=False
_capacity_results=queue.Queue()

def update_capacity_display(*_):
    global _capacity_generation,_capacity_timer
    _capacity_generation+=1
    if _capacity_timer is not None: root.after_cancel(_capacity_timer)
    _capacity_timer=root.after(350,_capacity_start)

def _capacity_start():
    global _capacity_timer,_capacity_running
    _capacity_timer=None
    if _capacity_running:
        _capacity_timer=root.after(350,_capacity_start); return
    path=filepath_entry.get().strip(); mode=hide_mode_var.get()
    msg=message_entry.get().strip() if mode in ('text','both') else ''
    files=list(_selected_files) if mode in ('file','both') else []
    if not os.path.isfile(path):
        capacity_var.set('Select a WAV file to see capacity.'); return
    generation=_capacity_generation
    capacity_var.set('Checking WAV capacity and compressed payloadâ€¦')
    _capacity_running=True
    def worker():
        try:
            with wave.open(path,'rb') as wf:
                available=max(0,(wf.getnframes()*wf.getnchannels()-HEADER_BYTES*8)//8)
            required,_=estimate_payload_size(mode,msg,files)
            label=f'WAV capacity: {available:,} bytes ({available/1024:.2f} KiB)'
            color='#1565c0'
            if required is not None:
                fits=required<=available
                label+=f'\nEncrypted payload: {required:,} bytes â€” '+('Fits' if fits else f'INSUFFICIENT SPACE (short by {required-available:,} bytes)')
                color='#2e7d32' if fits else '#b71c1c'
            else: label+='\nPayload size unavailable; checked again during encoding.'
        except Exception as e: label=f'Capacity check error: {e}'; color='#b71c1c'
        _capacity_results.put((generation,label,color))
    threading.Thread(target=worker,daemon=True).start()
    root.after(100,_capacity_poll)

def _capacity_poll():
    global _capacity_running
    try: generation,label,color=_capacity_results.get_nowait()
    except queue.Empty:
        root.after(100,_capacity_poll); return
    _capacity_running=False
    if generation==_capacity_generation:
        capacity_var.set(label); capacity_label.config(fg=color)

# ============================================================
# ENCODE CORE
# All heavy work here â€” called from a worker thread.
# progress_cb(int 0-100) is called at each stage.
# ============================================================
def _encode_core(audio_path, password, mode,
                 message_text, file_paths, progress_cb=None):
    def _p(v):
        if progress_cb: progress_cb(v)

    try:
        # Stage 1: Build payload  (0-15 %)
        _p(2)
        raw_meta = json.dumps(
            build_payload_v5(mode, message_text, file_paths,
                             progress_cb=_p if progress_cb else None),
            separators=(',', ':')).encode('utf-8')
        _p(15)

        # Stage 2: Compress  (15-22 %)
        compressed = zlib.compress(raw_meta, level=settings["compression"])
        _p(22)
        required = 4 * ((57 + ((len(compressed)//16)+1)*16 + 2)//3)
        with wave.open(audio_path,'rb') as probe:
            available=max(0,(probe.getnframes()*probe.getnchannels()-HEADER_BYTES*8)//8)
        if required > available:
            return None, (f"Insufficient WAV capacity.\n\nRequired encrypted payload: {required:,} bytes\nAvailable capacity: {available:,} bytes\nShortfall: {required-available:,} bytes\n\nChoose a longer WAV or reduce the secret data.")
        # Stage 3: Derive key + Fernet encrypt  (22-33 %)
        salt       = os.urandom(16)
        fernet_key, pos_key = derive_keys_v6(password, salt)
        enc        = Fernet(fernet_key).encrypt(compressed)
        _p(33)

        plen  = len(enc)
        nbits = plen * 8

        # Stage 4: Read WAV frames  (33-36 %)
        with wave.open(audio_path, mode='rb') as audio:
            params = audio.getparams()
            frames = bytearray(audio.readframes(audio.getnframes()))
        _p(36)

        width=params.sampwidth
        if len(frames)!=params.nframes*params.nchannels*width: raise ValueError("Truncated WAV")
        if plen>MAX_PAYLOAD or len(raw_meta)>MAX_RAW: raise ValueError("Payload exceeds configured safety limit")
        header=MAGIC+bytes([NEW_FORMAT])+salt+plen.to_bytes(4,'big')
        nsamp=len(frames)//width
        pos_chunks=position_chunks(pos_key,nbits,nsamp)      # raises eagerly if too small
        transfer_samples(frames,width,header_chunks(),data=header)
        transfer_samples(frames,width,pos_chunks,data=enc,progress=_p)
        _p(82)
        if settings['verify']:
            recovered=transfer_samples(frames,width,position_chunks(pos_key,nbits,nsamp),length=plen)
            if recovered!=enc: raise ValueError("Verification failed")
        outdir=resolve_dir(settings['output']); os.makedirs(outdir,exist_ok=True)
        outpath=unique_path(os.path.join(outdir,os.path.basename(audio_path)))
        fd,tmp=tempfile.mkstemp(dir=outdir,suffix='.tmp'); os.close(fd)
        try:
            with wave.open(tmp,'wb') as oa:
                oa.setparams(params); oa.writeframes(frames)
            os.replace(tmp,outpath)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        _p(90)

        return outpath, None

    except PermissionError as e:
        return None, f"Permission denied:\n{e}\n\nClose the file and try again."
    except FileNotFoundError as e:
        return None, f"File not found:\n{e}"
    except wave.Error as e:
        return None, (f"Unsupported/corrupted WAV:\n{e}\n\n"
                      "Use an uncompressed PCM WAV file.")
    except Exception as e:
        return None, f"Encoding error: {e}"


# ============================================================
# ENCODE ONLY
# ============================================================
def encode_only():
    audio_path = filepath_entry.get().strip()
    password   = encode_password_entry.get()
    mode       = hide_mode_var.get()

    if not audio_path:
        messagebox.showerror("Missing Input", "Please select a WAV file."); return
    if not os.path.exists(audio_path):
        messagebox.showerror("File Not Found", "WAV file does not exist."); return
    if not password:
        messagebox.showerror("Missing Password", "Please enter an encode password."); return

    message_text = None
    file_paths   = []

    if mode in ("text", "both"):
        message_text = message_entry.get().strip()
        if not message_text:
            messagebox.showerror("Missing Data", "Please enter a secret message."); return

    if mode in ("file", "both"):
        if not _selected_files:
            messagebox.showerror("Missing File", "Please select at least one file to hide."); return
        for p in _selected_files:
            if not os.path.exists(p):
                messagebox.showerror("File Not Found",
                    f"Selected file not found:\n{p}"); return
        file_paths = list(_selected_files)

    ui_set_status("Encodingâ€¦", "#1565c0")
    ui_set_integrity("", "#333333")
    ui_progress(0)
    ui_set_buttons('disabled')

    # Capture values on main thread
    _ap, _pw, _mo = audio_path, password, mode
    _mt, _fp = message_text, file_paths

    def _run():
        outpath, err = _encode_core(
            _ap, _pw, _mo, _mt, _fp, progress_cb=ui_progress)
        ui_progress(100 if not err else 0)
        ui_set_buttons('normal')
        if err:
            ui_progress_stop()
            ui_set_status("Encoding failed.", "#b71c1c")
            ui_show_error("Insufficient Audio Capacity" if err.startswith("Insufficient WAV capacity") else "Encode Error", err)
        else:
            ui_set_status(f"Encoded â†’ {outpath}", "#2e7d32")
            lbl = {"text":"Text","file":"File","both":"Text + File"}[_mo]
            n   = len(_fp)
            detail = f"  ({n} file{'s' if n>1 else ''} hidden)" if _fp else ""
            ui_show_info("Encode Complete",
                f"Audio encoded successfully!\n\n"
                f"Mode   : {lbl}{detail}\n"
                f"Output : {outpath}")

    threading.Thread(target=_run, daemon=True).start()


# ============================================================
# ENCODE & SEND EMAIL
# ============================================================
def encode_and_send():
    audio_path      = filepath_entry.get().strip()
    password        = encode_password_entry.get()
    mode            = hide_mode_var.get()
    email           = email_entry.get().strip()
    sender_email    = sender_email_entry.get().strip()
    sender_password = sender_pass_entry.get().strip()
    email_subject   = subject_entry.get().strip()
    email_body      = body_text.get("1.0", tk.END).strip()

    if not audio_path:
        messagebox.showerror("Missing Input", "Please select a WAV file."); return
    if not os.path.exists(audio_path):
        messagebox.showerror("File Not Found", "WAV file does not exist."); return
    if not password:
        messagebox.showerror("Missing Password", "Please enter an encode password."); return
    if not email or "@" not in email:
        messagebox.showerror("Invalid Email", "Enter a valid recipient email."); return
    if not sender_email or "@" not in sender_email:
        messagebox.showerror("Invalid Email", "Enter your Gmail address."); return
    if not sender_password:
        messagebox.showerror("Missing Credentials", "Enter your Gmail App Password."); return

    message_text = None
    file_paths   = []

    if mode in ("text", "both"):
        message_text = message_entry.get().strip()
        if not message_text:
            messagebox.showerror("Missing Data", "Please enter a secret message."); return

    if mode in ("file", "both"):
        if not _selected_files:
            messagebox.showerror("Missing File", "Please select at least one file to hide."); return
        for p in _selected_files:
            if not os.path.exists(p):
                messagebox.showerror("File Not Found",
                    f"Selected file not found:\n{p}"); return
        file_paths = list(_selected_files)

    if not email_subject:
        email_subject = "Audio Steganography â€” Your Decode Password"
    if not email_body:
        email_body = ("A secret message or file has been hidden inside "
                      "the attached audio file.\n\n"
                      "Decode Password: {password}\n\n"
                      "Use the Audio Steganography app to decode it.")

    ui_set_status("Encodingâ€¦", "#1565c0")
    ui_set_integrity("", "#333333")
    ui_progress(0)
    ui_set_buttons('disabled')

    _ap  = audio_path;      _pw   = password;      _mo = mode
    _mt  = message_text;    _fp   = file_paths
    _se  = sender_email;    _sp   = sender_password
    _em  = email;           _esub = email_subject;  _ebo = email_body

    progress_window=tk.Toplevel(root)
    progress_window.title("Encode & Send Email")
    progress_window.transient(root)
    progress_window.resizable(False,False)
    progress_window.protocol("WM_DELETE_WINDOW",lambda: None)
    safe_grab(progress_window)
    stage_var=tk.StringVar(value="Preparing secret payloadâ€¦")
    percent_var=tk.DoubleVar(value=0)
    percent_text=tk.StringVar(value="0% overall")
    tk.Label(progress_window,text="Encoding and sending email",font=("Arial",13,"bold")).pack(padx=24,pady=(18,8))
    tk.Label(progress_window,textvariable=stage_var,wraplength=420,justify="left").pack(padx=24,pady=8)
    ttk.Progressbar(progress_window,variable=percent_var,maximum=100,length=420).pack(padx=24,pady=8)
    tk.Label(progress_window,textvariable=percent_text).pack(pady=(0,18))
    def display_progress(value,stage):
        percent_var.set(value); percent_text.set(f"{value:.0f}% overall"); stage_var.set(stage)
    def close_progress():
        if progress_window.winfo_exists(): progress_window.destroy()
    def encode_progress(value):
        ui_progress(value)
        root.after(0,lambda:display_progress(value,"Encoding and saving WAVâ€¦"))

    def _run():
        outpath, err = _encode_core(
            _ap, _pw, _mo, _mt, _fp, progress_cb=encode_progress)
        if err:
            root.after(0, close_progress)
            ui_progress_stop()
            ui_set_buttons('normal')
            ui_set_status("Encoding failed.", "#b71c1c")
            ui_show_error("Insufficient Audio Capacity" if err.startswith("Insufficient WAV capacity") else "Encode Error", err); return

        ui_set_status(f"Encoded â†’ {outpath}.  Sending emailâ€¦", "#1565c0")
        def mail_progress(percent, stage):
            ui_set_status(stage, "#1565c0")
            ui_progress(percent)
            root.after(0, lambda: display_progress(percent, stage))
        ok, mail_err = send_mail(_se, _sp, _em, _pw, outpath, _esub, _ebo, progress_cb=mail_progress)
        root.after(0, close_progress)
        ui_progress(100 if ok else 0)
        ui_set_buttons('normal')
        if ok:
            ui_set_status("Encode & email complete!", "#2e7d32")
            lbl = {"text":"Text","file":"File","both":"Text + File"}[_mo]
            n   = len(_fp)
            detail = f"  ({n} file{'s' if n>1 else ''} hidden)" if _fp else ""
            ui_show_info("Success",
                f"Audio encoded & emailed!\n\n"
                f"Mode    : {lbl}{detail}\n"
                f"Output  : {outpath}\n"
                f"Emailed : {_em}")
        else:
            ui_set_status("Encoded â€” but email failed.", "#b71c1c")
            ui_show_error("Email Error", mail_err + f"\n\nEncoded WAV saved at:\n{outpath}")

    threading.Thread(target=_run, daemon=True).start()


# ============================================================
# SEND MAIL  (unchanged logic, added ssl context)
# ============================================================
class UploadProgressMixin:
    def data(self, msg):
        self.putcmd("data")
        code, reply = self.getreply()
        if code != 354: raise smtplib.SMTPDataError(code,reply)
        if isinstance(msg,str):
            msg=re.sub(r"(?:\r\n|\n|\r(?!\n))", "\r\n", msg).encode("ascii")
        msg=re.sub(br"(?m)^\.",b"..",msg)
        if not msg.endswith(b"\r\n"): msg+=b"\r\n"
        msg+=b".\r\n"
        total=len(msg); sent=0; last=-1
        for offset in range(0,total,65536):
            chunk=msg[offset:offset+65536]
            self.send(chunk); sent+=len(chunk)
            percent=sent*100//total
            if percent!=last:
                self.upload_report(97+2*sent/total, f"Uploading email: {percent}% ({sent/1048576:.2f} / {total/1048576:.2f} MiB transmitted)")
                last=percent
        self.upload_report(99,"Upload complete â€” waiting for Gmail acceptanceâ€¦")
        return self.getreply()

class ProgressSMTP(UploadProgressMixin,smtplib.SMTP): pass
class ProgressSMTP_SSL(UploadProgressMixin,smtplib.SMTP_SSL): pass

def send_mail(sender_email, sender_password, receiver_email,
              decode_password, output_path, email_subject="", email_body="", progress_cb=None):
    stage = "Preparing attachment"
    def report(percent, text):
        nonlocal stage
        stage=text
        if progress_cb: progress_cb(percent,text)
    try:
        report(91,"Preparing email attachmentâ€¦")
        body = (email_body.replace("{password}", decode_password)
                if "{password}" in email_body
                else email_body + f"\n\nDecode Password: {decode_password}")
        if not settings["include_password"]: body=email_body.replace("{password}", "[shared separately]")
        msg = MIMEMultipart()
        msg['From'] = sender_email; msg['To'] = receiver_email
        msg['Subject'] = email_subject
        msg.attach(MIMEText(body, 'plain'))
        if not os.path.isfile(output_path): raise ValueError("Attachment missing")
        if os.path.getsize(output_path)>18_000_000: raise ValueError("Attachment too large for Gmail MIME limit")
        if os.path.exists(output_path):
            with open(output_path, 'rb') as af:
                ap = MIMEAudio(af.read(), _subtype='wav')
                ap.add_header('Content-Disposition', 'attachment',
                              filename=os.path.basename(output_path))
                msg.attach(ap)
        ctx = ssl.create_default_context()
        # Fall back to implicit TLS only before authentication or submission.
        report(93,"Connecting to Gmail (STARTTLS, port 587)â€¦")
        client=None
        try:
            try:
                client=ProgressSMTP('smtp.gmail.com',587,timeout=settings['timeout'])
                client.ehlo(); client.starttls(context=ctx); client.ehlo()
            except (OSError,smtplib.SMTPServerDisconnected,smtplib.SMTPConnectError,smtplib.SMTPHeloError):
                if client is not None: client.close()
                client=None
                report(94,"Connecting to Gmail (SSL, port 465)â€¦")
                client=ProgressSMTP_SSL('smtp.gmail.com',465,timeout=settings['timeout'],context=ctx)
                client.ehlo()
            report(96,"Authenticating with Gmailâ€¦")
            client.login(sender_email,sender_password.replace(' ',''))
            client.upload_report=report
            if client.sock: client.sock.settimeout(max(120,settings["timeout"]))
            report(97,"Submitting email envelopeâ€¦")
            refused=client.send_message(msg)
            if refused: raise smtplib.SMTPRecipientsRefused(refused)
            report(99,"Gmail accepted the message.")
        finally:
            if client is not None:
                try: client.close()
                except OSError: pass
        return True, ""
    except smtplib.SMTPAuthenticationError:
        return False, ("Gmail authentication failed.\n\n"
                       "âœ˜ Do NOT use your regular Gmail password.\n"
                       "âœ” Create a Gmail App Password:\n"
                       "  1. myaccount.google.com\n"
                       "  2. Security â†’ 2-Step Verification â†’ App Passwords\n"
                       "  3. Generate for 'Mail' â†’ paste 16-char code here.")
    except smtplib.SMTPRecipientsRefused:
        return False, "Recipient email was refused.\nCheck the address."
    except smtplib.SMTPServerDisconnected as e:
        return False, f"Gmail disconnected during: {stage}\n{e}\nCheck your network and firewall. If uploading had started, check Sent mail before retrying."
    except (TimeoutError, socket.timeout):
        return False, f"Connection timed out during: {stage}\nTry a longer SMTP timeout in Settings. If uploading had started, check Sent mail before retrying."
    except smtplib.SMTPException as e:
        return False, f"SMTP error during {stage}: {e}"
    except OSError:
        return False, ("Cannot reach Gmail SMTP (ports 587 or 465)\n\n"
                       "Check your internet connection and firewall.")
    except Exception as e:
        return False, f"Email failed: {e}"


# ============================================================
# SCROLLABLE DECODE RESULT WINDOW  (unchanged)
# ============================================================
def show_decode_result(results, integrity_ok):
    win = tk.Toplevel(root)
    win.title("Decode Result")
    win.geometry("700x520")
    win.minsize(500, 300)
    win.configure(bg="#f5f5f5")
    hc = "#2e7d32" if integrity_ok else "#b71c1c"
    ht = ("âœ”  Integrity verified â€” SHA256 matches."
          if integrity_ok else "âš   INTEGRITY WARNING â€” SHA256 mismatch!")
    tk.Label(win, text=ht, font=("Arial",11,"bold"),
             fg="white", bg=hc, pady=8, anchor='center').pack(fill=tk.X)
    txt = scrolledtext.ScrolledText(win, font=("Arial",10), wrap=tk.WORD,
                                    bg="#ffffff", relief="flat", bd=0,
                                    padx=12, pady=10)
    txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    summary = ("\n\nâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€\n\n".join(results)
               if results else "Complete â€” no payload found.")
    txt.insert(tk.END, summary)
    txt.config(state='disabled')
    tk.Button(win, text="Close", font=("Arial",10,"bold"),
              bg="#e0e0e0", relief="flat", padx=16, pady=6,
              command=win.destroy).pack(pady=(0,12))


# ============================================================
# DECODE  (supports v1/v2/v3/v4 + new v5 multi-file)
# ============================================================
def decode_audio():
    file_path = filepath_entry.get().strip()
    password  = decode_password_entry.get()

    if not file_path:
        messagebox.showerror("Missing Input", "Please select a WAV file."); return
    if not os.path.exists(file_path):
        messagebox.showerror("File Not Found", "The WAV file does not exist."); return
    if not password:
        messagebox.showerror("Missing Password", "Please enter the decode password."); return

    ui_set_integrity("Verifying integrityâ€¦", "#888888")
    ui_progress(0)
    ui_set_buttons('disabled')

    def _run():
        try:
            # Stage 1: Read WAV
            try:
                with wave.open(file_path, mode="rb") as audio:
                    width=audio.getsampwidth()
                    frames=bytearray(audio.readframes(audio.getnframes()))
                    if len(frames)!=audio.getnframes()*audio.getnchannels()*width: raise ValueError("Truncated WAV")
            except wave.Error as e:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Invalid WAV",
                    f"Unsupported or corrupted WAV file.\n\nDetails: {e}"); return
            ui_progress(10)

            if len(frames) < HEADER_BYTES:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Audio Too Short",
                    "File too short for a valid hidden payload.\n"
                    "Select the correct encoded WAV."); return

            # Stage 2: Check header
            header=read_header(frames,width)
            if header[:5] != MAGIC:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Not Encoded",
                    "No hidden data found in this WAV file.\n\n"
                    "â€¢ Wrong file â€” not encoded with this app\n"
                    "â€¢ File re-saved/converted, destroying hidden data"); return

            fv = header[5]
            if fv not in (0x01, 0x02, 0x03, 0x04, LEGACY_AFFINE_FORMAT, NEW_FORMAT):
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Unsupported Format",
                    f"Unsupported encoding version: 0x{fv:02X}.\n"
                    "This file may need a newer version of the app."); return

            salt = bytes(header[6:22])
            plen = 0
            for i in range(4): plen = (plen << 8) | header[22+i]

            if plen <= 0 or plen > 50_000_000:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Corrupted Header",
                    "Hidden data header appears corrupted.\n"
                    "File may have been modified after encoding."); return

            nbits = plen * 8
            if nbits > (len(frames)//width-HEADER_BYTES*8 if fv in NEW_STYLE_FORMATS else len(frames)-HEADER_BYTES):
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Corrupted File",
                    "Payload length exceeds what audio can hold.\n"
                    "File may be truncated or corrupted."); return
            ui_progress(15)

            # Stage 3: Generate positions
            fernet_key = None
            try:
                if fv == NEW_FORMAT:
                    fernet_key, pos_key = derive_keys_v6(password, salt)
                    positions = position_chunks(pos_key, nbits, len(frames)//width)
                elif fv == LEGACY_AFFINE_FORMAT:
                    positions = chunked(legacy_affine_positions(salt, password, nbits, len(frames)//width))
                else:
                    positions = get_lsb_positions(salt, password, nbits, len(frames))
            except ValueError as e:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("", "#333333")
                ui_show_error("Audio Too Short", str(e)); return
            ui_progress(20)

            # Stage 4: Extract LSBs  (20-72 %)
            _dp = lambda v: ui_progress(20 + int((v-40)*52/30))     # map 40-70 -> 20-72
            if fv in NEW_STYLE_FORMATS:
                enc = transfer_samples(frames,width,positions,length=plen,progress=_dp)
            else:
                enc = _extract_lsb(frames, positions, plen, progress_cb=ui_progress)
            ui_progress(72)

            # Stage 5: Decrypt + decompress  (72-82 %)
            try:
                meta_bytes = decrypt_and_decompress(bytes(enc), password, salt, fv, fernet_key)
            except InvalidToken:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("âš  Wrong password or corrupted data.", "#b71c1c")
                ui_show_error("Wrong Password",
                    "Decryption failed.\n\n"
                    "â€¢ Use the exact password used during encoding.\n"
                    "â€¢ File re-saved/converted after encoding loses hidden data."); return
            except zlib.error:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("âš  Decompression failed.", "#b71c1c")
                ui_show_error("Decompression Error",
                    "Decompression failed.\n\n"
                    "Wrong password or file encoded with older version."); return
            ui_progress(82)

            # Stage 6: Parse JSON  (82-85 %)
            try:
                metadata = json.loads(meta_bytes.decode('utf-8'))
            except Exception:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("âš  Metadata parse failed.", "#b71c1c")
                ui_show_error("Parse Error",
                    "Failed to read hidden payload structure.\n"
                    "File may be corrupted or from an incompatible version."); return
            ui_progress(85)

            outdir = resolve_dir(settings["decoded"])
            os.makedirs(outdir, exist_ok=True)
            ok      = True
            results = []

            try:
                # â”€â”€ Text payload â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                if metadata.get("has_text"):
                    try: tb = base64.b64decode(metadata.get("text_data",""))
                    except Exception:
                        ui_progress_stop(); ui_set_buttons('normal')
                        ui_set_integrity("âš  Text decode fail","#b71c1c")
                        ui_show_error("Decode Error","Failed to decode hidden text."); return
                    if hashlib.sha256(tb).hexdigest() != metadata.get("text_sha256",""):
                        ok = False
                        results.append("âš  TEXT SHA256 MISMATCH â€” data may be corrupted")
                    else:
                        tm = tb.decode('utf-8')
                        tp = unique_path(os.path.join(outdir,"decoded_message.txt"))
                        save_extracted(tp,tm.encode("utf-8"))
                        results.append(
                            f"âœ” Hidden Text (SHA256 verified):\n\n{tm}\n\n[Saved: {tp}]")

                # â”€â”€ Multi-file payload (v5) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                if metadata.get("has_files") and metadata.get("files"):
                    for entry in metadata["files"]:
                        try: fb = base64.b64decode(entry.get("file_data",""))
                        except Exception:
                            ok = False
                            results.append(f"âš  File decode failed: {entry.get('filename','?')}")
                            continue
                        if not _save_entry(outdir, entry.get("filename","decoded_file"), fb,
                                           entry.get("file_sha256",""), results):
                            ok = False

                # â”€â”€ Single-file payload (v3/v4 backward compat)
                elif metadata.get("has_file"):
                    try: fb = base64.b64decode(metadata.get("file_data",""))
                    except Exception:
                        ui_progress_stop(); ui_set_buttons('normal')
                        ui_set_integrity("âš  File decode fail","#b71c1c")
                        ui_show_error("Decode Error","Failed to decode hidden file."); return
                    if not _save_entry(outdir, metadata.get("filename","decoded_file"), fb,
                                       metadata.get("file_sha256",""), results):
                        ok = False

                # â”€â”€ v1/v2 legacy single-payload â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
                elif not metadata.get("has_text"):
                    pt = metadata.get("type","text")
                    sh = metadata.get("sha256","")
                    fn = metadata.get("filename","decoded_file")
                    try: pb = base64.b64decode(metadata.get("data",""))
                    except Exception:
                        ui_progress_stop(); ui_set_buttons('normal')
                        ui_set_integrity("âš  b64 fail","#b71c1c")
                        ui_show_error("Decode Error","Failed to decode payload."); return
                    if hashlib.sha256(pb).hexdigest() != sh:
                        ok = False; results.append("âš  SHA256 MISMATCH â€” data corrupted")
                    elif pt == "text":
                        tm = pb.decode('utf-8')
                        tp = unique_path(os.path.join(outdir,"decoded_message.txt"))
                        save_extracted(tp,tm.encode("utf-8"))
                        results.append(
                            f"âœ” Hidden Text (SHA256 verified):\n\n{tm}\n\n[Saved: {tp}]")
                    else:
                        if not _save_entry(outdir, fn, pb, sh, results): ok = False

            except PermissionError as e:
                ui_progress_stop(); ui_set_buttons('normal')
                ui_set_integrity("","#333333")
                ui_show_error("Permission Denied",
                    f"Cannot write decoded output:\n{e}\n\n"
                    "Check permissions for 'Decoded_Output' folder."); return

            ui_progress(100)
            ui_set_buttons('normal')

            if ok:
                ui_set_integrity("âœ”  Integrity verified â€” SHA256 matches.", "#2e7d32")
                ui_set_status("Decoded successfully!", "#2e7d32")
            else:
                ui_set_integrity("âš   INTEGRITY FAILED â€” SHA256 mismatch!", "#b71c1c")
                ui_set_status("Decode completed with integrity errors.", "#b71c1c")

            root.after(0, lambda: show_decode_result(results, ok))

        except Exception as e:
            ui_progress_stop(); ui_set_buttons('normal')
            ui_set_status("Decoding failed.", "#b71c1c")
            ui_set_integrity("","#333333")
            ui_show_error("Unexpected Error",
                f"An unexpected error occurred:\n{e}\n\n"
                "Check:\nâ€¢ Correct WAV file selected\n"
                "â€¢ Password is correct\nâ€¢ File not modified after encoding")

    threading.Thread(target=_run, daemon=True).start()


# ============================================================
# BROWSE HELPERS  (unchanged except secret â†’ multi-file)
# ============================================================
def browse_file():
    p = filedialog.askopenfilename(title="Select WAV Audio File",
        filetypes=[("WAV files","*.wav"),("All files","*.*")])
    if p:
        filepath_entry.delete(0,tk.END); filepath_entry.insert(0,p)
        root.after(100, update_capacity_display)

def on_drop(event):
    paths = root.tk.splitlist(event.data)
    if len(paths)!=1: return
    path=paths[0]
    if not path.lower().endswith('.wav'):
        messagebox.showerror("Wrong File Type",
            f"Only .wav files are supported.\n"
            f"Dropped: {os.path.basename(path)}\n\n"
            "Convert your audio to uncompressed WAV first."); return
    filepath_entry.delete(0,tk.END); filepath_entry.insert(0,path)
    ui_set_status(f"Loaded via drag & drop: {os.path.basename(path)}", "#1565c0")
    root.after(100, update_capacity_display)

def toggle_hide_mode(*_):
    m = hide_mode_var.get()
    message_entry.config(state='normal' if m in ("text","both") else 'disabled')
    st = 'normal' if m in ("file","both") else 'disabled'
    secret_file_entry.config(state=st if st=='disabled' else 'readonly')
    secret_file_btn.config(state=st)
    if st == 'disabled':
        file_info_var.set("")
    root.after(100, update_capacity_display)


# ============================================================
# PROJECT INFO â€” easy to change this one constant
# ============================================================
PROJECT_INFO_FILE = "4-2 Project.pdf"   # â† change filename here

def get_project_info_path():
    """
    Safe path resolution that works both during development
    (running as .py) and after PyInstaller packaging (running as .exe).
    PyInstaller sets sys._MEIPASS at runtime.
    """
    if getattr(sys, 'frozen', False):          # packaged .exe
        base = sys._MEIPASS
    else:                                       # plain .py
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, PROJECT_INFO_FILE)

def open_project_info():
    """Open the project info document with the OS default viewer."""
    path = get_project_info_path()
    if not os.path.exists(path):
        messagebox.showerror(
            "File Not Found",
            f"Project info document not found:\n\n{path}\n\n"
            f"Please place '{PROJECT_INFO_FILE}' in the same folder "
            f"as this script (or .exe) and try again.")
        return
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", path])
        else:                                   # Linux / other Unix
            import subprocess
            subprocess.Popen(["xdg-open", path])
    except Exception as e:
        messagebox.showerror("Cannot Open File",
            f"Failed to open '{PROJECT_INFO_FILE}':\n\n{e}")


# ============================================================
# ROOT WINDOW
# ============================================================
if __name__ == "__main__":
    root = TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()
    root.title("Audio Steganography â€” Speed + Multi-File + Progress")
    root.geometry("820x900")
    root.minsize(700, 600)
    root.configure(bg="#f5f5f5")

    LABEL_FONT   = ("Arial", 10, "bold")
    ENTRY_FONT   = ("Arial", 10)
    BTN_FONT     = ("Arial", 11, "bold")
    SECTION_FONT = ("Arial", 10, "bold")
    HINT_FONT    = ("Arial", 8)
    HINT_COLOR   = "#888888"

    # Keep root hidden until the user picks Encode or Decode from home screen
    root.withdraw()


    # ============================================================
    # HOME SCREEN  (modal Toplevel shown first)
    # ============================================================
    def show_settings(parent):
        win=tk.Toplevel(parent); win.title("Settings"); win.transient(parent); safe_grab(win)
        variables={}
        for i,(key,label,choices) in enumerate([
            ('compression','Compression level',(1,6,9)),('password_length','Generated password length',(8,12,16,20,24,32)),('output','Encoded output folder',None),('decoded','Decoded output folder',None),('verify','Verify encoded payload',True),('timeout','SMTP timeout (seconds)',(15,30,60,120,180,300)),('include_password','Include password in Gmail',True)]):
            tk.Label(win,text=label).grid(row=i,column=0,sticky='w',padx=12,pady=6)
            v=tk.BooleanVar(win,value=settings[key]) if choices is True else tk.StringVar(win,value=str(settings[key])); variables[key]=v
            if choices is True: tk.Checkbutton(win,variable=v).grid(row=i,column=1)
            elif choices: ttk.Combobox(win,textvariable=v,values=choices,state='readonly').grid(row=i,column=1,padx=12)
            else: tk.Entry(win,textvariable=v,width=30).grid(row=i,column=1,padx=12)
        def save():
            try:
                new=settings.copy()
                for k,v in variables.items(): new[k]=type(DEFAULTS[k])(v.get())
                if not new['output'].strip() or not new['decoded'].strip(): raise ValueError('Output folders cannot be empty')
                SETTINGS_PATH.write_text(json.dumps(new,indent=2),encoding='utf-8'); settings.update(new); win.destroy(); safe_grab(parent, wait=False)
            except Exception as e: messagebox.showerror('Settings',str(e),parent=win)
        def close(): win.destroy(); safe_grab(parent, wait=False)
        win.protocol('WM_DELETE_WINDOW',close)
        tk.Button(win,text='Save',command=save).grid(row=8,column=1,pady=12)
        tk.Button(win,text='Restore defaults',command=lambda:[v.set(DEFAULTS[k]) for k,v in variables.items()]).grid(row=8,column=0)

    def show_home():
        """Display the main home popup window."""
        home = tk.Toplevel()
        home.title("Audio Steganography")
        home.geometry("460x365")
        home.resizable(False, False)
        home.configure(bg="#1a237e")

        # â”€â”€ Top-right Project Info button (small, secondary) â”€â”€â”€â”€â”€
        top_bar = tk.Frame(home, bg="#1a237e")
        top_bar.pack(fill=tk.X, padx=0, pady=0)
        tk.Button(top_bar, text="\U0001f4c4  Project Info",
                  font=("Arial", 9, "bold"),
                  bg="#37474f", fg="#cfd8dc",
                  activebackground="#546e7a", activeforeground="white",
                  relief="flat", padx=8, pady=4,
                  cursor="hand2",
                  command=open_project_info).pack(side=tk.RIGHT, padx=10, pady=8)

        # â”€â”€ Header â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        tk.Label(home, text="\U0001f3a7  Audio Steganography",
                 font=("Arial", 18, "bold"), fg="white", bg="#1a237e").pack(pady=(10, 4))
        tk.Label(home, text="Fast LSB  \u2022  Multi-File  \u2022  SHA256  \u2022  Gmail",
                 font=("Arial", 10), fg="#90caf9", bg="#1a237e").pack(pady=(0, 30))

        # â”€â”€ Primary action buttons (large, centred) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        btn_cfg = dict(font=("Arial", 13, "bold"), relief="flat",
                       width=22, pady=12, cursor="hand2")

        def _launch_encode():
            home.destroy()
            root.deiconify()
            _show_encode_view()

        def _launch_decode():
            home.destroy()
            root.deiconify()
            _show_decode_view()

        tk.Button(home, text="\U0001f4be  Encode",
                  bg="#00796b", fg="white",
                  activebackground="#004d40", activeforeground="white",
                  command=_launch_encode, **btn_cfg).pack(pady=8)

        tk.Button(home, text="\U0001f513  Decode",
                  bg="#1565c0", fg="white",
                  activebackground="#0d47a1", activeforeground="white",
                  command=_launch_decode, **btn_cfg).pack(pady=8)

        tk.Button(home,text="Settings",font=("Arial",10,"bold"),bg="#37474f",fg="white",command=lambda: show_settings(home)).pack(pady=5)

        def _on_close():
            home.destroy()
            root.destroy()
        home.protocol("WM_DELETE_WINDOW", _on_close)

        # Centre on screen
        home.update_idletasks()
        sw = home.winfo_screenwidth()
        sh = home.winfo_screenheight()
        x  = (sw - 460) // 2
        y  = (sh - 365) // 2
        home.geometry(f"460x365+{x}+{y}")
        # Root is withdrawn while Home is open, so a modal grab is unnecessary.


    # ============================================================
    # VIEW SWITCHER HELPERS
    # ============================================================
    def _go_home():
        """Return to the home screen."""
        root.withdraw()
        show_home()

    def _show_encode_view():
        """Configure the main window for Encode mode."""
        root.title("Audio Steganography â€” Encode")
        _set_encode_sections(True)
        # rebuild button bar
        for w in bf.winfo_children():
            w.pack_forget()
        _btn_back.pack(side=tk.LEFT, padx=8)
        _btn_encode_only.pack(side=tk.LEFT, padx=8)
        _btn_encode_send.pack(side=tk.LEFT, padx=8)

    def _show_decode_view():
        """Configure the main window for Decode mode."""
        root.title("Audio Steganography â€” Decode")
        _set_encode_sections(False)
        # rebuild button bar
        for w in bf.winfo_children():
            w.pack_forget()
        _btn_back.pack(side=tk.LEFT, padx=8)
        _btn_decode.pack(side=tk.LEFT, padx=8)

    def _set_encode_sections(show):
        """Show or hide all encode-only rows (payload, gmail, email body)."""
        for w in _encode_widgets:
            w.grid() if show else w.grid_remove()
        for w in _decode_widgets:
            w.grid_remove() if show else w.grid()


    # ============================================================
    # PINNED BOTTOM ELEMENTS
    # ============================================================
    progress_var = tk.DoubleVar(value=0)
    progress_bar = ttk.Progressbar(root, variable=progress_var,
                                    maximum=100, length=200, mode='determinate')
    progress_bar.pack(side=tk.BOTTOM, fill=tk.X, padx=0, pady=0)

    status_var = tk.StringVar(
        value=f"Ready.  (numpy: {'enabled \u2714' if _NUMPY else 'not installed \u2014 pip install numpy'})")
    status_label = tk.Label(root, textvariable=status_var,
        font=("Arial", 9), fg="#333333", bg="#dde3ea",
        anchor='w', padx=12, pady=5)
    status_label.pack(side=tk.BOTTOM, fill=tk.X)

    integrity_var   = tk.StringVar(value="")
    integrity_label = tk.Label(root, textvariable=integrity_var,
        font=("Arial", 9, "bold"), fg="#333333", bg="#f5f5f5",
        anchor='center', pady=4)
    integrity_label.pack(side=tk.BOTTOM, fill=tk.X)

    # ============================================================
    # SCROLLABLE CANVAS
    # ============================================================
    vsb    = ttk.Scrollbar(root, orient=tk.VERTICAL)
    vsb.pack(side=tk.RIGHT, fill=tk.Y)
    canvas = tk.Canvas(root, bg="#f5f5f5", yscrollcommand=vsb.set,
                       highlightthickness=0)
    canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    vsb.config(command=canvas.yview)

    inner = tk.Frame(canvas, bg="#f5f5f5")
    _win  = canvas.create_window((0, 0), window=inner, anchor='nw')

    def _on_inner(e):  canvas.configure(scrollregion=canvas.bbox("all"))
    def _on_canvas(e): canvas.itemconfig(_win, width=e.width)
    inner.bind("<Configure>", _on_inner)
    canvas.bind("<Configure>", _on_canvas)

    def _wheel(e):
        if   e.num == 4: canvas.yview_scroll(-1, "units")
        elif e.num == 5: canvas.yview_scroll( 1, "units")
        else: canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
    canvas.bind_all("<MouseWheel>", _wheel)
    canvas.bind_all("<Button-4>",   _wheel)
    canvas.bind_all("<Button-5>",   _wheel)

    # ============================================================
    # GRID HELPERS
    # ============================================================
    inner.columnconfigure(0, weight=0, minsize=148)
    inner.columnconfigure(1, weight=1)
    inner.columnconfigure(2, weight=0, minsize=92)

    PXL = (18, 6)
    PXB = (0, 18)
    PY  = 5

    def sec(text, row):
        lbl = tk.Label(inner, text=f"  {text}", font=SECTION_FONT,
                       bg="#dde3ea", anchor='w', padx=8, pady=5)
        lbl.grid(row=row, column=0, columnspan=3,
                 sticky='ew', padx=12, pady=(12, 3))
        return lbl

    def row_entry(label, row, show=None, state='normal'):
        tk.Label(inner, text=label, font=LABEL_FONT,
                 bg="#f5f5f5", anchor='w').grid(
            row=row, column=0, padx=PXL, pady=PY, sticky='w')
        e = tk.Entry(inner, font=ENTRY_FONT, show=show or "", state=state)
        e.grid(row=row, column=1, columnspan=2,
               padx=(0, 18), pady=PY, sticky='ew')
        return e

    def hint(text, row):
        lbl = tk.Label(inner, text=text, font=HINT_FONT, fg=HINT_COLOR,
                       bg="#f5f5f5", justify='left')
        lbl.grid(row=row, column=1, columnspan=2,
                 sticky='w', padx=(0, 18), pady=(0, 4))
        return lbl

    # ============================================================
    # BUILD THE MAIN UI  (built once, sections shown/hidden per view)
    # ============================================================

    # Title
    tk.Label(inner, text="Audio Steganography",
             font=("Arial", 16, "bold"), bg="#f5f5f5", fg="#1a237e").grid(
        row=0, column=0, columnspan=3, pady=(16, 0))
    tk.Label(inner,
             text="Fast LSB  \u2022  Multi-File  \u2022  Compression  \u2022  SHA256  \u2022  Custom Email",
             font=("Arial", 9), fg="#555555", bg="#f5f5f5").grid(
        row=1, column=0, columnspan=3, pady=(2, 8))

    # â”€â”€ Section 1: Audio File  (always visible) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    sec("Audio File", 2)

    dnd_txt = ("\u2b07  Drag & Drop a .wav file here  \u2b07" if DND_AVAILABLE
               else "Install tkinterdnd2 for Drag & Drop  \u2022  Use Browse below")
    dnd_lbl = tk.Label(inner, text=dnd_txt,
                       font=("Arial", 9, "italic"),
                       fg="#3949ab" if DND_AVAILABLE else "#aaaaaa",
                       bg="#eef2ff", relief="groove", padx=10, pady=10, anchor='center')
    dnd_lbl.grid(row=3, column=0, columnspan=3, padx=18, pady=(4, 4), sticky='ew')
    if DND_AVAILABLE:
        dnd_lbl.drop_target_register(DND_FILES)
        dnd_lbl.dnd_bind('<<Drop>>', on_drop)

    tk.Label(inner, text="WAV Path:", font=LABEL_FONT,
             bg="#f5f5f5", anchor='w').grid(row=4, column=0, padx=PXL, pady=PY, sticky='w')
    filepath_entry = tk.Entry(inner, font=ENTRY_FONT)
    filepath_entry.grid(row=4, column=1, padx=(0, 4), pady=PY, sticky='ew')
    tk.Button(inner, text="Browse", font=("Arial", 9), width=9,
              bg="#e0e0e0", relief="flat", command=browse_file).grid(
        row=4, column=2, padx=PXB, pady=PY)

    capacity_var = tk.StringVar(value="Select a WAV file to see capacity.")
    capacity_label = tk.Label(inner, textvariable=capacity_var,
                               font=("Arial", 8), fg="#1565c0",
                               bg="#eef2ff", justify='left',
                               relief="flat", padx=10, pady=4, anchor='w')
    capacity_label.grid(row=5, column=0, columnspan=3, padx=18, pady=(0, 4), sticky='ew')
    filepath_entry.bind("<FocusOut>", lambda e: update_capacity_display())
    filepath_entry.bind("<Return>",   lambda e: update_capacity_display())

    # â”€â”€ Section 2: Secret Payload  (encode-only, row 6-11) â”€â”€â”€â”€â”€â”€â”€â”€
    sec("Secret Payload", 6)

    hide_mode_var = tk.StringVar(value="text")
    hide_mode_var.trace_add("write", toggle_hide_mode)
    hide_mode_var.trace_add("write", lambda *_: root.after(200, update_capacity_display))

    rf = tk.Frame(inner, bg="#f5f5f5")
    rf.grid(row=7, column=0, columnspan=3, sticky='w', padx=18, pady=(4, 2))
    tk.Label(rf, text="Hide Mode:", font=LABEL_FONT, bg="#f5f5f5").pack(side=tk.LEFT, padx=(0, 10))
    for lbl, val in [("Hide Text", "text"), ("Hide File", "file"), ("Hide Text + File", "both")]:
        tk.Radiobutton(rf, text=lbl, variable=hide_mode_var, value=val,
                       font=ENTRY_FONT, bg="#f5f5f5").pack(side=tk.LEFT, padx=6)

    message_entry = row_entry("Secret Message:", 8)
    message_entry.bind("<KeyRelease>", lambda e: root.after(300, update_capacity_display))

    tk.Label(inner, text="Secret File(s):", font=LABEL_FONT,
             bg="#f5f5f5", anchor='w').grid(row=9, column=0, padx=PXL, pady=PY, sticky='w')
    secret_file_entry = tk.Entry(inner, font=ENTRY_FONT, state='disabled')
    secret_file_entry.grid(row=9, column=1, padx=(0, 4), pady=PY, sticky='ew')
    secret_file_btn = tk.Button(inner, text="Pick File(s)", font=("Arial", 9), width=10,
                                 bg="#e0e0e0", relief="flat", state='disabled',
                                 command=browse_secret_files)
    secret_file_btn.grid(row=9, column=2, padx=PXB, pady=PY)

    file_info_var = tk.StringVar(value="")
    file_info_lbl = tk.Label(inner, textvariable=file_info_var,
                              font=("Arial", 8), fg="#555555", bg="#f5f5f5",
                              justify='left', anchor='w')
    file_info_lbl.grid(row=10, column=1, columnspan=2, padx=(0, 18), pady=(0, 4), sticky='w')

    email_entry = row_entry("Recipient Email:", 11)

    # â”€â”€ Section 3: Passwords  (always visible) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    sec("Security \u2014 Passwords  (PBKDF2 key derivation)", 12)

    tk.Label(inner, text="Encode Password:", font=LABEL_FONT,
             bg="#f5f5f5", anchor='w').grid(row=13, column=0, padx=PXL, pady=PY, sticky='w')
    encode_password_entry = tk.Entry(inner, font=ENTRY_FONT, show="*")
    encode_password_entry.grid(row=13, column=1, padx=(0, 4), pady=PY, sticky='ew')
    _gen_btn = tk.Button(inner, text="Generate", font=("Arial", 9), width=9,
                         bg="#7b1fa2", fg="white", relief="flat",
                         command=generate_password)
    _gen_btn.grid(row=13, column=2, padx=PXB, pady=PY)

    decode_password_entry = row_entry("Decode Password:", 14, show='*')
    hint("  Same password for encode and decode.  Key: PBKDF2HMAC-SHA256 + random salt.", 15)

    # â”€â”€ Section 4: Gmail  (encode-only, row 16-19) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    sec("Gmail Credentials  (only needed for Encode & Send Email)", 16)
    sender_email_entry = row_entry("Your Gmail:", 17)
    sender_pass_entry  = row_entry("App Password:", 18, show='*')
    hint("  Use a Gmail App Password (16 chars), NOT your login password.\n"
         "  myaccount.google.com \u2192 Security \u2192 App Passwords", 19)

    # â”€â”€ Section 5: Custom Email  (encode-only, row 20-23) â”€â”€â”€â”€â”€â”€â”€â”€â”€
    sec("Custom Email Subject & Body", 20)
    subject_entry = row_entry("Email Subject:", 21)

    tk.Label(inner, text="Email Body:", font=LABEL_FONT,
             bg="#f5f5f5", anchor='nw').grid(row=22, column=0, padx=PXL, pady=(6, 2), sticky='nw')
    body_text = scrolledtext.ScrolledText(inner, font=ENTRY_FONT,
                                           wrap=tk.WORD, height=6,
                                           relief="solid", bd=1)
    body_text.grid(row=22, column=1, columnspan=2,
                   padx=(0, 18), pady=(6, 2), sticky='ew')
    body_text.insert(tk.END,
        "A secret message or file has been hidden inside the attached audio file.\n\n"
        "Decode Password: {password}\n\n"
        "Use the Audio Steganography app to decode it.")
    hint("  Use {password} in the body to auto-insert the decode password.", 23)

    # â”€â”€ Divider â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    ttk.Separator(inner, orient='horizontal').grid(
        row=24, column=0, columnspan=3, sticky='ew', padx=12, pady=10)

    # â”€â”€ Buttons â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    bf = tk.Frame(inner, bg="#f5f5f5")
    bf.grid(row=25, column=0, columnspan=3, pady=(4, 6))

    _btn_back = tk.Button(bf, text="\u2b05  Home",
        font=BTN_FONT, bg="#546e7a", fg="white",
        activebackground="#37474f", activeforeground="white",
        padx=10, pady=10, relief="flat", command=_go_home)

    _btn_encode_only = tk.Button(bf, text="  \U0001f4be  Encode Only  ",
        font=BTN_FONT, bg="#00796b", fg="white",
        activebackground="#004d40", activeforeground="white",
        padx=10, pady=10, relief="flat", command=encode_only)

    _btn_encode_send = tk.Button(bf, text="  \U0001f512  Encode & Send Email  ",
        font=BTN_FONT, bg="#2e7d32", fg="white",
        activebackground="#1b5e20", activeforeground="white",
        padx=10, pady=10, relief="flat", command=encode_and_send)

    _btn_decode = tk.Button(bf, text="  \U0001f513  Decode  ",
        font=BTN_FONT, bg="#1565c0", fg="white",
        activebackground="#0d47a1", activeforeground="white",
        padx=10, pady=10, relief="flat", command=decode_audio)

    _action_buttons = [_btn_encode_only, _btn_encode_send, _btn_decode, _btn_back]

    tk.Label(inner, text="", bg="#f5f5f5").grid(row=26, column=0, columnspan=3, pady=8)

    # Row numbers that are encode-only (payload + gmail + email body)
    # Row 13 = Encode Password label + entry + Generate button â€” hidden in Decode view
    _ENCODE_ONLY_ROWS = set(range(6, 12)) | {13} | set(range(16, 24))

    _decode_widgets = [w for w in inner.winfo_children() if w.grid_info() and int(w.grid_info()["row"]) == 14]
    _encode_widgets = [w for w in inner.winfo_children() if w.grid_info() and int(w.grid_info()['row']) in _ENCODE_ONLY_ROWS]
    strength_var=tk.StringVar(value="Password strength: â€”")
    strength_label=tk.Label(inner,textvariable=strength_var,bg="#f5f5f5")
    strength_label.grid(row=27,column=0,columnspan=3)
    _encode_widgets.append(strength_label)
    def refresh_strength(event=None):
        p=encode_password_entry.get(); score=sum([len(p)>=8,len(p)>=16,any(c.isupper() for c in p),any(c.isdigit() for c in p),any(not c.isalnum() for c in p)])
        strength_var.set("Password strength: "+(["Very weak","Weak","Weak","Moderate","Strong","Very strong"][score] if p else "â€”")+" (advisory only)")
    encode_password_entry.bind("<KeyRelease>",refresh_strength)
    _gen_btn.configure(command=lambda:(generate_password(),refresh_strength()))
    show_var=tk.BooleanVar(value=False)
    tk.Checkbutton(inner,text="Show passwords",variable=show_var,command=lambda:[e.configure(show="" if show_var.get() else "*") for e in (encode_password_entry,decode_password_entry)],bg="#f5f5f5").grid(row=28,column=0,columnspan=3)
    # â”€â”€ Show home screen to start â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    show_home()
    root.mainloop()
