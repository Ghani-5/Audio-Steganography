# Audio Steganography Website (KITS)

Space-themed website for the Audio Steganography project. The backend reuses the
ORIGINAL Python logic (`backend/steganography/audio_steganography.py`, unmodified);
the Tkinter window is never started. No Node.js is needed.

## Run on Windows (VS Code, Python 3.10+)
1. Extract the zip and open the `Audio_Steganography_Website` folder in VS Code.
2. Open a terminal (Command Prompt or PowerShell) and run:

       cd backend
       python -m venv venv
       venv\Scripts\activate
       pip install -r requirements.txt
       python main.py

3. Open http://localhost:8000 in your browser (Chrome or Edge).
4. Click "Click to begin" if shown. The audio logo video plays, then the KITS logo
   video, then the website opens.

## Structure
- `backend/main.py`   FastAPI: upload, jobs, progress, download, cleanup
- `backend/steganography/`   original source + `engine.py` wrapper
- `frontend/`   index.html, style.css, app.js
- `assets/`   both intro videos and the theme image
- `original_project/`   your original source and PDF (untouched)

## Notes
- Uploaded files live in the system temp folder and are deleted after 20 minutes.
- Passwords are never stored or logged.
- Use WAV files only (PCM). Converting to MP3 destroys the hidden data.
- Encoded files are compatible with the original desktop app (same format).
- The site is meant for local use (127.0.0.1). To put it online, add HTTPS first.

## Version 2 additions
- Skip button on the intro videos.
- Settings page (compression, password length, verify, SMTP timeout, include password in Gmail), saved in the browser.
- Hide Data can also send the encoded WAV by Gmail (use a Gmail App Password).
  Note: Render's free plan blocks outgoing email (SMTP) ports, so sending works when
  you run the site on your own computer, or on a host that allows SMTP.
