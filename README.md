# RTM&VD

Minimal white-themed real-time malware and virus detection dashboard UI with:
- Login / logout
- Live event stream
- Quick analyzer for files (`APK`, `PDF`, `EXE`, `DOC`), URLs, IPs, and domains

## Run
1. Install dependencies:
   - `npm install`
2. Copy environment template and set your VirusTotal key:
   - `copy .env.example .env`
   - set `VT_API_KEY` in `.env`
3. Start backend + static app host:
   - `npm start`
4. Open:
   - `http://localhost:3000`
5. Login with:
   - Username: `admin`
   - Password: `admin123`

## Notes
- URL/IP/Domain scans use VirusTotal via backend endpoints.
- File scans use SHA-256 hash lookup for selected files (with heuristic fallback if backend lookup fails).
- Live stream can ingest active browser tab URLs from Chrome/Brave using the unpacked extension in `browser-extension/`.

## Chrome/Brave Live Website Stream (Optional)
1. Run backend:
   - `npm start`
2. Load extension (Chrome or Brave):
   - Open `chrome://extensions` (or `brave://extensions`)
   - Enable **Developer mode**
   - Click **Load unpacked**
   - Select folder: `browser-extension`
3. Browse normally in Chrome/Brave.
4. Dashboard Live Event Stream will show visited websites with low/medium/high risk labels in near real time.
