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
