# ScamShield AI Chrome Extension (Manifest V3)

Passively scans links on the active browser tab via `POST /api/v1/scan/url/batch`, checks single URLs (`POST /api/v1/scan/url`), and analyzes suspicious messages (`POST /api/v1/scan/message`) against the local ScamShield FastAPI backend without ever opening or fetching untrusted target URLs.

## Load Unpacked in Chrome (1 minute)

1. Start the ScamShield backend locally:
   ```powershell
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend
   ```
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the `extension` folder in this repository.
5. Visit any `http://` or `https://` page, click the **ScamShield AI** extension icon, and click **Scan Page Links**.

## Extension Tests

Run the Manifest V3 & helper unit tests with Node.js:

```powershell
node --test extension/tests/linkUtils.test.mjs
```
