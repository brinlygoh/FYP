CampusTech AI Security Assistant - Standalone UI

FILES
- index.html: page structure
- styles.css: responsive styling
- app.js: chat interactions and API integration placeholder

RUN THE UI
1. Keep all three files in the same folder.
2. Open index.html in a browser, or serve the folder with a local static server.
3. The interface starts in DEMO MODE and returns sample guidance. It is not connected to Ollama yet.

CONNECT YOUR TEAM'S OLLAMA BACKEND
1. Open app.js.
2. Set DEMO_MODE = false.
3. Change API_URL to the endpoint your teammates provide.
4. The current frontend sends a JSON POST body:
   {
     "message": "user question",
     "history": [{"role":"user","content":"..."},{"role":"assistant","content":"..."}],
     "fileName": "optional-file.js",
     "fileContent": "optional text contents"
   }
5. The endpoint should return JSON with a `reply` string (or `response` / `message`).

IMPORTANT
- This is a standalone frontend prototype, not the Ollama backend.
- Do not expose Ollama directly to an untrusted browser. Connect through your team's server-side API route.
- The file attachment feature reads text/code files in the browser and passes their text to the configured API when connected. A 300 KB limit is applied.
- Do not upload real passwords, API keys, session secrets, personal data or production source code.
