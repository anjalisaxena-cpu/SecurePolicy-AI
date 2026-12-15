# SecurePolicy AI

SecurePolicy AI is a local-first policy assistant prototype built from the supplied project specification. The original brief contained requirements, not application source code.

## Run locally in VS Code

1. Open this folder in VS Code.
2. Create a virtual environment and install the base dependency:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

3. Run `python app.py` in the VS Code terminal or press **F5** and choose **SecurePolicy AI (local)**.
4. Visit [http://127.0.0.1:5050](http://127.0.0.1:5050). Create the first account to initialize the local administrator account.

The app binds to loopback only. Do not change it to a public or LAN interface without the production safeguards described below.

## Account and access features

- Sign up with name, email, and a password; sign in and sign out from the dashboard.
- The first account receives administrator access. Later sign-ups receive standard user access. There is no email verification or password-reset email.
- Passwords are salted and hashed with PBKDF2-HMAC-SHA256. The app stores a random session-signing secret in `data/.session_secret` unless `SECRET_KEY` is configured.
- All workspace pages, APIs, downloads, and file actions require sign-in. Only the sign-in and sign-up pages are public; if no account exists, protected pages send you to create the first account.
- Session cookies are browser-session cookies, HttpOnly, and SameSite=Lax. Sessions expire after 30 minutes without activity, and state-changing requests use a CSRF token.
- Users can update profile details, change their password, choose and save dark or light appearance, choose how many passages to retrieve, and select evidence-only or optional local-Ollama mode. The Settings page also explains sign-in and session behavior.
- Standard users see their own files and administrator-shared files. Their uploads are private and require administrator approval before retrieval. Administrators can approve, supersede, share, or keep files private.
- The file library supports search, status filters, download, soft removal, and restore. Soft removal keeps the PDF for recovery. Activity events are recorded locally.

## Policy search

- PDF text extraction through PyMuPDF when installed or `pdftotext` when available.
- Paragraph-aware, page-scoped chunks with source page and policy metadata.
- BM25 retrieval by default, with optional Sentence Transformers semantic search, RRF, and cross-encoder reranking.
- Retrieval is filtered by account access, approval state, effective date, and superseded/removed status.
- A pattern-based prompt-injection scan can quarantine suspicious PDFs and block some suspicious questions. This is only a basic signal and is not a security guarantee.
- Optional Ollama generation stays on a loopback endpoint. It is disabled unless `USE_OLLAMA=1` and the user selects local Ollama in Preferences. Otherwise, the app returns retrieved evidence and a verification caveat.

## Optional OCR and model packages

```powershell
python -m pip install -r requirements-ai.txt
```

OCR for scanned PDFs also requires the Tesseract executable. Set `TESSERACT_CMD` if it is not on PATH. Semantic and reranking models need model IDs in `SEMANTIC_MODEL` and `RERANK_MODEL`; first use may download model weights. Ollama and its selected model must be installed separately.

Copy `.env.example` to `.env` to configure the local server. Blank semantic model settings keep the lean BM25-only mode. The project data and SQLite database live in `data/`; keep this directory private and back it up before moving the project.

## Current limits

- This is a local development app using Flask's built-in server. Do not expose it publicly.
- The first account gets admin privileges, so create it yourself before allowing others to use the app.
- No NLI claim verifier, DeBERTa classifier, SHAP explanations, PostgreSQL, cloud LLM, MFA, email verification, or automated policy-conflict resolution is implemented.
- Regex checks can miss attacks and can flag ordinary policy wording. Review quarantined files manually.
- Local inference does not secure the host or its files by itself.
- A public production release still needs a production WSGI server, HTTPS, hardened secrets, account recovery, rate limiting, backups, monitoring, deployment-specific access controls, and a security review.
