# VeilChat Endpoints

This public repository contains only:`n- `endpoint.json` — the Ed25519-signed endpoint manifest published by the VeilChat server watchdog.
- `index.html` / `launcher.js` — a static launcher that verifies the manifest signature with WebCrypto before opening the admin portal.

No user data, credentials, tokens, or message content is ever stored here.
The manifest is signed with key id `ep-sign-2026-12`; trust is pinned in the Android app and launcher build.

