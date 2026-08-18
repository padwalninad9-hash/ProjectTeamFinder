# ProjectFinder email verification

New accounts are saved with `email_verified = 0`. Registration creates a random verification token, stores only its SHA-256 hash in SQLite, and emails the original token to the user. Clicking the link marks the account verified; `/api/login` refuses unverified accounts.

## One-time email setup

1. In `backend`, copy `.env.example` to `.env`.
2. Set `EMAIL_USER` to the Gmail address that will send the emails.
3. Create a Gmail **App Password** (Google Account → Security → 2-Step Verification → App passwords) and put it in `EMAIL_PASS`. Do not use your regular Gmail password.
4. `APP_URL` can usually be left unset - the server auto-detects this machine's LAN IP address on startup and uses that for emailed links, so links work when opened from a phone or other device on the same Wi-Fi. Only set `APP_URL` yourself if you deploy publicly (use your real HTTPS domain) or auto-detection picks the wrong network adapter.
5. Start the backend with `npm start`. It prints which address it will use for emailed links - double check that's correct, then create an account. The verification email expires after 24 hours.

The database schema and migrations are created automatically at startup by `backend/database.js`. Do not commit `backend/.env`, since it contains credentials.
