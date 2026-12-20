# Caro private rooms

The project is split into a static front end in `frontend/` and a Node.js API in `backend/`. EmailJS sends password-reset emails through the configured SMTP server.

## Run locally

Install Node.js 18 or newer, then run:

```powershell
npm start
```

Open `http://localhost:3000`. The backend serves the front-end files locally and handles the account and private-room API.

## Deploy the front end and back end separately

Host the contents of `frontend/` on a static web host. Set `CARO_API_BASE_URL` in `frontend/config.js` to the public backend URL, for example `https://api.example.com` (no trailing slash). On the backend, set `CARO_ALLOWED_ORIGINS` to the exact front-end origin, for example `https://game.example.com`. For multiple front-end origins, separate them with commas. Use HTTPS for both services.

For local split-host testing, set `CARO_API_BASE_URL` to `http://localhost:3000` and start the backend with `CARO_ALLOWED_ORIGINS=http://localhost:5500`, replacing `5500` with the port used by your static front-end server.

## Configure password reset email

Set these environment variables on the backend before starting it:

- `SMTP_HOST`: your SMTP server hostname.
- `SMTP_PORT`: SMTP port (typically `587` for STARTTLS or `465` for implicit TLS).
- `SMTP_SECURE`: set to `true` for implicit TLS on port 465.
- `SMTP_STARTTLS`: set to `false` only for a trusted local SMTP test server that does not support STARTTLS; otherwise STARTTLS is enabled by default when `SMTP_SECURE` is not `true`.
- `SMTP_USER` and `SMTP_PASSWORD`: SMTP credentials, if your provider requires authentication.
- `SMTP_FROM`: sender address accepted by your provider.

The **Forgot password?** flow sends a temporary password that expires after 30 minutes and can be used once. After signing in with it, the account can only change its password or sign out until a new password is set. Reset requests are rate-limited, and the same response is shown whether or not the email matches an account. Without SMTP configuration, reset requests return an explicit configuration error.

Signed-in users can change their password from the lobby using **Change password**. This requires the current password and validates the new password before replacing the saved account credential.

Password changes reject reuse of the current password. After a temporary-password sign-in, the new password must also differ from the temporary password.

Sign-in and signed-in password changes allow five incorrect password attempts within 15 minutes. After the limit is reached, password attempts are temporarily blocked and the API returns HTTP 429. Successful sign-in or password change clears the relevant failed-attempt counters.

## Play locally

Open **Player vs player** and choose **Play locally** to pass the same device between X and O. No account or internet connection is required for a local match.

Before a local match starts, choose an unlimited game or set a separate time limit of 1–60 minutes for each player. Each player's clock runs only while it is their turn. Reaching zero counts as a loss.

## Invite a player

1. Create an account with your email address and enter your password twice. The game assigns a unique nine-digit player ID for your account.
2. Create a private room. The game generates a unique nine-character room code using letters and numbers; share that code with your friend.
3. Your friend creates an account, enters your room code in **Join a room**, and joins.
4. The board opens for both players when the room has two players.

Player X hosts; Player O joins. Room codes are separate from player IDs. The server validates turns, occupied squares, and five-in-a-row wins.

While both players are in a room, either player can offer to switch X and O. The other player can accept or decline; accepting changes who controls each mark without changing stones already on the board.

Each account can have only one active sign-in session. Signing in on another device signs out the previous session. If that account was in an active PvP match, the match pauses until the new device chooses to continue or decline; declining counts as resignation and awards the win to the opponent.

Online PvP matches give each player a 30-minute clock. Only the player whose turn it is uses time; the opponent's clock starts after a move. If a player's clock reaches zero, that player loses. Clocks pause while a match is waiting for an account-takeover decision and resume if the match is continued.

Each player's scoreboard and latest 20 online match results are saved with their account in `data/accounts.json`. The match history shows date, opponent, score, and result. If either player starts a new game before the current one finishes, or leaves during an active match, the other player is awarded a point and the match is recorded. Starting a new game after a completed match does not award an extra point.

## Data and hosting

Account records are stored in `data/accounts.json`; passwords are stored as salted PBKDF2 hashes. Sign in with your email address and password. Back up this file to preserve accounts. Active rooms and sign-in sessions are held in memory and end when the server restarts.

For players on different networks, host this server on a trusted public host behind HTTPS. Do not expose the local development server directly to the public internet: it serves plain HTTP and is intended for local development or a trusted LAN.