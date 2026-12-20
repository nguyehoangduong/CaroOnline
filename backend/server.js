const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { promisify } = require("node:util");

const PROJECT_ROOT = path.resolve(__dirname, "..");
const FRONTEND_DIR = path.join(PROJECT_ROOT, "frontend");
const DATA_DIR = process.env.CARO_DATA_DIR || path.join(PROJECT_ROOT, "data");
const ACCOUNTS_PATH = path.join(DATA_DIR, "accounts.json");
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const ALLOWED_ORIGINS = new Set((process.env.CARO_ALLOWED_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean));
const BOARD_SIZE = 100;
const WIN_LENGTH = 5;
const TURN_CLOCK_MS = 30 * 60 * 1000;
const ROOM_CODE_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const ROOM_CODE_LENGTH = 9;
const TEMP_PASSWORD_TTL_MS = 30 * 60 * 1000;
const PASSWORD_RESET_LIMIT = 3;
const PASSWORD_RESET_WINDOW_MS = 15 * 60 * 1000;
const PASSWORD_ATTEMPT_LIMIT = 5;
const PASSWORD_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const DIRECTIONS = [[0, 1], [1, 0], [1, 1], [1, -1]];
const PBKDF2_ITERATIONS = 310000;
const deriveKey = promisify(crypto.pbkdf2);
const SMTP_HOST = process.env.SMTP_HOST || "";
const SMTP_PORT = Number(process.env.SMTP_PORT) || 587;
const SMTP_SECURE = process.env.SMTP_SECURE === "true";
const SMTP_STARTTLS = process.env.SMTP_STARTTLS !== "false";
const SMTP_FROM = process.env.SMTP_FROM || "";

async function sendPasswordResetEmail(to, temporaryPassword) {
  const { SMTPClient } = await import("emailjs");
  const client = new SMTPClient({
    host: SMTP_HOST,
    port: SMTP_PORT,
    ssl: SMTP_SECURE,
    tls: !SMTP_SECURE && SMTP_STARTTLS,
    timeout: 10000,
    ...(process.env.SMTP_USER ? {
      user: process.env.SMTP_USER,
      password: process.env.SMTP_PASSWORD || ""
    } : {})
  });
  try {
    await client.sendAsync({
      from: SMTP_FROM,
      to,
      subject: "Caro temporary password",
      text: `A password reset was requested for your Caro account.\n\nYour temporary password is: ${temporaryPassword}\n\nSign in with it within 30 minutes. It can only be used once; after signing in, you must choose a new password before using your account. If you did not request this, you can ignore this email.`
    });
  } finally {
    client.close();
  }
}

fs.mkdirSync(DATA_DIR, { recursive: true });

let accounts = [];
try {
  accounts = JSON.parse(fs.readFileSync(ACCOUNTS_PATH, "utf8"));
  if (!Array.isArray(accounts)) accounts = [];
} catch (error) {
  if (error.code !== "ENOENT") throw error;
}

const accountsById = new Map(accounts.map((account) => [account.id, account]));
const accountsByEmail = new Map(accounts.filter((account) => account.email).map((account) => [account.email.toLowerCase(), account]));
const sessions = new Map();
const sessionsByUser = new Map();
const rooms = new Map();
const roomByPlayer = new Map();
const passwordResetRequests = new Map();
const passwordResetInProgress = new Set();
const passwordAttempts = new Map();

function jsonResponse(response, status, payload) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  response.end(JSON.stringify(payload));
}

function fail(status, message) {
  const error = new Error(message);
  error.status = status;
  throw error;
}

async function readJson(request) {
  let body = "";
  for await (const chunk of request) {
    body += chunk;
    if (body.length > 16_384) fail(413, "Request is too large.");
  }
  if (!body) return {};
  try {
    return JSON.parse(body);
  } catch {
    fail(400, "Invalid JSON request.");
  }
}

function saveAccounts() {
  fs.writeFileSync(ACCOUNTS_PATH, JSON.stringify(accounts, null, 2), { mode: 0o600 });
}

function publicAccount(account) {
  return { id: account.id, email: account.email };
}

function validEmail(email) {
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function consumePasswordResetLimit(key, now = Date.now()) {
  const recentRequests = (passwordResetRequests.get(key) || [])
    .filter((timestamp) => now - timestamp < PASSWORD_RESET_WINDOW_MS);
  if (recentRequests.length >= PASSWORD_RESET_LIMIT) return false;
  recentRequests.push(now);
  passwordResetRequests.set(key, recentRequests);
  return true;
}

function passwordAttemptLocked(key, now = Date.now()) {
  const recentAttempts = (passwordAttempts.get(key) || [])
    .filter((timestamp) => now - timestamp < PASSWORD_ATTEMPT_WINDOW_MS);
  passwordAttempts.set(key, recentAttempts);
  return recentAttempts.length >= PASSWORD_ATTEMPT_LIMIT;
}

function recordPasswordAttempt(key, now = Date.now()) {
  const recentAttempts = (passwordAttempts.get(key) || [])
    .filter((timestamp) => now - timestamp < PASSWORD_ATTEMPT_WINDOW_MS);
  recentAttempts.push(now);
  passwordAttempts.set(key, recentAttempts);
  return recentAttempts.length >= PASSWORD_ATTEMPT_LIMIT;
}

function clearPasswordAttempts(key) {
  passwordAttempts.delete(key);
}

function clearTemporaryPassword(account) {
  delete account.tempPasswordSalt;
  delete account.tempPasswordHash;
  delete account.tempPasswordExpiresAt;
}

function ensureMatchStats(account) {
  if (!account.matchStats || typeof account.matchStats !== "object") {
    account.matchStats = { wins: 0, losses: 0, draws: 0 };
  }
  for (const result of ["wins", "losses", "draws"]) {
    if (!Number.isInteger(account.matchStats[result]) || account.matchStats[result] < 0) {
      account.matchStats[result] = 0;
    }
  }
  if (!Array.isArray(account.matchHistory)) account.matchHistory = [];
}

function recordRoomResult(room, winnerId, reason) {
  if (!room.guestId || !room.matchId || room.matchRecorded) return;

  const participants = [room.xPlayerId, room.oPlayerId];
  for (const playerId of participants) {
    const player = accountsById.get(playerId);
    const opponentId = participants.find((id) => id !== playerId);
    const opponent = accountsById.get(opponentId);
    if (!player || !opponent) throw new Error("Could not record match: a player account is missing.");
    ensureMatchStats(player);

    const result = winnerId === null ? "draw" : winnerId === playerId ? "win" : "loss";
    player.matchStats[result === "win" ? "wins" : result === "loss" ? "losses" : "draws"] += 1;
    const score = winnerId === null ? "0.5-0.5" : result === "win" ? "1-0" : "0-1";
    player.matchHistory.unshift({
      matchId: room.matchId,
      playedAt: new Date().toISOString(),
      opponent: publicAccount(opponent),
      score,
      result,
      reason
    });
    player.matchHistory = player.matchHistory.slice(0, 20);
  }
  room.matchRecorded = true;
  saveAccounts();
}

function awardRoomWin(room, winnerId, reason) {
  if (room.status !== "playing" || room.matchRecorded) return false;
  room.status = "finished";
  room.winner = winnerId === room.xPlayerId ? 1 : 2;
  room.finishReason = reason;
  room.winningCells = [];
  room.switchOffer = null;
  room.turnStartedAt = null;
  room.scores[room.winner === 1 ? "X" : "O"] += 1;
  recordRoomResult(room, winnerId, reason);
  return true;
}

function createRoomCode() {
  let code;
  do {
    code = Array.from({ length: ROOM_CODE_LENGTH }, () =>
      ROOM_CODE_CHARACTERS[crypto.randomInt(ROOM_CODE_CHARACTERS.length)]
    ).join("");
  } while (rooms.has(code));
  return code;
}

function createSession(account, mustChangePassword = false, temporaryPasswordSalt = null, temporaryPasswordHash = null) {
  const token = crypto.randomBytes(32).toString("base64url");
  const previousToken = sessionsByUser.get(account.id);
  const previousSession = previousToken ? sessions.get(previousToken) : null;
  if (previousSession && previousSession.expiresAt > Date.now()) {
    previousSession.revoked = true;
  }
  const room = roomFor(account);
  if (room && room.status === "playing") {
    settleClock(room);
    if (room.status === "playing") {
      room.takeoverPendingFor = account.id;
      room.turnStartedAt = null;
    }
  }
  sessions.set(token, {
    userId: account.id,
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
    mustChangePassword,
    temporaryPasswordSalt,
    temporaryPasswordHash
  });
  sessionsByUser.set(account.id, token);
  return token;
}

function requireSession(request) {
  const authorization = request.headers.authorization || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  const session = sessions.get(token);
  if (session && session.revoked) {
    fail(401, "You were signed out because this account signed in on another device.");
  }
  if (!session || session.expiresAt <= Date.now()) {
    if (token) {
      sessions.delete(token);
      if (session && sessionsByUser.get(session.userId) === token) sessionsByUser.delete(session.userId);
    }
    fail(401, "Sign in to continue.");
  }
  const account = accountsById.get(session.userId);
  if (!account) fail(401, "Account not found.");
  return { account, session };
}

function createRoom(owner) {
  return {
    id: createRoomCode(),
    ownerId: owner.id,
    guestId: null,
    xPlayerId: owner.id,
    oPlayerId: null,
    board: new Uint8Array(BOARD_SIZE * BOARD_SIZE),
    turn: 1,
    moveCount: 0,
    lastMove: -1,
    status: "waiting",
    winner: null,
    finishReason: null,
    winningCells: [],
    switchOffer: null,
    takeoverPendingFor: null,
    matchId: null,
    matchRecorded: false,
    clockRemainingMs: { [owner.id]: TURN_CLOCK_MS },
    turnStartedAt: null,
    scores: { X: 0, O: 0 }
  };
}

function roomFor(account) {
  const roomId = roomByPlayer.get(account.id);
  return roomId ? rooms.get(roomId) || null : null;
}

function settleClock(room, now = Date.now()) {
  if (room.status !== "playing" || room.takeoverPendingFor || room.turnStartedAt === null) return;
  const activePlayerId = room.turn === 1 ? room.xPlayerId : room.oPlayerId;
  if (!activePlayerId) return;

  const remaining = Math.max(0, (room.clockRemainingMs[activePlayerId] ?? TURN_CLOCK_MS) - (now - room.turnStartedAt));
  room.clockRemainingMs[activePlayerId] = remaining;
  room.turnStartedAt = now;
  if (remaining > 0) return;

  const winnerId = room.turn === 1 ? room.oPlayerId : room.xPlayerId;
  awardRoomWin(room, winnerId, "timeout");
}

function snapshot(room, account) {
  settleClock(room);
  return {
    id: room.id,
    matchId: room.matchId,
    status: room.status,
    myMark: account.id === room.xPlayerId ? "X" : "O",
    canStartNewGame: Boolean(room.guestId) && !room.takeoverPendingFor,
    takeoverRequired: room.takeoverPendingFor === account.id,
    takeoverPending: Boolean(room.takeoverPendingFor),
    finishReason: room.finishReason,
    switchOffer: room.switchOffer ? {
      fromMark: room.switchOffer === room.xPlayerId ? "X" : "O",
      isMine: room.switchOffer === account.id
    } : null,
    players: {
      X: { id: room.xPlayerId, displayName: "Player X" },
      O: room.oPlayerId ? { id: room.oPlayerId, displayName: "Player O" } : null
    },
    clocks: {
      X: room.clockRemainingMs[room.xPlayerId] ?? TURN_CLOCK_MS,
      O: room.oPlayerId ? room.clockRemainingMs[room.oPlayerId] ?? TURN_CLOCK_MS : TURN_CLOCK_MS
    },
    board: Array.from(room.board),
    turn: room.turn === 1 ? "X" : "O",
    moveCount: room.moveCount,
    lastMove: room.lastMove,
    winner: room.winner === null ? null : room.winner === 1 ? "X" : "O",
    winningCells: room.winningCells,
    scores: room.scores
  };
}

function resetRoom(room) {
  const hasPlayers = Boolean(room.guestId);
  room.board.fill(0);
  room.turn = 1;
  room.moveCount = 0;
  room.lastMove = -1;
  room.status = hasPlayers ? "playing" : "waiting";
  room.winner = null;
  room.finishReason = null;
  room.winningCells = [];
  room.switchOffer = null;
  room.takeoverPendingFor = null;
  room.matchId = hasPlayers ? crypto.randomUUID() : null;
  room.matchRecorded = false;
  room.clockRemainingMs = { [room.ownerId]: TURN_CLOCK_MS };
  if (room.guestId) room.clockRemainingMs[room.guestId] = TURN_CLOCK_MS;
  room.turnStartedAt = hasPlayers ? Date.now() : null;
}

function winningRun(room, index, player) {
  const row = Math.floor(index / BOARD_SIZE);
  const col = index % BOARD_SIZE;
  const indexAt = (nextRow, nextCol) => nextRow * BOARD_SIZE + nextCol;

  for (const [rowStep, colStep] of DIRECTIONS) {
    const before = [];
    let beforeRow = row - rowStep;
    let beforeCol = col - colStep;
    while (beforeRow >= 0 && beforeRow < BOARD_SIZE && beforeCol >= 0 && beforeCol < BOARD_SIZE && room.board[indexAt(beforeRow, beforeCol)] === player) {
      before.push(indexAt(beforeRow, beforeCol));
      beforeRow -= rowStep;
      beforeCol -= colStep;
    }

    const after = [];
    let afterRow = row + rowStep;
    let afterCol = col + colStep;
    while (afterRow >= 0 && afterRow < BOARD_SIZE && afterCol >= 0 && afterCol < BOARD_SIZE && room.board[indexAt(afterRow, afterCol)] === player) {
      after.push(indexAt(afterRow, afterCol));
      afterRow += rowStep;
      afterCol += colStep;
    }

    const run = [...before.reverse(), index, ...after];
    const beforeBlocked = beforeRow >= 0 && beforeRow < BOARD_SIZE && beforeCol >= 0 && beforeCol < BOARD_SIZE && room.board[indexAt(beforeRow, beforeCol)] !== 0;
    const afterBlocked = afterRow >= 0 && afterRow < BOARD_SIZE && afterCol >= 0 && afterCol < BOARD_SIZE && room.board[indexAt(afterRow, afterCol)] !== 0;
    if (run.length >= WIN_LENGTH && !(beforeBlocked && afterBlocked)) return run;
  }
  return null;
}

async function handleApi(request, response, url) {
  const body = request.method === "POST" ? await readJson(request) : {};

  if (request.method === "POST" && url.pathname === "/api/signup") {
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, "Enter a valid email address.");
    if (password.length < 8 || password.length > 128) fail(400, "Password must be 8-128 characters.");
    if (password !== confirmPassword) fail(400, "Passwords do not match.");
    if (accountsByEmail.has(email)) fail(409, "That email is already registered.");

    let id;
    do {
      id = String(crypto.randomInt(100000000, 1000000000));
    } while (accountsById.has(id));

    const salt = crypto.randomBytes(16).toString("hex");
    const passwordHash = (await deriveKey(password, salt, PBKDF2_ITERATIONS, 32, "sha256")).toString("hex");
    const account = { id, email, salt, passwordHash };
    accounts.push(account);
    accountsById.set(id, account);
    accountsByEmail.set(email, account);
    saveAccounts();
    return jsonResponse(response, 201, { token: createSession(account), account: publicAccount(account) });
  }

  if (request.method === "POST" && url.pathname === "/api/login") {
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    if (!validEmail(email)) fail(400, "Enter a valid email address.");
    const ipKey = `login-ip:${request.socket.remoteAddress || "unknown"}`;
    const emailKey = `login-email:${email}`;
    if (passwordAttemptLocked(ipKey) || passwordAttemptLocked(emailKey)) {
      fail(429, "Too many password attempts. Try again in 15 minutes.");
    }
    const account = accountsByEmail.get(email);
    if (!account) {
      recordPasswordAttempt(ipKey);
      recordPasswordAttempt(emailKey);
      fail(401, "Player ID or password is incorrect.");
    }
    const candidate = await deriveKey(password, account.salt, PBKDF2_ITERATIONS, 32, "sha256");
    const expected = Buffer.from(account.passwordHash, "hex");
    const regularPasswordMatches = candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
    let temporaryPasswordMatches = false;
    if (!regularPasswordMatches && account.tempPasswordSalt && account.tempPasswordHash && account.tempPasswordExpiresAt > Date.now()) {
      const temporaryCandidate = await deriveKey(password, account.tempPasswordSalt, PBKDF2_ITERATIONS, 32, "sha256");
      const temporaryExpected = Buffer.from(account.tempPasswordHash, "hex");
      temporaryPasswordMatches = temporaryCandidate.length === temporaryExpected.length
        && crypto.timingSafeEqual(temporaryCandidate, temporaryExpected);
    }
    if (!regularPasswordMatches && !temporaryPasswordMatches) {
      recordPasswordAttempt(ipKey);
      recordPasswordAttempt(emailKey);
      fail(401, "Player ID or password is incorrect.");
    }
    let temporaryPasswordSalt = null;
    let temporaryPasswordHash = null;
    if (temporaryPasswordMatches) {
      temporaryPasswordSalt = account.tempPasswordSalt;
      temporaryPasswordHash = account.tempPasswordHash;
      clearTemporaryPassword(account);
      saveAccounts();
    }
    clearPasswordAttempts(ipKey);
    clearPasswordAttempts(emailKey);
    const token = createSession(account, temporaryPasswordMatches, temporaryPasswordSalt, temporaryPasswordHash);
    return jsonResponse(response, 200, {
      token,
      account: publicAccount(account),
      mustChangePassword: temporaryPasswordMatches
    });
  }

  if (request.method === "POST" && url.pathname === "/api/password/forgot") {
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    if (!validEmail(email)) fail(400, "Enter a valid email address.");
    const clientKey = `ip:${request.socket.remoteAddress || "unknown"}`;
    if (!consumePasswordResetLimit(clientKey) || !consumePasswordResetLimit(`email:${email}`)) {
      fail(429, "Too many password reset requests. Please try again later.");
    }
    if (!SMTP_HOST || !SMTP_FROM) {
      fail(503, "Password reset email is not configured on the server.");
    }

    const account = accountsByEmail.get(email);
    if (account && !passwordResetInProgress.has(email)) {
      passwordResetInProgress.add(email);
      const temporaryPassword = crypto.randomBytes(18).toString("base64url");
      const salt = crypto.randomBytes(16).toString("hex");
      const passwordHash = (await deriveKey(temporaryPassword, salt, PBKDF2_ITERATIONS, 32, "sha256")).toString("hex");
      try {
        account.tempPasswordSalt = salt;
        account.tempPasswordHash = passwordHash;
        account.tempPasswordExpiresAt = Date.now() + TEMP_PASSWORD_TTL_MS;
        saveAccounts();
        await sendPasswordResetEmail(account.email, temporaryPassword);
      } catch (error) {
        clearTemporaryPassword(account);
        try {
          saveAccounts();
        } catch (saveError) {
          console.error("Could not clear an undelivered temporary password:", saveError);
        }
        console.error("Could not send password reset email:", error);
        fail(503, "Could not send the password reset email. Please try again later.");
      } finally {
        passwordResetInProgress.delete(email);
      }
    }
    return jsonResponse(response, 200, {
      message: "If an account exists for that email, a temporary password has been sent."
    });
  }

  const { account, session } = requireSession(request);

  if (request.method === "GET" && url.pathname === "/api/me") {
    return jsonResponse(response, 200, { account: publicAccount(account), mustChangePassword: session.mustChangePassword });
  }

  if (request.method === "POST" && url.pathname === "/api/password/update") {
    if (session.mustChangePassword) {
      fail(403, "Change your temporary password before using this account.");
    }
    const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
    const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
    const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
    const ipKey = `update-ip:${request.socket.remoteAddress || "unknown"}`;
    const accountKey = `update-account:${account.id}`;
    if (passwordAttemptLocked(ipKey) || passwordAttemptLocked(accountKey)) {
      fail(429, "Too many password attempts. Try again in 15 minutes.");
    }
    if (newPassword.length < 8 || newPassword.length > 128) {
      fail(400, "Password must be 8-128 characters.");
    }
    if (newPassword !== confirmPassword) fail(400, "Passwords do not match.");

    const candidate = await deriveKey(currentPassword, account.salt, PBKDF2_ITERATIONS, 32, "sha256");
    const expected = Buffer.from(account.passwordHash, "hex");
    if (candidate.length !== expected.length || !crypto.timingSafeEqual(candidate, expected)) {
      recordPasswordAttempt(ipKey);
      recordPasswordAttempt(accountKey);
      fail(401, "Current password is incorrect.");
    }
    const sameAsOld = await deriveKey(newPassword, account.salt, PBKDF2_ITERATIONS, 32, "sha256");
    if (sameAsOld.length === expected.length && crypto.timingSafeEqual(sameAsOld, expected)) {
      fail(400, "New password must be different from the current password.");
    }

    const salt = crypto.randomBytes(16).toString("hex");
    account.passwordHash = (await deriveKey(newPassword, salt, PBKDF2_ITERATIONS, 32, "sha256")).toString("hex");
    account.salt = salt;
    clearTemporaryPassword(account);
    saveAccounts();
    clearPasswordAttempts(ipKey);
    clearPasswordAttempts(accountKey);
    return jsonResponse(response, 200, { account: publicAccount(account) });
  }

  if (request.method === "POST" && url.pathname === "/api/password/change") {
    if (!session.mustChangePassword) fail(403, "Password changes through this route are only available after a temporary-password sign-in.");
    const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
    const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
    if (newPassword.length < 8 || newPassword.length > 128) fail(400, "Password must be 8-128 characters.");
    if (newPassword !== confirmPassword) fail(400, "Passwords do not match.");
    if (session.temporaryPasswordSalt && session.temporaryPasswordHash) {
      const sameAsTemporary = await deriveKey(newPassword, session.temporaryPasswordSalt, PBKDF2_ITERATIONS, 32, "sha256");
      const temporaryExpected = Buffer.from(session.temporaryPasswordHash, "hex");
      if (sameAsTemporary.length === temporaryExpected.length
        && crypto.timingSafeEqual(sameAsTemporary, temporaryExpected)) {
        fail(400, "New password must be different from the temporary password.");
      }
    }
    const salt = crypto.randomBytes(16).toString("hex");
    account.passwordHash = (await deriveKey(newPassword, salt, PBKDF2_ITERATIONS, 32, "sha256")).toString("hex");
    account.salt = salt;
    clearTemporaryPassword(account);
    saveAccounts();
    session.mustChangePassword = false;
    return jsonResponse(response, 200, { account: publicAccount(account) });
  }

  if (request.method === "POST" && url.pathname === "/api/logout") {
    const token = request.headers.authorization.slice(7);
    sessions.delete(token);
    if (sessionsByUser.get(account.id) === token) sessionsByUser.delete(account.id);
    return jsonResponse(response, 200, { ok: true });
  }

  if (session.mustChangePassword) {
    fail(403, "Change your temporary password before using your account.");
  }

  if (request.method === "GET" && url.pathname === "/api/history") {
    ensureMatchStats(account);
    return jsonResponse(response, 200, {
      stats: account.matchStats,
      matches: account.matchHistory.slice(0, 20)
    });
  }

  const currentRoom = roomFor(account);
  if (currentRoom?.takeoverPendingFor && url.pathname !== "/api/room" && url.pathname !== "/api/room/takeover") {
    fail(409, "A player signed in on another device. The active player must decide whether to continue the match.");
  }

  if (request.method === "POST" && url.pathname === "/api/room/create") {
    if (roomByPlayer.has(account.id)) {
      const current = roomFor(account);
      if (current && current.ownerId === account.id) return jsonResponse(response, 200, { room: snapshot(current, account) });
      fail(409, "Leave your current room before creating one.");
    }
    const room = createRoom(account);
    rooms.set(room.id, room);
    roomByPlayer.set(account.id, room.id);
    return jsonResponse(response, 201, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/join") {
    const inviteId = String(body.inviteId || "").trim();
    if (!/^[A-Za-z0-9]{9}$/.test(inviteId)) fail(400, "Room code must be nine letters or numbers.");
    const room = rooms.get(inviteId);
    if (!room || room.status === "finished") fail(404, "No joinable room was found for that ID.");
    if (room.ownerId === account.id) fail(400, "You cannot join your own room.");
    if (room.guestId && room.guestId !== account.id) fail(409, "That room already has two players.");
    if (roomByPlayer.has(account.id) && roomByPlayer.get(account.id) !== room.id) fail(409, "Leave your current room before joining another.");
    room.guestId = account.id;
    room.oPlayerId = account.id;
    room.status = "playing";
    room.matchId = crypto.randomUUID();
    room.matchRecorded = false;
    room.clockRemainingMs = { [room.xPlayerId]: TURN_CLOCK_MS, [room.oPlayerId]: TURN_CLOCK_MS };
    room.turnStartedAt = Date.now();
    roomByPlayer.set(account.id, room.id);
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "GET" && url.pathname === "/api/room") {
    const room = roomFor(account);
    return jsonResponse(response, 200, { room: room ? snapshot(room, account) : null });
  }

  if (request.method === "POST" && url.pathname === "/api/room/takeover") {
    const room = roomFor(account);
    if (room) settleClock(room);
    if (!room || room.status !== "playing" || room.takeoverPendingFor !== account.id) {
      fail(409, "There is no active match waiting for your decision.");
    }
    if (typeof body.continue !== "boolean") fail(400, "Choose whether to continue or resign from the match.");
    room.takeoverPendingFor = null;
    if (!body.continue) {
      const winnerId = account.id === room.xPlayerId ? room.oPlayerId : room.xPlayerId;
      awardRoomWin(room, winnerId, "resignation");
    } else {
      room.turnStartedAt = Date.now();
    }
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/switch-offer") {
    const room = roomFor(account);
    if (room) settleClock(room);
    if (!room || !room.guestId || room.status !== "playing") fail(409, "A second player must be in an active match before you can offer to switch sides.");
    if (room.switchOffer) fail(409, "A side-switch offer is already waiting for a response.");
    room.switchOffer = account.id;
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/switch-response") {
    const room = roomFor(account);
    if (room) settleClock(room);
    if (!room || room.status !== "playing" || !room.switchOffer) fail(409, "There is no active side-switch offer to respond to.");
    if (room.switchOffer === account.id) fail(403, "Only the other player can respond to this offer.");
    if (typeof body.accept !== "boolean") fail(400, "Choose whether to accept or decline the side-switch offer.");
    if (body.accept) {
      [room.xPlayerId, room.oPlayerId] = [room.oPlayerId, room.xPlayerId];
    }
    room.switchOffer = null;
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/move") {
    const room = roomFor(account);
    if (room) settleClock(room);
    if (room?.status === "finished" && room.finishReason === "timeout") {
      return jsonResponse(response, 200, { room: snapshot(room, account) });
    }
    if (!room || room.status !== "playing") fail(409, "Your room is not ready for moves.");
    const player = account.id === room.xPlayerId ? 1 : account.id === room.oPlayerId ? 2 : 0;
    if (player !== room.turn) fail(409, "Wait for your turn.");
    const row = Number(body.row);
    const col = Number(body.col);
    if (!Number.isInteger(row) || !Number.isInteger(col) || row < 0 || row >= BOARD_SIZE || col < 0 || col >= BOARD_SIZE) fail(400, "Move is outside the board.");
    const index = row * BOARD_SIZE + col;
    if (room.board[index] !== 0) fail(409, "That intersection is already occupied.");

    room.board[index] = player;
    room.moveCount += 1;
    room.lastMove = index;
    const line = winningRun(room, index, player);
    if (line) {
      room.status = "finished";
      room.winner = player;
      room.finishReason = "line";
      room.winningCells = line;
      room.turnStartedAt = null;
      room.scores[player === 1 ? "X" : "O"] += 1;
      recordRoomResult(room, account.id, "line");
    } else if (room.moveCount === BOARD_SIZE * BOARD_SIZE) {
      room.status = "finished";
      room.finishReason = "draw";
      room.turnStartedAt = null;
      recordRoomResult(room, null, "draw");
    } else {
      room.turn = player === 1 ? 2 : 1;
      room.turnStartedAt = Date.now();
    }
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/new") {
    const room = roomFor(account);
    if (!room || !room.guestId) fail(409, "A second player must be in the room to start a new game.");
    settleClock(room);
    if (room.status === "playing") {
      const winnerId = account.id === room.xPlayerId ? room.oPlayerId : room.xPlayerId;
      awardRoomWin(room, winnerId, "new-game");
    }
    resetRoom(room);
    return jsonResponse(response, 200, { room: snapshot(room, account) });
  }

  if (request.method === "POST" && url.pathname === "/api/room/leave") {
    const room = roomFor(account);
    if (!room) return jsonResponse(response, 200, { room: null });
    settleClock(room);
    if (room.status === "playing") {
      const winnerId = account.id === room.xPlayerId ? room.oPlayerId : room.xPlayerId;
      awardRoomWin(room, winnerId, "leave");
    }
    if (room.ownerId === account.id) {
      rooms.delete(room.id);
      roomByPlayer.delete(room.ownerId);
      if (room.guestId) roomByPlayer.delete(room.guestId);
    } else {
      roomByPlayer.delete(account.id);
      room.guestId = null;
      room.xPlayerId = room.ownerId;
      room.oPlayerId = null;
      room.switchOffer = null;
      room.turnStartedAt = null;
      resetRoom(room);
    }
    return jsonResponse(response, 200, { room: null });
  }

  return jsonResponse(response, 404, { error: "API route not found." });
}

const staticFiles = new Map([
  ["/", "index.html"],
  ["/index.html", "index.html"],
  ["/caroPVE.html", "caroPVE.html"],
  ["/caroPVP.html", "caroPVP.html"],
  ["/config.js", "config.js"]
]);

function serveStatic(response, pathname) {
  const filename = staticFiles.get(pathname);
  if (!filename) return jsonResponse(response, 404, { error: "Page not found." });
  const contents = fs.readFileSync(path.join(FRONTEND_DIR, filename));
  const contentType = filename.endsWith(".js") ? "text/javascript; charset=utf-8" : "text/html; charset=utf-8";
  response.writeHead(200, {
    "Content-Type": contentType,
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  });
  response.end(contents);
}

const server = http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
    if (url.pathname.startsWith("/api/")) {
      const origin = request.headers.origin;
      if (request.method === "OPTIONS") {
        if (!origin || !ALLOWED_ORIGINS.has(origin)) {
          response.writeHead(403);
          response.end();
          return;
        }
        response.writeHead(204, {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "600",
          "Vary": "Origin"
        });
        response.end();
        return;
      }
      if (origin && ALLOWED_ORIGINS.has(origin)) {
        response.setHeader("Access-Control-Allow-Origin", origin);
        response.setHeader("Vary", "Origin");
      }
      await handleApi(request, response, url);
      return;
    }
    if (request.method !== "GET" && request.method !== "HEAD") return jsonResponse(response, 405, { error: "Method not allowed." });
    if (url.pathname === "/caro.html") {
      response.writeHead(302, {
        "Location": "/",
        "Cache-Control": "no-cache"
      });
      response.end();
      return;
    }
    serveStatic(response, url.pathname);
  } catch (error) {
    if (response.headersSent) {
      response.destroy();
      return;
    }
    jsonResponse(response, error.status || 500, { error: error.status ? error.message : "Server error." });
    if (!error.status) console.error(error);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Caro server listening at http://localhost:${PORT}`);
  console.log("For a friend to connect, expose this server through a trusted HTTPS host.");
});