const Database = require("better-sqlite3");

const db = new Database("projectfinder.db");

// Enable foreign keys
db.pragma("foreign_keys = ON");


// ==================================================
// USERS TABLE
// ==================================================

db.exec(`
    CREATE TABLE IF NOT EXISTS users (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        public_id TEXT UNIQUE,

        name TEXT NOT NULL,

        email TEXT UNIQUE NOT NULL,

        password_hash TEXT NOT NULL,

        email_verified INTEGER NOT NULL DEFAULT 0,

        bio TEXT DEFAULT '',

        skills TEXT DEFAULT '',

        linkedin TEXT DEFAULT '',

        github TEXT DEFAULT '',

        portfolio TEXT DEFAULT '',

        photo TEXT DEFAULT '',

        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
`);


// ==================================================
// DATABASE MIGRATION
// ==================================================

// Your existing users were already created before
// email verification existed.
//
// We mark existing users as verified so your
// current account does NOT get locked out.

const userColumns = db.prepare(`
    PRAGMA table_info(users)
`).all();

const hasEmailVerifiedColumn =
    userColumns.some(
        column => column.name === "email_verified"
    );

if (!hasEmailVerifiedColumn) {

    db.exec(`
        ALTER TABLE users
        ADD COLUMN email_verified INTEGER
        NOT NULL DEFAULT 1
    `);

}


// ==================================================
// LOGIN SESSIONS
// ==================================================

db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        user_id INTEGER NOT NULL,

        session_token TEXT UNIQUE NOT NULL,

        expires_at DATETIME NOT NULL,

        FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
    )
`);


// ==================================================
// PASSWORD RESET TOKENS
// ==================================================

db.exec(`
    CREATE TABLE IF NOT EXISTS password_resets (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        user_id INTEGER NOT NULL,

        reset_token TEXT UNIQUE NOT NULL,

        expires_at DATETIME NOT NULL,

        used INTEGER DEFAULT 0,

        FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
    )
`);


// ==================================================
// EMAIL OTP VERIFICATION
// ==================================================

db.exec(`
    CREATE TABLE IF NOT EXISTS email_otps (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        user_id INTEGER NOT NULL,

        otp_hash TEXT NOT NULL,

        expires_at DATETIME NOT NULL,

        attempts INTEGER DEFAULT 0,

        used INTEGER DEFAULT 0,

        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

        FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
    )
`);


// ==================================================
// EMAIL VERIFICATION LINKS
// ==================================================
//
// The browser receives the raw token in the email link, but the database
// stores only its SHA-256 hash.  A leaked database therefore cannot be used
// to verify accounts.

db.exec(`
    CREATE TABLE IF NOT EXISTS email_verification_tokens (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        user_id INTEGER NOT NULL,

        token_hash TEXT UNIQUE NOT NULL,

        expires_at DATETIME NOT NULL,

        used INTEGER NOT NULL DEFAULT 0,

        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

        FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
    )
`);


module.exports = db;
