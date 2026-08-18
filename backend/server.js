require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const nodemailer = require("nodemailer");
const path = require("path");
const os = require("os");

const db = require("./database");

const app = express();

const PORT = Number(process.env.PORT) || 3000;


// ==================================================
// DETECT LAN IP
// ==================================================
//
// Links emailed to the user (verification, password reset) need to be
// reachable from whatever device opens the email - which is often a
// phone, not the machine running the server. "localhost" only means
// "this device", so it silently breaks those links on any other
// device. If APP_URL isn't explicitly set in .env, we auto-detect the
// machine's LAN IPv4 address instead of falling back to localhost, so
// the emailed links work on other devices on the same network out of
// the box.

function detectLanUrl() {

    const interfaces = os.networkInterfaces();

    for (const name of Object.keys(interfaces)) {

        for (const iface of interfaces[name]) {

            if (iface.family === "IPv4" && !iface.internal) {
                return `http://${iface.address}:${PORT}`;
            }

        }

    }

    // No LAN interface found (e.g. offline) - fall back to localhost.
    return `http://localhost:${PORT}`;

}

const APP_URL = (process.env.APP_URL || detectLanUrl())
    .replace(/\/$/, "");


// ==================================================
// MIDDLEWARE
// ==================================================

app.use(express.json({ limit: "2mb" }));

app.use(
    express.urlencoded({
        extended: true
    })
);

app.use(cookieParser());


// ==================================================
// SERVE FRONTEND
// ==================================================

app.use(
    express.static(
        path.join(__dirname, "../frontend")
    )
);


// ==================================================
// EMAIL CONFIGURATION
// ==================================================

const transporter = nodemailer.createTransport({

    host: "smtp.gmail.com",

    port: 587,

    secure: false,

    requireTLS: true,

    auth: {

        user: process.env.EMAIL_USER,

        pass: process.env.EMAIL_PASS

    }

});

async function checkEmailConfiguration() {

    if (!hasEmailConfiguration()) {

        console.warn(
            "Email is disabled: create backend/.env with EMAIL_USER and EMAIL_PASS."
        );

        return;

    }

    try {

        await transporter.verify();

        console.log(
            `Email is ready: Gmail SMTP is connected for ${process.env.EMAIL_USER}.`
        );

    }

    catch (error) {

        console.error(
            "Email configuration failed. Check the Gmail App Password in backend/.env.",
            error.message
        );

    }

}


// ==================================================
// GENERATE PUBLIC USER ID
// ==================================================

function createPublicUserId(databaseId) {

    return `U${String(databaseId).padStart(6, "0")}`;

}


// ==================================================
// GENERATE RANDOM TOKEN
// ==================================================

function generateToken() {

    return crypto
        .randomBytes(32)
        .toString("hex");

}


// ==================================================
// GENERATE 6-DIGIT OTP
// ==================================================

function generateOTP() {

    return String(
        crypto.randomInt(100000, 1000000)
    );

}


function hashToken(token) {

    return crypto
        .createHash("sha256")
        .update(token)
        .digest("hex");

}


// ==================================================
// CREATE LOGIN SESSION
// ==================================================

function createSession(
    userId,
    rememberMe = false
) {

    const token =
        generateToken();

    const days =
        rememberMe ? 30 : 1;

    const expiresAt =
        new Date(
            Date.now() +
            days *
            24 *
            60 *
            60 *
            1000
        );


    db.prepare(`
        INSERT INTO sessions
        (user_id, session_token, expires_at)
        VALUES (?, ?, ?)
    `).run(
        userId,
        token,
        expiresAt.toISOString()
    );


    return {
        token,
        expiresAt
    };

}


// ==================================================
// GET CURRENT USER
// ==================================================

function getCurrentUser(req) {

    const token =
        req.cookies.session_token;


    if (!token) {

        return null;

    }


    const session =
        db.prepare(`
            SELECT *
            FROM sessions
            WHERE session_token = ?
            AND datetime(expires_at) > datetime('now')
        `).get(token);


    if (!session) {

        return null;

    }


    const user =
        db.prepare(`
            SELECT
                id,
                public_id,
                name,
                email,
                bio,
                skills,
                linkedin,
                github,
                portfolio,
                photo,
                created_at
            FROM users
            WHERE id = ?
        `).get(session.user_id);


    return user || null;

}


// ==================================================
// SEND EMAIL-VERIFICATION LINK
// ==================================================

async function sendVerificationEmail(
    email,
    name,
    verificationUrl
) {

    if (!hasEmailConfiguration()) {

        throw new Error(
            "Email is not configured. Add EMAIL_USER and EMAIL_PASS to backend/.env."
        );

    }

    await transporter.sendMail({

        from:
            `"ProjectFinder" <${process.env.EMAIL_USER}>`,

        to: email,

        subject:
            "Verify your ProjectFinder email",

        html: `

            <div style="
                font-family: Arial, sans-serif;
                max-width: 600px;
                margin: auto;
                padding: 30px;
                border: 1px solid #ddd;
                border-radius: 12px;
            ">

                <h2>
                    Welcome to ProjectFinder, ${name}!
                </h2>

                <p>
                    Click the button below to verify your email address.
                </p>

                <p style="text-align: center; margin: 30px 0;">
                    <a href="${verificationUrl}" style="background: #2563eb; border-radius: 8px; color: #ffffff; display: inline-block; font-weight: bold; padding: 14px 24px; text-decoration: none;">
                        Verify Email Address
                    </a>
                </p>

                <p>
                    This link expires in <strong>24 hours</strong>.
                </p>

                <p>
                    If you did not create a ProjectFinder
                    account, you can ignore this email.
                </p>

            </div>

        `

    });

}


function createEmailVerificationToken(userId) {

    const token = generateToken();
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    db.prepare(`
        DELETE FROM email_verification_tokens
        WHERE user_id = ?
    `).run(userId);

    db.prepare(`
        INSERT INTO email_verification_tokens
        (user_id, token_hash, expires_at)
        VALUES (?, ?, ?)
    `).run(userId, hashToken(token), expiresAt.toISOString());

    return `${APP_URL}/api/verify-email?token=${encodeURIComponent(token)}`;

}


// ==================================================
// REGISTER
// ==================================================

app.post(
    "/api/register",
    async (req, res) => {

        try {

            const {
                name,
                email,
                password
            } = req.body;

            // ------------------------------------------
            // VALIDATION
            // ------------------------------------------

            if (
                !name ||
                !email ||
                !password
            ) {

                return res.status(400).json({

                    success: false,

                    message:
                        "Name, email and password are required."

                });

            }


            // ------------------------------------------
            // CLEAN EMAIL
            // ------------------------------------------

            const cleanEmail =
                email
                    .toLowerCase()
                    .trim();


            // ------------------------------------------
            // PASSWORD STRENGTH
            // ------------------------------------------

            const hasMinLength =
                password.length >= 8;

            const hasUppercase =
                /[A-Z]/.test(password);

            const hasNumber =
                /[0-9]/.test(password);

            const hasTwoSpecialChars =
                (password.match(/[^A-Za-z0-9]/g) || []).length >= 2;


            const isStrongPassword =
                hasMinLength &&
                hasUppercase &&
                hasNumber &&
                hasTwoSpecialChars;


            if (!isStrongPassword) {

                return res.status(400).json({

                    success: false,

                    message:
                        "Password must contain 8+ characters, 1 uppercase letter, 1 number, and 2 special characters."

                });

            }


            // ------------------------------------------
            // CHECK EXISTING USER
            // ------------------------------------------

            const existingUser =
                db.prepare(`
                    SELECT *
                    FROM users
                    WHERE email = ?
                `).get(cleanEmail);


            if (existingUser) {

                if (
                    existingUser.email_verified === 0
                ) {

                    return res.status(400).json({

                        success: false,

                        message:
                            "An account with this email exists but is not verified. Please verify your email."

                    });

                }


                return res.status(400).json({

                    success: false,

                    message:
                        "An account with this email already exists."

                });

            }


            // ------------------------------------------
            // HASH PASSWORD
            // ------------------------------------------

            const passwordHash =
                await bcrypt.hash(
                    password,
                    10
                );


            // ------------------------------------------
            // CREATE USER
            // ------------------------------------------

            const result =
                db.prepare(`
                    INSERT INTO users
                    (
                        name,
                        email,
                        password_hash,
                        email_verified
                    )
                    VALUES (?, ?, ?, 0)
                `).run(

                    name.trim(),

                    cleanEmail,

                    passwordHash

                );

            // ------------------------------------------
            // CREATE PUBLIC USER ID
            // ------------------------------------------

            const publicId =
                createPublicUserId(
                    result.lastInsertRowid
                );


            db.prepare(`
                UPDATE users
                SET public_id = ?
                WHERE id = ?
            `).run(

                publicId,

                result.lastInsertRowid

            );


            const verificationUrl =
                createEmailVerificationToken(
                    result.lastInsertRowid
                );


            // ------------------------------------------
            // SEND EMAIL
            // ------------------------------------------

            try {

                await sendVerificationEmail(
                    cleanEmail,
                    name.trim(),
                    verificationUrl
                );

            }

            catch (emailError) {

                console.error(
                    "Email sending failed:",
                    emailError
                );


                // Delete incomplete account
                db.prepare(`
                    DELETE FROM users
                    WHERE id = ?
                `).run(
                    result.lastInsertRowid
                );


                return res.status(500).json({

                    success: false,

                    message:
                        "Account could not be created because the verification email could not be sent."

                });

            }


            // ------------------------------------------
            // SUCCESS
            // ------------------------------------------

            res.json({

                success: true,

                message:
                    "Account created. Check your email and click the verification link before logging in.",

                userId:
                    publicId

            });

        }

        catch (error) {

            console.error(error);


            res.status(500).json({

                success: false,

                message:
                    "Something went wrong."

            });

        }

    }
);


// ==================================================
// VERIFY EMAIL LINK
// ==================================================

app.get("/api/verify-email", (req, res) => {

    const token = req.query.token;

    if (!token || typeof token !== "string") {
        return res.redirect("/verify-email.html?status=invalid");
    }

    const verification = db.prepare(`
        SELECT user_id
        FROM email_verification_tokens
        WHERE token_hash = ?
        AND used = 0
        AND datetime(expires_at) > datetime('now')
        LIMIT 1
    `).get(hashToken(token));

    if (!verification) {
        return res.redirect("/verify-email.html?status=invalid");
    }

    const verifyAccount = db.transaction(() => {
        db.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`)
            .run(verification.user_id);
        db.prepare(`UPDATE email_verification_tokens SET used = 1 WHERE user_id = ?`)
            .run(verification.user_id);
    });

    verifyAccount();
    return res.redirect("/verify-email.html?status=verified");
});

function hasEmailConfiguration() {
    return Boolean(process.env.EMAIL_USER && process.env.EMAIL_PASS);
}


// ==================================================
// RESEND VERIFICATION LINK
// ==================================================

app.post(
    "/api/resend-verification",
    async (req, res) => {

        try {

            const {
                email
            } = req.body;


            if (!email) {

                return res.status(400).json({

                    success: false,

                    message:
                        "Email is required."

                });

            }


            const cleanEmail =
                email
                    .toLowerCase()
                    .trim();


            const user =
                db.prepare(`
                    SELECT *
                    FROM users
                    WHERE email = ?
                `).get(cleanEmail);


            if (!user) {

                return res.status(404).json({

                    success: false,

                    message:
                        "Account not found."

                });

            }


            if (
                user.email_verified === 1
            ) {

                return res.status(400).json({

                    success: false,

                    message:
                        "This email is already verified."

                });

            }


            const verificationUrl =
                createEmailVerificationToken(user.id);


            // ------------------------------------------
            // SEND NEW EMAIL
            // ------------------------------------------

            await sendVerificationEmail(
                user.email,
                user.name,
                verificationUrl
            );


            res.json({

                success: true,

                message:
                    "A new verification link has been sent."

            });

        }

        catch (error) {

            console.error(error);


            res.status(500).json({

                success: false,

                message:
                    "Could not send a new verification link."

            });

        }

    }
);


// ==================================================
// LOGIN
// ==================================================

app.post(
    "/api/login",
    async (req, res) => {

        try {

            const {
                email,
                password,
                rememberMe
            } = req.body;


            if (
                !email ||
                !password
            ) {

                return res.status(400).json({

                    success: false,

                    message:
                        "Email and password are required."

                });

            }


            const user =
                db.prepare(`
                    SELECT *
                    FROM users
                    WHERE email = ?
                `).get(
                    email
                        .toLowerCase()
                        .trim()
                );


            if (!user) {

                return res.status(401).json({

                    success: false,

                    message:
                        "Invalid email or password."

                });

            }


            // ------------------------------------------
            // CHECK EMAIL VERIFICATION
            // ------------------------------------------

            if (
                user.email_verified === 0
            ) {

                return res.status(403).json({

                    success: false,

                    message:
                        "Please verify your email before logging in."

                });

            }


            // ------------------------------------------
            // CHECK PASSWORD
            // ------------------------------------------

            const passwordCorrect =
                await bcrypt.compare(
                    password,
                    user.password_hash
                );


            if (!passwordCorrect) {

                return res.status(401).json({

                    success: false,

                    message:
                        "Invalid email or password."

                });

            }


            // ------------------------------------------
            // CREATE SESSION
            // ------------------------------------------

            const session =
                createSession(
                    user.id,
                    rememberMe === true
                );


            res.cookie(
                "session_token",
                session.token,
                {
                    httpOnly: true,
                    sameSite: "lax",
                    expires: session.expiresAt
                }
            );


            res.json({

                success: true,

                message:
                    "Login successful.",

                userId:
                    user.public_id

            });

        }

        catch (error) {

            console.error(error);


            res.status(500).json({

                success: false,

                message:
                    "Something went wrong."

            });

        }

    }
);


// ==================================================
// CURRENT USER
// ==================================================

app.get(
    "/api/me",
    (req, res) => {

        const user =
            getCurrentUser(req);


        if (!user) {

            return res.status(401).json({

                success: false,

                message:
                    "Not logged in."

            });

        }


        res.json({

            success: true,

            user

        });

    }
);


// ==================================================
// LOGOUT
// ==================================================

app.post(
    "/api/logout",
    (req, res) => {

        const token =
            req.cookies.session_token;


        if (token) {

            db.prepare(`
                DELETE FROM sessions
                WHERE session_token = ?
            `).run(token);

        }


        res.clearCookie(
            "session_token"
        );


        res.json({

            success: true,

            message:
                "Logged out successfully."

        });

    }
);


// ==================================================
// UPDATE PROFILE
// ==================================================

app.put(
    "/api/profile",
    (req, res) => {

        const user =
            getCurrentUser(req);


        if (!user) {

            return res.status(401).json({

                success: false,

                message:
                    "You must be logged in."

            });

        }


        const {
            name,
            bio,
            skills,
            linkedin,
            github,
            portfolio,
            photo
        } = req.body;


        db.prepare(`
            UPDATE users

            SET
                name = ?,
                bio = ?,
                skills = ?,
                linkedin = ?,
                github = ?,
                portfolio = ?,
                photo = ?

            WHERE id = ?
        `).run(

            name || "",

            bio || "",

            skills || "",

            linkedin || "",

            github || "",

            portfolio || "",

            photo || "",

            user.id

        );


        res.json({

            success: true,

            message:
                "Profile updated successfully."

        });

    }
);

// ==================================================
// FORGOT PASSWORD - SEND OTP
// ==================================================

app.post(
    "/api/forgot-password",
    async (req, res) => {

        try {

            const { email } = req.body;

            if (!email) {

                return res.status(400).json({
                    success: false,
                    message: "Email is required."
                });

            }

            const cleanEmail =
                email
                    .toLowerCase()
                    .trim();


            // ------------------------------------------
            // FIND USER
            // ------------------------------------------

            const user =
                db.prepare(`
                    SELECT *
                    FROM users
                    WHERE email = ?
                `).get(cleanEmail);


            if (!user) {

                return res.status(404).json({
                    success: false,
                    message:
                        "No account found with this email."
                });

            }


            // ------------------------------------------
            // CHECK EMAIL VERIFICATION
            // ------------------------------------------

            if (user.email_verified !== 1) {

                return res.status(400).json({
                    success: false,
                    message:
                        "Please verify your email address first."
                });

            }


            // ------------------------------------------
            // GENERATE OTP
            // ------------------------------------------

            const otp =
                generateOTP();


            const otpHash =
                await bcrypt.hash(
                    otp,
                    10
                );


            const expiresAt =
                new Date(
                    Date.now() +
                    10 * 60 * 1000
                );


            // ------------------------------------------
            // DELETE OLD OTP
            // ------------------------------------------

            db.prepare(`
                DELETE FROM email_otps
                WHERE user_id = ?
            `).run(
                user.id
            );


            // ------------------------------------------
            // SAVE NEW OTP
            // ------------------------------------------

            db.prepare(`
                INSERT INTO email_otps
                (
                    user_id,
                    otp_hash,
                    expires_at,
                    attempts,
                    used
                )
                VALUES (?, ?, ?, 0, 0)
            `).run(

                user.id,

                otpHash,

                expiresAt.toISOString()

            );


            // ------------------------------------------
            // SEND OTP EMAIL
            // ------------------------------------------

            await transporter.sendMail({

                from:
                    `"ProjectFinder" <${process.env.EMAIL_USER}>`,

                to:
                    user.email,

                subject:
                    "Your ProjectFinder password reset code",

                html: `

                    <div style="
                        font-family: Arial, sans-serif;
                        max-width: 600px;
                        margin: auto;
                        padding: 30px;
                        border: 1px solid #ddd;
                        border-radius: 12px;
                    ">

                        <h2>
                            Reset your ProjectFinder password
                        </h2>

                        <p>
                            Hi ${user.name},
                        </p>

                        <p>
                            Use the verification code below
                            to reset your password.
                        </p>

                        <div style="
                            font-size: 36px;
                            font-weight: bold;
                            letter-spacing: 8px;
                            padding: 20px;
                            text-align: center;
                            background: #f5f5f5;
                            border-radius: 10px;
                        ">

                            ${otp}

                        </div>

                        <p>
                            This code expires in
                            <strong>10 minutes</strong>.
                        </p>

                        <p>
                            If you did not request a password
                            reset, you can ignore this email.
                        </p>

                    </div>

                `

            });


            // ------------------------------------------
            // SUCCESS
            // ------------------------------------------

            res.json({

                success: true,

                message:
                    "Password reset code sent to your email."

            });

        }

        catch (error) {

            console.error(
                "Forgot password email error:",
                error
            );

            res.status(500).json({

                success: false,

                message:
                    "Could not send password reset code."

            });

        }

    }
);


// ==================================================
// VERIFY PASSWORD RESET OTP
// ==================================================

app.post(
    "/api/verify-reset-otp",
    async (req, res) => {

        try {

            const {
                email,
                otp
            } = req.body;

            if (!email || !otp) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Email and OTP are required."
                });
            }

            const cleanEmail = email
                .toLowerCase()
                .trim();

            const user = db.prepare(`
                SELECT *
                FROM users
                WHERE email = ?
            `).get(cleanEmail);

            if (!user) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Invalid email or OTP."
                });
            }

            const verification = db.prepare(`
                SELECT *
                FROM email_otps
                WHERE user_id = ?
                AND used = 0
                AND datetime(expires_at) > datetime('now')
                ORDER BY id DESC
                LIMIT 1
            `).get(user.id);

            if (!verification) {
                return res.status(400).json({
                    success: false,
                    message:
                        "OTP is invalid or expired. Please request a new code."
                });
            }

            // Limit attempts
            if (verification.attempts >= 5) {
                return res.status(429).json({
                    success: false,
                    message:
                        "Too many incorrect attempts. Please request a new OTP."
                });
            }

            // Check OTP
            const otpCorrect = await bcrypt.compare(
                String(otp),
                verification.otp_hash
            );

            if (!otpCorrect) {

                db.prepare(`
                    UPDATE email_otps
                    SET attempts = attempts + 1
                    WHERE id = ?
                `).run(verification.id);

                return res.status(400).json({
                    success: false,
                    message:
                        "Incorrect OTP."
                });
            }

            // Mark OTP as used
            db.prepare(`
                UPDATE email_otps
                SET used = 1
                WHERE id = ?
            `).run(verification.id);

            // Create temporary password reset token
            const resetToken = generateToken();

            const expiresAt = new Date(
                Date.now() + 10 * 60 * 1000
            );

            db.prepare(`
                INSERT INTO password_resets
                (
                    user_id,
                    reset_token,
                    expires_at,
                    used
                )
                VALUES (?, ?, ?, 0)
            `).run(
                user.id,
                resetToken,
                expiresAt.toISOString()
            );

            res.json({
                success: true,
                message:
                    "OTP verified successfully.",
                resetToken
            });

        }

        catch (error) {

            console.error(
                "Reset OTP verification error:",
                error
            );

            res.status(500).json({
                success: false,
                message:
                    "Something went wrong."
            });

        }

    }
);


// ==================================================
// RESEND PASSWORD RESET OTP
// ==================================================

app.post(
    "/api/resend-reset-otp",
    async (req, res) => {

        try {

            const { email } = req.body;

            if (!email) {
                return res.status(400).json({
                    success: false,
                    message: "Email is required."
                });
            }

            const cleanEmail = email
                .toLowerCase()
                .trim();

            const user = db.prepare(`
                SELECT *
                FROM users
                WHERE email = ?
            `).get(cleanEmail);

            if (!user) {
                return res.status(404).json({
                    success: false,
                    message:
                        "No account found with this email."
                });
            }

            if (user.email_verified !== 1) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Please verify your email first."
                });
            }

            // Generate new OTP
            const otp = generateOTP();

            const otpHash = await bcrypt.hash(
                otp,
                10
            );

            const expiresAt = new Date(
                Date.now() + 10 * 60 * 1000
            );

            // Remove previous OTP
            db.prepare(`
                DELETE FROM email_otps
                WHERE user_id = ?
            `).run(user.id);

            // Store new OTP
            db.prepare(`
                INSERT INTO email_otps
                (
                    user_id,
                    otp_hash,
                    expires_at,
                    attempts,
                    used
                )
                VALUES (?, ?, ?, 0, 0)
            `).run(
                user.id,
                otpHash,
                expiresAt.toISOString()
            );

            // Send new OTP
            await transporter.sendMail({

                from:
                    `"ProjectFinder" <${process.env.EMAIL_USER}>`,

                to:
                    user.email,

                subject:
                    "Your new ProjectFinder password reset code",

                html: `
                    <div style="
                        font-family: Arial, sans-serif;
                        max-width: 600px;
                        margin: auto;
                        padding: 30px;
                    ">

                        <h2>
                            Your new password reset code
                        </h2>

                        <p>
                            Hi ${user.name},
                        </p>

                        <p>
                            Your new verification code is:
                        </p>

                        <div style="
                            font-size: 36px;
                            font-weight: bold;
                            letter-spacing: 8px;
                            padding: 20px;
                            text-align: center;
                            background: #f5f5f5;
                            border-radius: 10px;
                        ">
                            ${otp}
                        </div>

                        <p>
                            This code expires in
                            <strong>10 minutes</strong>.
                        </p>

                    </div>
                `
            });

            res.json({
                success: true,
                message:
                    "A new password reset code has been sent."
            });

        }

        catch (error) {

            console.error(
                "Resend reset OTP error:",
                error
            );

            res.status(500).json({
                success: false,
                message:
                    "Could not send a new OTP."
            });

        }

    }
);


// ==================================================
// RESET PASSWORD AFTER OTP VERIFICATION
// ==================================================

app.post(
    "/api/reset-password",
    async (req, res) => {

        try {

            const {
                resetToken,
                password
            } = req.body;

            if (!resetToken || !password) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Reset token and password are required."
                });
            }

            if (password.length < 6) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Password must be at least 6 characters."
                });
            }

            // Find valid reset token
            const reset = db.prepare(`
                SELECT *
                FROM password_resets
                WHERE reset_token = ?
                AND used = 0
                AND datetime(expires_at) > datetime('now')
            `).get(resetToken);

            if (!reset) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Invalid or expired password reset session."
                });
            }

            // Hash new password
            const passwordHash = await bcrypt.hash(
                password,
                10
            );

            // Update password
            db.prepare(`
                UPDATE users
                SET password_hash = ?
                WHERE id = ?
            `).run(
                passwordHash,
                reset.user_id
            );

            // Mark reset token as used
            db.prepare(`
                UPDATE password_resets
                SET used = 1
                WHERE id = ?
            `).run(reset.id);

            // Log out all existing sessions
            db.prepare(`
                DELETE FROM sessions
                WHERE user_id = ?
            `).run(reset.user_id);

            res.json({
                success: true,
                message:
                    "Password changed successfully."
            });

        }

        catch (error) {

            console.error(
                "Password reset error:",
                error
            );

            res.status(500).json({
                success: false,
                message:
                    "Something went wrong."
            });

        }

    }
);

// ==================================================
// START SERVER
// ==================================================

app.listen(
    PORT,
    () => {

        console.log("");
        console.log(
            "================================="
        );
        console.log(
            " Project Team Finder"
        );
        console.log(
            "================================="
        );
        console.log(
            `Server running at: http://localhost:${PORT}`
        );
        console.log(
            `Emailed links will use: ${APP_URL}` +
            (process.env.APP_URL
                ? " (from .env)"
                : " (auto-detected LAN address)")
        );
        console.log(
            "If that address is wrong (e.g. VPN adapters), set APP_URL manually in backend/.env."
        );
        checkEmailConfiguration();
        console.log("");

    }
);
