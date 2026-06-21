require("dotenv").config()
const sanitizeHTML = require("sanitize-html")
const express = require("express")
const cookieParser = require("cookie-parser")
const jwt = require("jsonwebtoken")
const bcrypt = require("bcrypt")
const { createServer } = require("http")
const { Server } = require("socket.io")
const db = require("better-sqlite3")("Remediation.db")
db.pragma("journal_mode = WAL")

// ─── DATABASE SETUP ────────────────────────────────────────────────────────────
const createTables = db.transaction(() => {
	db.prepare(
		`
    CREATE TABLE IF NOT EXISTS users (
      id       INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT    NOT NULL UNIQUE,
      password TEXT    NOT NULL
    )
  `
	).run()

	db.prepare(
		`
    CREATE TABLE IF NOT EXISTS posts (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      createdDate TEXT,
      title       TEXT NOT NULL,
      body        TEXT NOT NULL,
      authorid    INTEGER,
      FOREIGN KEY (authorid) REFERENCES users (id)
    )
  `
	).run()

	db.prepare(
		`
    CREATE TABLE IF NOT EXISTS comments (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      postid     INTEGER NOT NULL,
      authorid   INTEGER NOT NULL,
      body       TEXT    NOT NULL,
      createdAt  TEXT    NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (postid) REFERENCES posts (id),
      FOREIGN KEY (authorid) REFERENCES users (id)
    )
  `
	).run()

	// A conversation between exactly two users (store lower id first for uniqueness)
	db.prepare(
		`
    CREATE TABLE IF NOT EXISTS conversations (
      id      INTEGER PRIMARY KEY AUTOINCREMENT,
      user1id INTEGER NOT NULL,
      user2id INTEGER NOT NULL,
      UNIQUE (user1id, user2id),
      FOREIGN KEY (user1id) REFERENCES users (id),
      FOREIGN KEY (user2id) REFERENCES users (id)
    )
  `
	).run()

	db.prepare(
		`
    CREATE TABLE IF NOT EXISTS messages (
      id             INTEGER PRIMARY KEY AUTOINCREMENT,
      conversationid INTEGER NOT NULL,
      senderid       INTEGER NOT NULL,
      body           TEXT    NOT NULL,
      createdAt      TEXT    NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (conversationid) REFERENCES conversations (id),
      FOREIGN KEY (senderid)       REFERENCES users (id)
    )
  `
	).run()
})

createTables()

// ─── APP + SOCKET.IO SETUP ─────────────────────────────────────────────────────
const app = express()
const server = createServer(app)
const io = new Server(server)
const JWT_SECRET =
	process.env.JWTSECRET || process.env.JWT_SECRET || "eco-connection-dev-secret-change-me"

app.set("view engine", "ejs")
app.use(express.urlencoded({ extended: false }))
app.use(express.json())
app.use(express.static("public"))
app.use(cookieParser())

// ─── AUTH MIDDLEWARE ───────────────────────────────────────────────────────────
app.use(function (req, res, next) {
	res.locals.errors = []
	try {
		req.user = jwt.verify(req.cookies.remediationWeb, JWT_SECRET)
	} catch {
		req.user = false
	}
	res.locals.user = req.user
	next()
})

function mustBeLoggedIn(req, res, next) {
	if (req.user) return next()
	res.redirect("/")
}

// ─── HELPERS ──────────────────────────────────────────────────────────────────
function getOrCreateConversation(userAid, userBid) {
	const u1 = Math.min(userAid, userBid)
	const u2 = Math.max(userAid, userBid)
	db.prepare(
		`
    INSERT OR IGNORE INTO conversations (user1id, user2id) VALUES (?, ?)
  `
	).run(u1, u2)
	return db
		.prepare(
			`
    SELECT * FROM conversations WHERE user1id = ? AND user2id = ?
  `
		)
		.get(u1, u2)
}

function getConversationMessages(conversationId) {
	return db
		.prepare(
			`
    SELECT messages.*, users.username AS senderName
    FROM messages
    JOIN users ON messages.senderid = users.id
    WHERE messages.conversationid = ?
    ORDER BY messages.createdAt ASC
  `
		)
		.all(conversationId)
}

function getUserConversations(userId) {
	// Return each conversation with the other user's info + last message
	return db
		.prepare(
			`
    SELECT
      c.id AS conversationId,
      other.id       AS otherUserId,
      other.username AS otherUsername,
      (
        SELECT body FROM messages
        WHERE conversationid = c.id
        ORDER BY createdAt DESC LIMIT 1
      ) AS lastMessage,
      (
        SELECT createdAt FROM messages
        WHERE conversationid = c.id
        ORDER BY createdAt DESC LIMIT 1
      ) AS lastAt
    FROM conversations c
    JOIN users other ON other.id = CASE
      WHEN c.user1id = ? THEN c.user2id
      ELSE c.user1id
    END
    WHERE c.user1id = ? OR c.user2id = ?
    ORDER BY lastAt DESC NULLS LAST
  `
		)
		.all(userId, userId, userId)
}

function getPostComments(postId) {
	return db
		.prepare(
			`
    SELECT comments.*, users.username AS authorName
    FROM comments
    JOIN users ON comments.authorid = users.id
    WHERE comments.postid = ?
    ORDER BY comments.createdAt ASC
  `
		)
		.all(postId)
}

// ─── ROUTES ─────────────────────────────────────────────────────>

app.get("/", (req, res) => {
	if (req.user) {
		const posts = db
			.prepare("SELECT * FROM posts WHERE authorid = ?")
			.all(req.user.userid)
		return res.render("dashboard", { posts })
	}
	res.render("homepage")
})

app.get("/login", (req, res) => res.render("login"))

app.get("/logout", (req, res) => {
	res.clearCookie("remediationWeb")
	res.redirect("/")
})

app.get("/profile", (req, res) => {
	if (req.user) {
		const posts = db
			.prepare("SELECT * FROM posts WHERE authorid = ?")
			.all(req.user.userid)
		return res.render("profile", { posts })
	}
	res.render("profile")
})

app.get("/trending", (req, res) => {
	res.render("trending")
})

app.get("/bookmarks", (req, res) => {
	const currentUserId = req.user ? req.user.userid : -1
	const posts = db
		.prepare(
			`
			SELECT posts.*, users.username AS authorName
			FROM posts
			JOIN users ON posts.authorid = users.id
			WHERE posts.authorid != ?
			ORDER BY posts.createdDate DESC
		`
		)
		.all(currentUserId)

	const commentsByPost = {}
	posts.forEach((post) => {
		commentsByPost[post.id] = getPostComments(post.id)
	})

	res.render("bookmarks", { posts, commentsByPost })
})

app.post("/delete-post/:id", mustBeLoggedIn,  (req, res) => {
	const statement = db.prepare("SELECT * FROM posts WHERE id = ?")
	const posts = statement.get(req.params.id)

	if(!posts) {
		redirect("/")
	}

	// if you are not the author of the post redirect
	if(posts.authorid !== req.user.userid)  {
		return res.redirect("/")
	}

	const deleteStatement = db.prepare("DELETE FROM posts WHERE id = ?")

	deleteStatement.run(req.params.id)

	res.redirect("/")

})

app.post("/login", (req, res) => {
	let errors = []
	if (typeof req.body.username !== "string") req.body.username = ""
	if (typeof req.body.password !== "string") req.body.password = ""
	if (!req.body.username.trim()) errors = ["Username cannot be empty"]
	if (!req.body.password) errors = ["Password cannot be empty"]
	if (errors.length) return res.render("login", { errors })

	const currentUser = db
		.prepare("SELECT * FROM users WHERE username = ?")
		.get(req.body.username)
	if (
		!currentUser ||
		!bcrypt.compareSync(req.body.password, currentUser.password)
	) {
		return res.render("login", { errors: ["Invalid username / password"] })
	}

	const token = jwt.sign(
		{
			exp: Math.floor(Date.now() / 1000) + 86400,
			userid: currentUser.id,
			username: currentUser.username,
		},
		JWT_SECRET
	)
	res.cookie("remediationWeb", token, {
		httpOnly: true,
		secure: true,
		sameSite: "strict",
		maxAge: 86400000,
	})
	res.redirect("/")
})

app.post("/register", (req, res) => {
	const errors = []
	if (typeof req.body.username !== "string") req.body.username = ""
	if (typeof req.body.password !== "string") req.body.password = ""
	req.body.username = req.body.username.trim()

	if (!req.body.username) errors.push("Username cannot be empty.")
	if (req.body.username.length < 3)
		errors.push("Username must be at least 3 characters.")
	if (req.body.username.length > 10)
		errors.push("Username cannot exceed 10 characters.")
	if (!/^[a-zA-Z0-9]+$/.test(req.body.username))
		errors.push("Username can only contain letters and numbers.")
	if (
		db.prepare("SELECT id FROM users WHERE username = ?").get(req.body.username)
	)
		errors.push("That username is already taken.")
	if (!req.body.password) errors.push("Password cannot be empty.")
	if (req.body.password.length < 9)
		errors.push("Password must be at least 8 characters.")
	if (req.body.password.length > 40)
		errors.push("Password cannot exceed 40 characters.")

	if (errors.length) return res.render("homepage", { errors })

	const hash = bcrypt.hashSync(req.body.password, bcrypt.genSaltSync(10))
	const result = db
		.prepare("INSERT INTO users (username, password) VALUES (?, ?)")
		.run(req.body.username, hash)
	const user = db
		.prepare("SELECT * FROM users WHERE ROWID = ?")
		.get(result.lastInsertRowid)

	const token = jwt.sign(
		{
			exp: Math.floor(Date.now() / 1000) + 86400,
			userid: user.id,
			username: user.username,
		},
		JWT_SECRET
	)
	res.cookie("remediationWeb", token, {
		httpOnly: true,
		secure: true,
		sameSite: "strict",
		maxAge: 86400000,
	})
	res.redirect("/")
})

app.get("/create-post", mustBeLoggedIn, (req, res) => res.render("create-post"))



app.post("/create-post", mustBeLoggedIn, (req, res) => {
	const errors = []
	if (typeof req.body.title !== "string") req.body.title = ""
	if (typeof req.body.body !== "string") req.body.body = ""
	req.body.title = sanitizeHTML(req.body.title.trim(), {
		allowedTags: [],
		allowedAttributes: {},
	})
	req.body.body = sanitizeHTML(req.body.body.trim(), {
		allowedTags: [],
		allowedAttributes: {},
	})
	if (!req.body.title) errors.push("You must provide a title")
	if (!req.body.body) errors.push("You must provide content")
	if (errors.length) return res.render("create-post", { errors })

	const result = db
		.prepare(
			"INSERT INTO posts (title, body, authorid, createdDate) VALUES (?, ?, ?, ?)"
		)
		.run(
			req.body.title,
			req.body.body,
			req.user.userid,
			new Date().toISOString()
		)
	const post = db
		.prepare("SELECT * FROM posts WHERE ROWID = ?")
		.get(result.lastInsertRowid)
	res.redirect(`/post/${post.id}`)
})

app.get("/post/:id", (req, res) => {
	const post = db
		.prepare(
			"SELECT posts.*, users.username FROM posts JOIN users ON posts.authorid = users.id WHERE posts.id = ?"
		)
		.get(req.params.id)
	if (!post) return res.redirect("/")

	const comments = getPostComments(post.id)
	res.render("single-post", { post, comments })
})

app.get("/post/:id/discussion", (req, res) => {
	res.redirect(`/post/${req.params.id}`)
})

app.post("/post/:id/comment", mustBeLoggedIn, (req, res) => {
	const post = db
		.prepare("SELECT id FROM posts WHERE id = ?")
		.get(req.params.id)
	if (!post) return res.redirect("/")

	const body = sanitizeHTML((req.body.body || "").trim(), {
		allowedTags: [],
		allowedAttributes: {},
	})
	if (!body) return res.redirect(`/post/${req.params.id}`)

	db.prepare(
		"INSERT INTO comments (postid, authorid, body, createdAt) VALUES (?, ?, ?, ?)"
	).run(post.id, req.user.userid, body, new Date().toISOString())

	res.redirect(`/post/${post.id}`)
})

// ─── CHAT ROUTES ───────────────────────────────────────────────────────────────

// List of all users to message (excluding self)
app.get("/messages", mustBeLoggedIn, (req, res) => {
	const conversations = getUserConversations(req.user.userid)
	const allUsers = db
		.prepare("SELECT id, username FROM users WHERE id != ? ORDER BY username")
		.all(req.user.userid)
	res.render("messages", {
		conversations,
		allUsers,
		activeConversation: null,
		messages: [],
	})
})

// Open a conversation with a specific user
app.get("/messages/:userId", mustBeLoggedIn, (req, res) => {
	const otherUser = db
		.prepare("SELECT id, username FROM users WHERE id = ?")
		.get(req.params.userId)
	if (!otherUser || otherUser.id === req.user.userid)
		return res.redirect("/messages")

	const conversation = getOrCreateConversation(req.user.userid, otherUser.id)
	const messages = getConversationMessages(conversation.id)
	const conversations = getUserConversations(req.user.userid)
	const allUsers = db
		.prepare("SELECT id, username FROM users WHERE id != ? ORDER BY username")
		.all(req.user.userid)

	res.render("messages", {
		conversations,
		allUsers,
		activeConversation: { ...conversation, otherUser },
		messages,
	})
})

// REST fallback: send message (used if JS is off; normally Socket.io handles it)
app.post("/messages/:conversationId/send", mustBeLoggedIn, (req, res) => {
	const conv = db
		.prepare("SELECT * FROM conversations WHERE id = ?")
		.get(req.params.conversationId)
	if (
		!conv ||
		(conv.user1id !== req.user.userid && conv.user2id !== req.user.userid)
	) {
		return res.status(403).json({ error: "Forbidden" })
	}
	const body = sanitizeHTML((req.body.body || "").trim(), {
		allowedTags: [],
		allowedAttributes: {},
	})
	if (!body) return res.status(400).json({ error: "Empty message" })

	const result = db
		.prepare(
			"INSERT INTO messages (conversationid, senderid, body, createdAt) VALUES (?, ?, ?, ?)"
		)
		.run(conv.id, req.user.userid, body, new Date().toISOString())
	const msg = db
		.prepare(
			"SELECT messages.*, users.username AS senderName FROM messages JOIN users ON messages.senderid = users.id WHERE messages.id = ?"
		)
		.get(result.lastInsertRowid)
	res.json({ ok: true, message: msg })
})

// ─── SOCKET.IO ─────────────────────────────────────────────────────────────────
// Authenticate socket connections via cookie
io.use((socket, next) => {
	try {
		const cookies = socket.handshake.headers.cookie || ""
		const match = cookies.match(/remediationWeb=([^;]+)/)
		if (!match) return next(new Error("Unauthorized"))
		socket.user = jwt.verify(
			decodeURIComponent(match[1]),
			JWT_SECRET
		)
		next()
	} catch {
		next(new Error("Unauthorized"))
	}
})

io.on("connection", (socket) => {
	// Join a conversation room
	socket.on("join-conversation", (conversationId) => {
		// Verify the user actually belongs to this conversation
		const conv = db
			.prepare("SELECT * FROM conversations WHERE id = ?")
			.get(conversationId)
		if (
			!conv ||
			(conv.user1id !== socket.user.userid &&
				conv.user2id !== socket.user.userid)
		)
			return
		socket.join(`conv-${conversationId}`)
	})

	// Send a message
	socket.on("send-message", ({ conversationId, body }) => {
		const conv = db
			.prepare("SELECT * FROM conversations WHERE id = ?")
			.get(conversationId)
		if (
			!conv ||
			(conv.user1id !== socket.user.userid &&
				conv.user2id !== socket.user.userid)
		)
			return

		const clean = sanitizeHTML((body || "").trim(), {
			allowedTags: [],
			allowedAttributes: {},
		})
		if (!clean) return

		const result = db
			.prepare(
				"INSERT INTO messages (conversationid, senderid, body, createdAt) VALUES (?, ?, ?, ?)"
			)
			.run(conv.id, socket.user.userid, clean, new Date().toISOString())

		const msg = db
			.prepare(
				"SELECT messages.*, users.username AS senderName FROM messages JOIN users ON messages.senderid = users.id WHERE messages.id = ?"
			)
			.get(result.lastInsertRowid)

		// Broadcast to both users in the room
		io.to(`conv-${conversationId}`).emit("new-message", msg)
	})

	socket.on("disconnect", () => {})
})

// ─── START ─────────>
server.listen(3000, () =>
	console.log("EcoConnect running on http://localhost:3000")
)
