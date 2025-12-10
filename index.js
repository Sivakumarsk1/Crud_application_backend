require("dotenv").config();
const db = require("./db");
const bcrypt = require("bcrypt");
const User = require("./models/user.model");
const Note = require("./models/note.model");

const express = require("express");
const cors = require("cors");

const app = express();
const jwt = require("jsonwebtoken");
const { authenticateToken } = require("./utilities");
app.use(express.json());

app.use(
    cors({
        origin: "*",
    })
);

app.get("/", (req, res) => {
    res.json({ data: "hello" });
});

app.post("/create-account", async (req, res) => {
    const { fullName, email, password } = req.body;

    if (!fullName || !email || !password)
        return res
            .status(400)
            .json({ error: true, message: "All fields required" });

    // Check if user exists
    db.query(
        "SELECT * FROM users WHERE email = ?",
        [email],
        async (err, result) => {
            if (err) return res.status(500).json({ error: true, message: err });

            if (result.length > 0)
                return res.json({
                    error: true,
                    message: "User already exists",
                });

            // Hash password
            const hashedPassword = await bcrypt.hash(password, 10);

            db.query(
                "INSERT INTO users (fullName,email,password) VALUES (?,?,?)",
                [fullName, email, hashedPassword],
                (err, result) => {
                    if (err)
                        return res
                            .status(500)
                            .json({ error: true, message: err });

                    const user = { id: result.insertId, fullName, email };
                    const accessToken = jwt.sign(
                        { user },
                        process.env.ACCESS_TOKEN_SECRET,
                        { expiresIn: "36000m" }
                    );

                    return res.json({
                        error: false,
                        user,
                        accessToken,
                        message: "Registration successful",
                    });
                }
            );
        }
    );
});

//Login account
app.post("/login", (req, res) => {
    const { email, password } = req.body;

    db.query(
        "SELECT * FROM users WHERE email = ?",
        [email],
        async (err, result) => {
            if (err) return res.status(500).json({ error: true, message: err });

            if (result.length === 0)
                return res.json({
                    error: true,
                    message: "Invalid credentials",
                });

            const user = result[0];

            // Compare password
            const isMatch = await bcrypt.compare(password, user.password);

            if (!isMatch)
                return res.json({
                    error: true,
                    message: "Invalid credentials",
                });

            const accessToken = jwt.sign(
                { user },
                process.env.ACCESS_TOKEN_SECRET,
                { expiresIn: "36000m" }
            );

            res.json({
                error: false,
                user,
                accessToken,
                message: "Login successful",
            });
        }
    );
});

// Get user - MySQL version
app.get("/get-user", authenticateToken, (req, res) => {
    const { user } = req.user;

    const sql = "SELECT id, fullName, email, createdOn FROM users WHERE id = ?";
    db.query(sql, [user.id], (err, results) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal server error" });
        }

        if (results.length === 0) {
            return res.sendStatus(401); // User not found
        }

        return res.json({
            user: results[0],
            message: "",
        });
    });
});

// Add Note
app.post("/add-note", authenticateToken, (req, res) => {
    const { title, content, tags } = req.body;
    const { user } = req.user;

    if (!title || !content) {
        return res
            .status(400)
            .json({ error: true, message: "Title is required" });
    }

    // Convert tags array to comma-separated string for MySQL
    const tagsString = Array.isArray(tags) ? tags.join(",") : "";

    const query =
        "INSERT INTO notes (userId, title, content, tags) VALUES (?, ?, ?, ?)";
    db.query(query, [user.id, title, content, tagsString], (err, result) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal Server Error" });
        }

        const note = {
            id: result.insertId,
            userId: user.id,
            title,
            content,
            tags: tagsString,
        };

        return res.json({
            error: false,
            message: "Note added successfully",
            note,
        });
    });
});

// Edit Note
// Update Note
app.put("/edit-note/:noteId", authenticateToken, (req, res) => {
    const noteId = req.params.noteId;
    const { title, content, tags, isPinned } = req.body;
    const { user } = req.user;

    if (!title && !content && !tags && isPinned === undefined) {
        return res
            .status(400)
            .json({ error: true, message: "No data to update" });
    }

    // Convert tags array to CSV string
    const tagsString = tags ? tags.join(",") : undefined;

    let updates = [];
    let values = [];

    if (title) {
        updates.push("title = ?");
        values.push(title);
    }
    if (content) {
        updates.push("content = ?");
        values.push(content);
    }
    if (tagsString) {
        updates.push("tags = ?");
        values.push(tagsString);
    }
    if (isPinned !== undefined) {
        updates.push("isPinned = ?");
        values.push(isPinned);
    }

    // Add WHERE parameters
    values.push(noteId, user.id);

    // SQL Query
    const query = `UPDATE notes SET ${updates.join(
        ", "
    )} WHERE id = ? AND userId = ?`;

    db.query(query, values, (err, result) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal Server Error" });
        }

        if (result.affectedRows === 0) {
            return res
                .status(404)
                .json({ error: true, message: "Note not found" });
        }

        return res.json({ error: false, message: "Note updated successfully" });
    });
});

// Get all notes
app.get("/get-all-notes/", authenticateToken, (req, res) => {
    const { user } = req.user;

    const query = "SELECT * FROM notes WHERE userId = ? ORDER BY isPinned DESC";

    db.query(query, [user.id], (err, notes) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal Server Error" });
        }

        return res.json({
            error: false,
            notes,
            message: "All notes retrieved successfully",
        });
    });
});

// Delete note - MySQL version
app.delete("/delete-note/:noteId", authenticateToken, (req, res) => {
    const noteId = req.params.noteId;
    const { user } = req.user;

    const query = "DELETE FROM notes WHERE id = ? AND userId = ?";

    db.query(query, [noteId, user.id], (err, result) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal Server Error" });
        }

        if (result.affectedRows === 0) {
            return res
                .status(404)
                .json({ error: true, message: "Note not found" });
        }

        return res.json({ error: false, message: "Note deleted successfully" });
    });
});

// Update note pinned
app.put("/edit-note/:noteId", authenticateToken, (req, res) => {
    const noteId = req.params.noteId;
    const { title, content, tags, isPinned } = req.body;
    const { user } = req.user;

    if (!title && !content && !tags && isPinned === undefined) {
        return res
            .status(400)
            .json({ error: true, message: "No data to update" });
    }

    // Tags CSV string
    const tagsString = tags ? tags.join(",") : undefined;

    let updates = [];
    let values = [];

    if (title) {
        updates.push("title = ?");
        values.push(title);
    }
    if (content) {
        updates.push("content = ?");
        values.push(content);
    }
    if (tagsString) {
        updates.push("tags = ?");
        values.push(tagsString);
    }
    if (isPinned !== undefined) {
        updates.push("isPinned = ?");
        values.push(isPinned);
    }

    values.push(noteId, user.id); // WHERE conditions

    const query = `UPDATE notes SET ${updates.join(
        ", "
    )} WHERE id = ? AND userId = ?`;

    db.query(query, values, (err, result) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal Server Error" });
        }

        if (result.affectedRows === 0) {
            return res
                .status(404)
                .json({ error: true, message: "Note not found" });
        }

        return res.json({ error: false, message: "Note updated successfully" });
    });
});

app.get("/search-notes", authenticateToken, (req, res) => {
    const { user } = req.user;
    const { query } = req.query;

    if (!query) {
        return res
            .status(400)
            .json({ error: true, message: "Search query is required" });
    }

    // Prepare LIKE search for SQL
    const searchTerm = `%${query}%`;
    const sql = `
        SELECT * FROM notes
        WHERE userId = ? AND (
            title LIKE ? OR
            content LIKE ? OR
            tags LIKE ?
        )
        ORDER BY isPinned DESC
    `;
    const values = [user.id, searchTerm, searchTerm, searchTerm];

    db.query(sql, values, (err, results) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: true, message: "Internal server error" });
        }

        return res.json({
            error: false,
            notes: results,
            message: "Notes matching the search query retrieved successfully",
        });
    });
});

//View note
app.get("/get-note/:id", authenticateToken, (req, res) => {
    const { id } = req.params;
    const { user } = req.user;

    const sql = "SELECT * FROM notes WHERE id = ? AND userId = ?";
    const values = [id, user.id];

    db.query(sql, values, (err, results) => {
        if (err) {
            console.error(err);
            return res
                .status(500)
                .json({ error: "An error occurred while fetching the note." });
        }

        if (results.length === 0) {
            return res.status(404).json({ error: "Note not found" });
        }

        return res.json({ note: results[0] });
    });
});

app.listen(8000);

module.exports = app;
