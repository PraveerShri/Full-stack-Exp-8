const express = require("express");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

// Secret key for signing JWTs
const SECRET_KEY = "mysecretkey123";

// ✅ Hardcoded users (simulate database)
const users = [
  { username: "admin", password: "12345", role: "Admin" },
  { username: "mod", password: "12345", role: "Moderator" },
  { username: "user", password: "12345", role: "User" },
];

// 🔹 Login Route → issues JWT with role
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  // Create JWT payload
  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    SECRET_KEY,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login successful",
    role: foundUser.role,
    token,
  });
});

// 🔸 Middleware: Verify JWT Token
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(403).json({ message: "Token required" });

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(401).json({ message: "Invalid or expired token" });
    req.user = decoded;
    next();
  });
}

// 🔸 Middleware: Role Authorization
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: `Access denied: ${req.user.role} role not allowed` });
    }
    next();
  };
}

// 🔹 Protected Routes
app.get("/admin-dashboard", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({ message: `Welcome Admin ${req.user.username}!` });
});

app.get("/moderator-tools", verifyToken, authorizeRoles("Admin", "Moderator"), (req, res) => {
  res.json({ message: `Hello ${req.user.role}, you can manage content here.` });
});

app.get("/user-profile", verifyToken, authorizeRoles("Admin", "User", "Moderator"), (req, res) => {
  res.json({ message: `Welcome ${req.user.username}, here’s your profile.` });
});

// 🔹 Public Route
app.get("/", (req, res) => {
  res.send("Welcome to the Role-Based Access Control API");
});

// Start Server
const PORT = 5000;
app.listen(PORT, () =>
  console.log(`🚀 Server running on http://localhost:${PORT}`)
);
