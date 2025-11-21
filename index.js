// server/index.js
const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3");
const { open } = require("sqlite");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

app.use(cors());
app.use(express.json());

let db;
const SECRET = "truck_secret_key_v2"; // change to secure secret in production

// Initialize DB and seed
(async () => {
  db = await open({ filename: "./allocation.db", driver: sqlite3.Database });

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password TEXT,
      role TEXT
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS yards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      yard_name TEXT,
      space_number INTEGER,
      occupied INTEGER
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS tankfarms (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE,
      occupied INTEGER,
      assigned_truck_id INTEGER
    );
  `);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS trucks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      plate TEXT,
      driver TEXT,
      yard_name TEXT,
      space_number INTEGER,
      status TEXT,
      bay_name TEXT,
      created_at TEXT
    );
  `);

  // seed yards (150 per yard: Yard A & Yard B)
  const yardCount = await db.get("SELECT COUNT(*) AS count FROM yards");
  if (yardCount.count === 0) {
    const yards = ["Yard A", "Yard B"];
    for (const yard of yards) {
      for (let i = 1; i <= 150; i++) {
        await db.run(
          "INSERT INTO yards (yard_name, space_number, occupied) VALUES (?, ?, 0)",
          [yard, i]
        );
      }
    }
    console.log("✅ seeded yards (150 each)");
  }

  // seed tankfarms (T1 - T6)
  const tfCount = await db.get("SELECT COUNT(*) AS count FROM tankfarms");
  if (tfCount.count === 0) {
    const tanks = ["T1","T2","T3","T4","T5","T6"];
    for (const t of tanks) {
      await db.run("INSERT INTO tankfarms (name, occupied, assigned_truck_id) VALUES (?, 0, NULL)", [t]);
    }
    console.log("✅ seeded tankfarms");
  }

  // seed default master if no users
  const userCount = await db.get("SELECT COUNT(*) AS count FROM users");
  if (userCount.count === 0) {
    const hash = await bcrypt.hash("master123", 10);
    await db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", ["master", hash, "master"]);
    console.log("✅ seeded default master: username 'master' password 'master123'");
  }

  console.log("✅ Database initialized");
})();

// Middleware: verify token
function verifyToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: "No token provided" });
  const token = auth.split(" ")[1];
  jwt.verify(token, SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ error: "Invalid token" });
    req.user = decoded;
    next();
  });
}
function authorizeRoles(...allowed) {
  return (req, res, next) => {
    if (!req.user || !allowed.includes(req.user.role)) return res.status(403).json({ error: "Forbidden" });
    next();
  };
}

// ---------------- AUTH ----------------
app.post("/api/auth/register", async (req, res) => {
  try {
    const { username, password, role } = req.body;
    if (!username || !password || !role) return res.status(400).json({ error: "username,password,role required" });
    const hash = await bcrypt.hash(password, 10);
    await db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", [username, hash, role]);
    res.json({ message: "User registered" });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: "Username exists or bad request" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await db.get("SELECT * FROM users WHERE username = ?", [username]);
    if (!user) return res.status(400).json({ error: "Invalid credentials" });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: "Invalid credentials" });
    const token = jwt.sign({ id: user.id, role: user.role, username: user.username }, SECRET, { expiresIn: "6h" });
    res.json({ token, role: user.role, username: user.username });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------------- DATA ----------------
app.get("/api/data", verifyToken, async (req, res) => {
  try {
    const yards = await db.all("SELECT * FROM yards ORDER BY yard_name, space_number");
    const tankfarms = await db.all("SELECT * FROM tankfarms ORDER BY name");
    const trucks = await db.all("SELECT * FROM trucks ORDER BY created_at DESC");
    res.json({ yards, tankfarms, trucks });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------------- Yard workflows ----------------
// Assign space -> creates truck (ASSIGNED) and marks yard occupied (user & master)
app.post("/api/truck/assign", verifyToken, authorizeRoles("user", "master"), async (req, res) => {
  try {
    const { plate, driver, yard_name, space_number } = req.body;
    if (!plate || !yard_name || !space_number) return res.status(400).json({ error: "Missing fields" });

    const space = await db.get("SELECT occupied FROM yards WHERE yard_name=? AND space_number=?", [yard_name, space_number]);
    if (!space) return res.status(400).json({ error: "Space not found" });
    if (space.occupied) return res.status(400).json({ error: "Space already occupied" });

    await db.run("UPDATE yards SET occupied=1 WHERE yard_name=? AND space_number=?", [yard_name, space_number]);

    const now = new Date().toISOString();
    const info = await db.run(
      "INSERT INTO trucks (plate, driver, yard_name, space_number, status, created_at) VALUES (?, ?, ?, ?, 'ASSIGNED', ?)",
      [plate, driver || "", yard_name, space_number, now]
    );

    io.emit("yardUpdated", { yard_name, space_number, newStatus: 1 });
    io.emit("truckUpdated", { id: info.lastID, action: "ASSIGNED" });

    res.json({ success: true, id: info.lastID });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Approve truck (user & master)
app.post("/api/truck/approve", verifyToken, authorizeRoles("user", "master"), async (req, res) => {
  try {
    const { truck_id } = req.body;
    const truck = await db.get("SELECT * FROM trucks WHERE id=?", [truck_id]);
    if (!truck) return res.status(404).json({ error: "Truck not found" });
    if (truck.status !== "ASSIGNED") return res.status(400).json({ error: "Truck not in ASSIGNED state" });

    await db.run("UPDATE trucks SET status='APPROVED' WHERE id=?", [truck_id]);
    io.emit("truckUpdated", { id: truck_id, action: "APPROVED" });
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Dispatch to tankfarm (user & master): checks tankfarm free, set occupied, free yard
app.post("/api/truck/dispatch", verifyToken, authorizeRoles("user", "master"), async (req, res) => {
  try {
    const { truck_id, bay_name } = req.body;
    if (!truck_id || !bay_name) return res.status(400).json({ error: "Missing fields" });

    const truck = await db.get("SELECT * FROM trucks WHERE id=?", [truck_id]);
    if (!truck) return res.status(404).json({ error: "Truck not found" });
    if (truck.status !== "APPROVED") return res.status(400).json({ error: "Truck not approved" });

    const bay = await db.get("SELECT occupied FROM tankfarms WHERE name=?", [bay_name]);
    if (!bay) return res.status(400).json({ error: "Tankfarm not found" });
    if (bay.occupied) return res.status(400).json({ error: "Tankfarm is occupied" });

    // Mark tankfarm occupied
    await db.run("UPDATE tankfarms SET occupied=1, assigned_truck_id=? WHERE name=?", [truck_id, bay_name]);

    // Update truck status and bay
    await db.run("UPDATE trucks SET status='DISPATCHED', bay_name=? WHERE id=?", [bay_name, truck_id]);

    // Free yard space
    await db.run("UPDATE yards SET occupied=0 WHERE yard_name=? AND space_number=?", [truck.yard_name, truck.space_number]);

    io.emit("bayUpdated", { bay_name, newStatus: 1 });
    io.emit("yardUpdated", { yard_name: truck.yard_name, space_number: truck.space_number, newStatus: 0 });
    io.emit("truckUpdated", { id: truck_id, action: "DISPATCHED", bay_name });

    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------------- Tankfarm assign endpoint (user & master) ----------------
// Assign a truck directly to a tankfarm (creates DISPATCHED truck and marks tank occupied)
app.post("/api/tankfarm/assign", verifyToken, authorizeRoles("user", "master"), async (req, res) => {
  try {
    const { plate, driver, bay_name } = req.body;
    if (!plate || !bay_name) return res.status(400).json({ error: "Missing fields" });

    const bay = await db.get("SELECT occupied FROM tankfarms WHERE name=?", [bay_name]);
    if (!bay) return res.status(400).json({ error: "Tankfarm not found" });
    if (bay.occupied) return res.status(400).json({ error: "Tankfarm occupied" });

    const now = new Date().toISOString();
    const info = await db.run(
      "INSERT INTO trucks (plate, driver, yard_name, space_number, status, bay_name, created_at) VALUES (?, ?, NULL, NULL, 'DISPATCHED', ?, ?)",
      [plate, driver || "", bay_name, now]
    );

    // mark tankfarm occupied and assign truck id
    await db.run("UPDATE tankfarms SET occupied=1, assigned_truck_id=? WHERE name=?", [info.lastID, bay_name]);

    io.emit("bayUpdated", { bay_name, newStatus: 1 });
    io.emit("truckUpdated", { id: info.lastID, action: "DISPATCHED", bay_name });

    res.json({ success: true, truckId: info.lastID });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Toggle (free) tankfarm (user & master) — free only
app.post("/api/tankfarm/toggle", verifyToken, authorizeRoles("user", "master"), async (req, res) => {
  try {
    const { bay_name } = req.body;
    const current = await db.get("SELECT occupied, assigned_truck_id FROM tankfarms WHERE name=?", [bay_name]);
    if (!current) return res.status(400).json({ error: "Tankfarm not found" });
    if (current.occupied) {
      await db.run("UPDATE tankfarms SET occupied=0, assigned_truck_id=NULL WHERE name=?", [bay_name]);
      io.emit("bayUpdated", { bay_name, newStatus: 0 });
      res.json({ success: true, newStatus: 0 });
    } else {
      return res.status(400).json({ error: "Use assign endpoint to assign a truck to tankfarm" });
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------------- Admin endpoints ----------------
// Admin creates user (give password) — admin can create user or master
app.post("/api/admin/create-user", verifyToken, authorizeRoles("admin"), async (req, res) => {
  try {
    const { username, password, role } = req.body;
    if (!username || !password || !role) return res.status(400).json({ error: "Missing fields" });
    if (!["user","master"].includes(role)) return res.status(400).json({ error: "Role must be user or master" });

    const hashed = await bcrypt.hash(password, 10);
    await db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", [username, hashed, role]);
    res.json({ success: true, message: "User created" });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: "Could not create user (maybe username exists)" });
  }
});

// Admin resets system
app.post("/api/admin/reset", verifyToken, authorizeRoles("admin"), async (req, res) => {
  try {
    await db.run("UPDATE yards SET occupied=0");
    await db.run("UPDATE tankfarms SET occupied=0, assigned_truck_id=NULL");
    await db.run("DELETE FROM trucks");
    io.emit("systemReset", {});
    io.emit("yardUpdatedBulk");
    io.emit("bayUpdatedBulk");
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Start server
const PORT = 4000;
server.listen(PORT, () => console.log(`🚀 Server running at http://localhost:${PORT}`));
