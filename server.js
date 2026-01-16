import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { Low } from "lowdb";
import { JSONFile } from "lowdb/node";
import { v4 as uuid } from "uuid";

const app = express();
app.use(cors());
app.use(express.json());

// DB
const adapter = new JSONFile("db.json");
const defaultData = { users: [] };
const db = new Low(adapter, defaultData);

await db.read();
db.data ||= defaultData;
await db.write();

const JWT_SECRET = "crm_super_secret_key";

// REGISTER
app.post("/register", async (req, res) => {
  const { email, password } = req.body;

  const exists = db.data.users.find(u => u.email === email);
  if (exists) {
    return res.status(400).json({ message: "User already exists" });
  }

  const hashed = await bcrypt.hash(password, 10);

  const user = {
    id: uuid(),
    email,
    password: hashed,
    trialEndsAt: Date.now() + 14 * 24 * 60 * 60 * 1000,
    isPaid: false
  };

  db.data.users.push(user);
  await db.write();

  res.json({ message: "Registered successfully" });
});

// LOGIN
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = db.data.users.find(u => u.email === email);
  if (!user) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "1d" });
  res.json({ token });
});

// STATUS
app.get("/status", (req, res) => {
  const token = req.headers.authorization;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = db.data.users.find(u => u.id === decoded.id);

    const trialLeft = user.trialEndsAt - Date.now();

    res.json({
      isPaid: user.isPaid,
      trialExpired: trialLeft <= 0,
      trialDaysLeft: Math.max(
        0,
        Math.ceil(trialLeft / (1000 * 60 * 60 * 24))
      )
    });
  } catch {
    res.status(401).json({ message: "Unauthorized" });
  }
});

// PAYMENT (SIMULATION)
app.post("/pay", async (req, res) => {
  const token = req.headers.authorization;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = db.data.users.find(u => u.id === decoded.id);

    user.isPaid = true;
    await db.write();

    res.json({ message: "Payment successful" });
  } catch {
    res.status(401).json({ message: "Unauthorized" });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log("Server running on port " + PORT);
});
