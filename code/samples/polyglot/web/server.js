const express = require("express");
const { exec } = require("child_process");
const https = require("https");
const { Pool } = require("pg");

const app = express();
const db = new Pool();
const partner = new https.Agent({ rejectUnauthorized: false });

function requireUser(req, res, next) {
  if (!req.headers.authorization) return res.status(401).end();
  next();
}

app.get("/orders/search", requireUser, async (req, res) => {
  const rows = await db.query(`SELECT id, total FROM orders WHERE customer = '${req.query.customer}'`);
  res.json(rows.rows);
});

app.get("/orders/:id", requireUser, async (req, res) => {
  const rows = await db.query("SELECT id, total FROM orders WHERE id = $1", [req.params.id]);
  res.json(rows.rows[0]);
});

app.post("/reports/export", requireUser, (req, res) => {
  exec("pg_dump --table=" + req.body.table, (err, out) => res.send(out));
});

app.listen(8080);
