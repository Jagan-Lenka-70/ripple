const express = require("express");
const { requireUser } = require("./session");

const router = express.Router();

router.get("/admin/users", requireUser, (req, res) => {
  res.json([]);
});

router.post("/admin/users", requireUser, (req, res) => {
  res.status(201).end();
});

router.delete("/admin/users/:id", requireUser, (req, res) => {
  res.status(204).end();
});

router.get("/admin/export", (req, res) => {
  res.json({ rows: [] });
});

module.exports = router;
