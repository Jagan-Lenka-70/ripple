# polyglot (synthetic sample)

A small order service in several languages. It is here to show Ripple's rules for JavaScript, TypeScript, Java,
Go and C#. The weaknesses are deliberate. Nothing in it is real.

| File | Weakness |
|---|---|
| `web/server.js` | SQL built with a template literal from a request value; shell command built from a request value; TLS check off |
| `web/admin.js` | one route without the guard its three sibling routes have |
| `src/main/java/bank/orders/OrderDao.java` | SQL built by concatenation (reached from `GET /api/orders/search`); MD5 digest; native deserialisation |
| `src/main/java/bank/orders/OrderController.java` | one mapping without the `@PreAuthorize` its siblings have |
| `svc/ledger.go` | SQL built with `Sprintf`; MD5 digest; TLS check off |
| `Api/ReportsController.cs` | SQL built with an interpolated string; `BinaryFormatter` |
| `src/main/java/bank/orders/SafeOrderDao.java`, and the `Safe` functions in the Go and C# files | none: bound parameters. Ripple reports nothing there |
