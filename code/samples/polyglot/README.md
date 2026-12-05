# polyglot (synthetic sample)

A small order service with a Node front end and a Java data layer. It is here to show Ripple's statement
rules for JavaScript, TypeScript and Java. The weaknesses are deliberate. Nothing in it is real.

| File | Weakness |
|---|---|
| `web/server.js` | SQL built with a template literal; shell command built from a request value; TLS check off |
| `src/main/java/bank/orders/OrderDao.java` | SQL built by concatenation; MD5 digest; native deserialisation |
| `src/main/java/bank/orders/SafeOrderDao.java` | none: bound parameters. Ripple reports nothing here |
