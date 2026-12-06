# Vulnerable shop

A two-minute demo: one remote handler that trusts the client, and one that does not.

```sh
plut examples/vulnerable-shop
```

Expected output:

```
warning[GB101] src/ServerScriptService/Shop.server.luau:12:2
  the client value 'price' reaches the write at .Value
  help: A client can send any value here. Decide the amount, the price or the result on the server, and use the value only as a request.
```

The safe handler next to it is quiet: it looks the price up on the server and checks the
balance before writing.

The project has a `default.project.json`, so the run contexts come from the Rojo tree.
Plut regenerates the sourcemap with `rojo sourcemap` when Rojo is installed and reads the
project file directly when it is not. In the second case it prints a fallback message and
the scan still works.
