nao quero mais a 13.60 inferior
# Relapse

This repository contains a PS5 WebKit/userland research chain and a kernel
exploit prototype for firmware **14.22**.

## Current status

No firmware is currently considered production-supported. The 14.22 package in
[`offsets/1422.js`](offsets/1422.js) is research-only because its required kernel
offsets are incomplete. The launcher intentionally refuses to run it until those
offsets are supplied and verified.

The repository also includes standalone probes under [`probes/`](probes/) and a
payload menu for an already-jailbroken console. The payload menu is served by
the host-side handlers in [`api/`](api/) because a browser cannot open the
console's raw TCP port directly.

## Running the host

```sh
node api/serve.js
```

Open `http://<host>:8080/` from the PS5. The server forwards payload files to
`127.0.0.1:9021` on the requesting console.

## Adding a supported firmware

1. Add a complete offset package at `offsets/<version>.js`.
2. Verify every key required by `exploit.js`.
3. Add the exact firmware version to `SUPPORTED` in `firmware.js`.
4. Remove it from `RESEARCH` when it is no longer research-only.
