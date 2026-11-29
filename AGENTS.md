# AGENTS.md

Single-binary C project: `amtterm`, an Intel AMT serial-over-lan (SOL) client with TLS support.
Fork of Gerd Hoffmann's amtterm plus SSL work by Andreas Steinmetz and Jerold Abramson (see CONTRIBUTING.md). GPL v2+ — full text in `LICENSE`; every source file carries a GPL header with `SPDX-License-Identifier: GPL-2.0-or-later` (vendored kernel `list.h` is `GPL-2.0-only`).

## Build / verify

- `make` (GNU make only; the filename `GNUmakefile` is literal). No tests, no lint, no CI — verification means compiling.
- Requires `pkg-config` + OpenSSL dev files. On macOS these come from Homebrew/MacPorts; check `pkg-config --modversion openssl`.
- `Make.config` (committed) caches config results; `HAVE_OPENSSL := no` there forces a no-TLS build. `make config` regenerates it only if it's missing/older than GNUmakefile; `make distclean` deletes it.
- `make verbose=yes` prints full compiler command lines instead of short `CC`/`LD` messages.
- Version string comes from the `VERSION` file via `-DVERSION`; bump version by editing `VERSION` only.

## Architecture

- `amtterm.c` — main(), option parsing, tty raw mode, stdin/SOL select loop. Wires a `struct redir` (defined in `redir.h`) with `cb_recv`/`cb_state` callbacks.
- `redir.c` — the AMT redirection protocol state machine (`enum redir_state` in redir.h); owns socket, auth, SOL framing, and TLS hookup via `sslinit`/`sslread`/`sslwrite` in `ssl.c`.
- `auth.c` — HTTP digest auth with its own embedded MD5 implementation; independent of OpenSSL.
- `tcp.c` — plain socket connect. Default ports: 16994 plain, 16995 TLS (set in `redir_connect()`).
- TLS code is compiled only under `-DUSE_OPENSSL` (set from `HAVE_OPENSSL`). GnuTLS support was removed; the only other ssl.c variant is the plain-socket `#else` fallback used for no-TLS builds.

## Gotchas (look like bugs, are intentional)

- `-A` sets `r.cacert = "ABC"` in `main()` (amtterm.c) — a magic sentinel meaning "use the system trust store", checked via `strncmp(cacert,"ABC",3)` in `sslinit()` (ssl.c). Do not "fix" it.
- `verify_callback` in ssl.c deliberately accepts expired certs, and accepts untrusted certs when `-N` is used (`ssl_untrusted`). Legacy unsafe renegotiation is enabled via `SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION`. These are deliberate features for AMT appliances.
- `amtterm.spec` is stale upstream packaging (references amttool/gamt/gtk/vte which don't exist in this repo). Not used here.
- `mk/*.mk` and `INSTALL` are vendored from Gerd Hoffmann's gnu-makefiles (mode 444, refreshed by maintainer-only `make sync`). Treat as read-only; put build logic in `GNUmakefile`'s `make-config` block instead.
- `amtsol.sh` is a usage example with its actual commands commented out; uncomment to use.

## Conventions

- CLI options are defined in three places that must stay in sync: `getopt` string + `usage()` in amtterm.c (including the copyright block `usage()` prints), and `amtterm.man`. Man pages install from `amtterm.man`/`amt-howto.man` (note the `.man`, not `.1`, filenames).
- Every function has a Doxygen-style `/** ... */` block (`@param`/`@return`) above its definition; new functions need one too. Keep new-file headers matching the existing GPL/SPDX header style.
- Sources are LF-only; `.gitattributes` pins `eol=lf` (the maintainer's global `core.autocrlf=yes` would otherwise re-introduce CRLF on checkout). Never commit CRLF.

## Session Details
```
opencode
                                   ▄
  █▀▀█ █▀▀█ █▀▀█ █▀▀▄ █▀▀▀ █▀▀█ █▀▀█ █▀▀█
  █  █ █  █ █▀▀▀ █  █ █    █  █ █  █ █▀▀▀
  ▀▀▀▀ █▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀

  Session   AGENTS.md repository guidance update
  Continue  opencode -s ses_de511d502ffeaSzfM2gsBPM0iJ
```
