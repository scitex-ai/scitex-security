"""Small SMTP and IMAP servers for the mail-channel tests.

They speak just enough of the real protocols, over real sockets on
127.0.0.1, for the standard library's ``smtplib`` and ``imaplib`` to talk
to them unmodified: the channel under test runs its production code path.
They are stand-ins for a mail provider, not for anything in the package.

Everything a test needs to look at afterwards is on :class:`Post`:
``sent`` (messages accepted by SMTP), ``inbox`` (messages IMAP serves; the
UID is the position, starting at 1) and ``imap_commands`` (every command
the client issued, to check that the mailbox was only read).
"""

from __future__ import annotations

import base64
import shlex
import socketserver
import threading

USER = "keeper@example.invalid"
PASSWORD = "dummy-mailbox-password"
UIDVALIDITY = 7


class Post:
    def __init__(self):
        self.sent: list = []
        self.inbox: list = []
        self.imap_commands: list = []
        self.refuse_recipient = False
        self._servers: list = []

    def _start(self, handler) -> int:
        post = self

        class Handler(handler):
            box = post

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self._servers.append(server)
        return server.server_address[1]

    def start(self) -> "tuple[int, int]":
        """Start both servers; return (smtp port, imap port)."""
        return self._start(_Smtp), self._start(_Imap)

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()


class _Smtp(socketserver.StreamRequestHandler):
    def say(self, line: str) -> None:
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self) -> None:
        self.say("220 test ESMTP")
        authed = False
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            line = raw.decode(errors="replace").strip()
            verb = line.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                self.wfile.write(b"250-test\r\n250 AUTH PLAIN\r\n")
            elif verb == "AUTH":
                blob = base64.b64decode(line.split(" ", 2)[2]).split(b"\0")
                authed = blob[-2:] == [USER.encode(), PASSWORD.encode()]
                self.say("235 ok" if authed else "535 authentication failed")
            elif verb == "MAIL":
                self.say("250 ok" if authed else "530 authenticate first")
            elif verb == "RCPT":
                self.say("550 no such user" if self.box.refuse_recipient else "250 ok")
            elif verb == "DATA":
                self.say("354 go on")
                lines = []
                while True:
                    row = self.rfile.readline()
                    if row in (b".\r\n", b""):
                        break
                    lines.append(row[1:] if row.startswith(b"..") else row)
                self.box.sent.append(b"".join(lines))
                self.say("250 accepted")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class _Imap(socketserver.StreamRequestHandler):
    def say(self, line: str) -> None:
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self) -> None:
        self.say("* OK test IMAP4rev1 ready")
        authed = False
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            tag, _, rest = raw.decode(errors="replace").strip().partition(" ")
            words = rest.split(" ")
            verb = words[0].upper()
            if verb == "UID" and len(words) > 1:
                verb = "UID " + words[1].upper()
            self.box.imap_commands.append(verb)
            if verb == "CAPABILITY":
                self.say("* CAPABILITY IMAP4rev1")
                self.say(f"{tag} OK done")
            elif verb == "LOGIN":
                given = shlex.split(rest)[1:3]
                authed = given == [USER, PASSWORD]
                self.say(f"{tag} OK in" if authed else f"{tag} NO bad credentials")
            elif verb == "LOGOUT":
                self.say("* BYE")
                self.say(f"{tag} OK out")
                return
            elif not authed:
                self.say(f"{tag} NO log in first")
            elif verb in ("EXAMINE", "SELECT"):
                self.say(f"* {len(self.box.inbox)} EXISTS")
                self.say(f"* OK [UIDVALIDITY {UIDVALIDITY}] stable")
                self.say(f"{tag} OK [READ-ONLY] done")
            elif verb == "UID SEARCH":
                # Only what the channel uses: HEADER <name> "<value>".
                found = []
                if len(words) >= 5 and words[2].upper() == "HEADER":
                    name = words[3].lower().encode() + b":"
                    value = shlex.split(rest)[4].encode()
                    for i, raw in enumerate(self.box.inbox):
                        head = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
                        unfolded = head.replace(b"\r\n ", b" ").replace(b"\n ", b" ")
                        for line in unfolded.splitlines():
                            if line.lower().startswith(name) and value in line:
                                found.append(str(i + 1))
                                break
                self.say(("* SEARCH " + " ".join(found)).rstrip())
                self.say(f"{tag} OK done")
            elif verb == "UID FETCH":
                uid = int(words[2])
                body = self.box.inbox[uid - 1]
                if "RFC822.SIZE" in rest:
                    self.say(f"* {uid} FETCH (UID {uid} RFC822.SIZE {len(body)})")
                else:
                    head = f"* {uid} FETCH (UID {uid} BODY[] {{{len(body)}}}\r\n"
                    self.wfile.write(head.encode() + body + b")\r\n")
                self.say(f"{tag} OK done")
            else:
                self.say(f"{tag} BAD not offered by this test server")
