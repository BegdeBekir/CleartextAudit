"""CleartextAudit — services that accept credentials without encryption: Telnet, the BSD r-services (rexec / rlogin /
rsh), FTP without TLS or with TLS optional, POP3 / IMAP / SMTP that allow logins before STARTTLS (or have no
STARTTLS at all), HTTP Basic authentication and password forms on plain HTTP, and plain LDAP that permits simple binds
without TLS. Every check stops at the point where the server shows it would take a password — no credential is sent."""
from __future__ import annotations

import argparse
import functools
import re
import socket
import struct

from . import __version__
from . import _core as core

DEFAULT_PORTS = [21, 23, 25, 110, 143, 512, 513, 514, 587, 80, 8080, 8000, 8008, 8081, 8888, 389, 2323, 6379, 1883]
PORT_PROTO = {21: "ftp", 23: "telnet", 2323: "telnet", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 512: "rexec", 513: "rlogin",
              514: "rsh", 389: "ldap", 6379: "redis", 1883: "mqtt"}
SERVICE_PROTO = {"ftp": "ftp", "telnet": "telnet", "smtp": "smtp", "submission": "smtp", "pop3": "pop3", "imap": "imap", "exec": "rexec",
                 "rexec": "rexec", "login": "rlogin", "rlogin": "rlogin", "shell": "rsh", "rsh": "rsh", "http": "http", "http-alt": "http",
                 "http-proxy": "http", "ldap": "ldap", "redis": "redis", "mqtt": "mqtt"}
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
LOGIN_PROMPT = re.compile(rb"(login|username|user name|user)\s*:\s*$|password\s*:\s*$", re.I)
SHELL_PROMPT = re.compile(rb"(^|\n)[^\n]{0,60}[#>$%]\s*$")
PASSWORD_INPUT = re.compile(rb"<input[^>]+type\s*=\s*[\"']?password", re.I)


def proto_for(target, args) -> str:
    if args.protocol:
        return args.protocol
    sv = (target.service or "").lower()
    if sv in SERVICE_PROTO:
        return SERVICE_PROTO[sv]
    return PORT_PROTO.get(target.port, "http")


CONNECT_TIMEOUT = [1.5]  # set from --connect-timeout


class Conn:
    def __init__(self, host, port, timeout):
        self.s = socket.create_connection((host, port), timeout=min(timeout, CONNECT_TIMEOUT[0]))
        self.s.settimeout(timeout)
        self.buf = b""

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def send(self, b: bytes):
        self.s.sendall(b)

    def line(self, limit=8192) -> bytes:
        while b"\n" not in self.buf and len(self.buf) < limit:
            c = self.s.recv(4096)
            if not c:
                break
            self.buf += c
        if b"\n" in self.buf:
            out, self.buf = self.buf.split(b"\n", 1)
            return out + b"\n"
        out, self.buf = self.buf, b""
        return out

    def reply(self) -> bytes:
        """A multi-line reply in the SMTP / FTP style (NNN- ... NNN )."""
        out = b""
        while True:
            ln = self.line()
            out += ln
            if not ln or (len(ln) >= 4 and ln[:3].isdigit() and ln[3:4] == b" ") or (len(ln) < 4):
                return out


# --- per protocol -------------------------------------------------------------------------------------------------------

def telnet(host, port, timeout):
    """Refuses every option, collects text until a prompt shows up."""
    c = Conn(host, port, timeout)
    text, opts = b"", []
    try:
        c.s.settimeout(min(timeout, 2.0))
        for _ in range(30):
            try:
                data = c.s.recv(4096)
            except socket.timeout:
                if text.strip():
                    break
                c.send(b"\r\n")  # some devices only print a prompt after a key press
                continue
            if not data:
                break
            i, reply = 0, b""
            while i < len(data):
                b = data[i]
                if b == IAC and i + 1 < len(data):
                    cmd = data[i + 1]
                    if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                        opt = data[i + 2]
                        opts.append(opt)
                        if cmd == DO:
                            reply += bytes([IAC, WONT, opt])
                        elif cmd == WILL:
                            reply += bytes([IAC, DO if opt in (1, 3) else DONT, opt])  # accept echo / suppress-go-ahead
                        i += 3
                        continue
                    if cmd == SB:
                        end = data.find(bytes([IAC, SE]), i)
                        i = end + 2 if end >= 0 else len(data)
                        continue
                    i += 2
                    continue
                text += bytes([b])
                i += 1
            if reply:
                c.send(reply)
            stripped = text.rstrip(b"\x00").rstrip()
            if LOGIN_PROMPT.search(stripped):
                break
    finally:
        c.close()
    clean = text.replace(b"\r", b"").replace(b"\x00", b"")
    st = clean.rstrip()
    kind = "login" if LOGIN_PROMPT.search(st) else ("shell" if SHELL_PROMPT.search(st) else ("text" if st else "silent"))
    return {"text": clean.decode("latin-1")[-400:], "prompt": kind, "options": sorted(set(opts))}


def ftp(host, port, timeout):
    c = Conn(host, port, timeout)
    try:
        banner = c.reply()
        if not banner.startswith(b"220"):
            return None
        c.send(b"FEAT\r\n")
        feat = c.reply()
        tls = b"AUTH TLS" in feat.upper() or b"AUTH SSL" in feat.upper()
        if not tls:
            c.send(b"AUTH TLS\r\n")
            r = c.reply()
            tls = r.startswith(b"234")
            if tls:
                return {"banner": banner.decode("latin-1").strip(), "tls": True, "cleartext_user": None, "feat": feat.decode("latin-1")}
        c.send(b"USER anonymous\r\n")
        r = c.reply()
        # 331 = send the password (in the clear); 230 = logged in without one; 530 / 534 / 550 = TLS required or refused
        return {"banner": banner.decode("latin-1").strip(), "tls": tls, "cleartext_user": r[:3].decode("latin-1"),
                "user_reply": r.decode("latin-1").strip()[:200]}
    finally:
        try:
            c.send(b"QUIT\r\n")
        except OSError:
            pass
        c.close()


def smtp(host, port, timeout):
    c = Conn(host, port, timeout)
    try:
        banner = c.reply()
        if not banner.startswith(b"220"):
            return None
        c.send(b"EHLO cleartextaudit.local\r\n")
        ehlo = c.reply()
        if not ehlo.startswith(b"250"):
            return {"banner": banner.decode("latin-1").strip(), "starttls": False, "auth": [], "esmtp": False}
        caps = [ln[4:].strip().upper() for ln in ehlo.decode("latin-1").splitlines() if len(ln) > 4]
        auth = []
        for cap in caps:
            if cap.startswith("AUTH ") or cap.startswith("AUTH="):
                auth += re.split(r"[ =]", cap, maxsplit=1)[1].split()
        return {"banner": banner.decode("latin-1").strip(), "starttls": "STARTTLS" in caps, "auth": sorted(set(auth)), "esmtp": True}
    finally:
        try:
            c.send(b"QUIT\r\n")
        except OSError:
            pass
        c.close()


def pop3(host, port, timeout):
    c = Conn(host, port, timeout)
    try:
        banner = c.line()
        if not banner.startswith(b"+OK"):
            return None
        c.send(b"CAPA\r\n")
        first = c.line()
        caps = []
        if first.startswith(b"+OK"):
            while True:
                ln = c.line()
                if not ln or ln.strip() == b".":
                    break
                caps.append(ln.strip().decode("latin-1").upper())
        sasl = next((x.split()[1:] for x in caps if x.startswith("SASL")), [])
        user = "USER" in caps or not first.startswith(b"+OK")  # without CAPA, USER/PASS is the RFC 1939 default
        return {"banner": banner.decode("latin-1").strip(), "starttls": "STLS" in caps, "user_pass": user, "sasl": sasl,
                "apop": b"<" in banner and b"@" in banner}
    finally:
        try:
            c.send(b"QUIT\r\n")
        except OSError:
            pass
        c.close()


def imap(host, port, timeout):
    c = Conn(host, port, timeout)
    try:
        banner = c.line()
        if not banner.startswith(b"* OK") and not banner.startswith(b"* PREAUTH"):
            return None
        if banner.startswith(b"* PREAUTH"):
            return {"banner": banner.decode("latin-1").strip(), "preauth": True, "starttls": False, "login_disabled": False, "auth": []}
        c.send(b"a1 CAPABILITY\r\n")
        caps = []
        while True:
            ln = c.line()
            if not ln:
                break
            if ln.startswith(b"* CAPABILITY"):
                caps += ln.decode("latin-1").upper().split()[2:]
            if ln.startswith(b"a1 "):
                break
        m = re.search(r"\[CAPABILITY ([^\]]+)\]", banner.decode("latin-1").upper())
        if m and not caps:
            caps = m.group(1).split()
        return {"banner": banner.decode("latin-1").strip(), "preauth": False, "starttls": "STARTTLS" in caps,
                "login_disabled": "LOGINDISABLED" in caps, "auth": [x[5:] for x in caps if x.startswith("AUTH=")]}
    finally:
        try:
            c.send(b"a2 LOGOUT\r\n")
        except OSError:
            pass
        c.close()


def rservice(host, port, timeout):
    """r-services only need to be listening to matter; no login is attempted."""
    c = Conn(host, port, timeout)
    c.close()
    return {"listening": True}


def http(host, port, timeout, path="/"):
    c = Conn(host, port, timeout)
    try:
        hosthdr = core.hostport(host, port) if port != 80 else host
        c.send(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (cleartextaudit)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                % (path, hosthdr)).encode())
        data = b""
        while len(data) < 256 * 1024:
            try:
                ch = c.s.recv(65536)
            except socket.timeout:
                break
            if not ch:
                break
            data += ch
    finally:
        c.close()
    if not data.startswith(b"HTTP/"):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 and lines[0].split()[1].isdigit() else 0
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    auth = [v for v in hdrs.get("www-authenticate", [])]
    loc = (hdrs.get("location") or [""])[0]
    title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    form_action = ""
    pw = PASSWORD_INPUT.search(body)
    if pw:
        forms = list(re.finditer(rb"<form\b[^>]*>", body[:pw.start()], re.I))
        if forms:
            m = re.search(rb"action\s*=\s*[\"']?([^\"'\s>]+)", forms[-1].group(0), re.I)
            form_action = m.group(1).decode("latin-1") if m else ""
    return {"status": status, "auth": auth, "location": loc, "password_form": bool(pw), "form_action": form_action,
            "title": title.group(1).strip().decode("utf-8", "replace")[:80] if title else "",
            "server": (hdrs.get("server") or [""])[0]}


def ldap(host, port, timeout):
    """Anonymous rootDSE read of supportedSASLMechanisms / supportedControl is LDAPAudit's job; here only whether a simple
    bind with a deliberately invalid DN and an empty password is processed without TLS (confidentialityRequired = 13
    means the server enforces TLS)."""
    dn = b"cn=cleartextaudit-probe"
    bind = b"\x02\x01\x03" + b"\x04" + bytes([len(dn)]) + dn + b"\x80\x00"  # version 3, name, simple ""
    op = b"\x60" + bytes([len(bind)]) + bind
    msg = b"\x02\x01\x01" + op
    c = Conn(host, port, timeout)
    try:
        c.send(b"\x30" + bytes([len(msg)]) + msg)
        resp = c.s.recv(4096)
    finally:
        c.close()
    m = re.search(rb"\x61[\x00-\x7f]\x0a\x01(.)", resp)
    if not m:
        return None
    return {"result_code": m.group(1)[0]}


def redis(host, port, timeout):
    """PING only: -NOAUTH means a password is required and would cross this plain TCP port."""
    c = Conn(host, port, timeout)
    try:
        c.send(b"PING\r\n")
        line = c.s.recv(512)
    finally:
        c.close()
    if line.startswith(b"+PONG"):
        return {"auth": "none"}
    if line.startswith(b"-") and (b"NOAUTH" in line or b"Authentication required" in line):
        return {"auth": "required"}
    return None


def mqtt(host, port, timeout):
    """CONNECT without credentials (MQTT 3.1.1): CONNACK 4 / 5 means the broker wants a user name and password on this port."""
    cid = b"cleartextaudit"
    var = b"\x00\x04MQTT\x04\x02\x00\x1e" + struct.pack(">H", len(cid)) + cid
    c = Conn(host, port, timeout)
    try:
        c.send(b"\x10" + bytes([len(var)]) + var)
        resp = c.s.recv(16)
        if len(resp) >= 4 and resp[0] == 0x20:
            try:
                c.send(b"\xe0\x00")                                  # DISCONNECT
            except OSError:
                pass
    finally:
        c.close()
    if len(resp) < 4 or resp[0] != 0x20 or resp[1] != 2:
        return None
    return {"return_code": resp[3]}


PROBES = {"telnet": telnet, "ftp": ftp, "smtp": smtp, "pop3": pop3, "imap": imap, "rexec": rservice, "rlogin": rservice, "rsh": rservice,
          "http": http, "ldap": ldap, "redis": redis, "mqtt": mqtt}


def same_scheme_redirect(info: dict, host: str, port: int):
    """The path of a 30x that stays on plain HTTP and on this host:port, else None."""
    loc = info.get("location") or ""
    if info.get("status") not in (301, 302, 303, 307, 308) or not loc:
        return None
    if loc.startswith("/") and not loc.startswith("//"):
        return loc
    m = re.match(r"http://([^/]+)(/.*)?$", loc, re.I)
    same = {host.lower(), core.hostport(host, port).lower(), "%s:%d" % (host.lower(), port)}
    if m and m.group(1).lower() in same:
        return m.group(2) or "/"
    return None


def audit(target, args):
    host, port = target.host, target.port
    proto = proto_for(target, args)
    CONNECT_TIMEOUT[0] = getattr(args, "connect_timeout", 1.5)
    hp = core.hostport(host, port)
    try:
        if proto == "http":
            info = http(host, port, args.timeout, args.path)
            nxt = same_scheme_redirect(info, host, port) if info else None
            if nxt:                                           # one hop on plain HTTP: / -> /login
                info2 = http(host, port, args.timeout, nxt)
                if info2 and info2["status"]:
                    info2["redirected_from"] = args.path
                    info, args = info2, argparse.Namespace(**dict(vars(args), path=nxt))
        else:
            info = PROBES[proto](host, port, args.timeout)
    except (OSError, IndexError, ValueError) as e:
        core.debug("%s %s: %s" % (hp, proto, e))
        return None
    if info is None:
        return None
    F = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    row = {"host": host, "port": port, "protocol": proto, "cleartext_login": "no", "detail": ""}

    if proto == "telnet":
        row["detail"] = "prompt: %s" % info["prompt"]
        if info["prompt"] == "shell":
            row["cleartext_login"] = "no auth"
            add("cleartext-telnet-shell", "critical", "Telnet gives a shell without login", "%s shows a command prompt without asking "
                "for credentials: %r" % (hp, info["text"][-80:]), info, "Disable Telnet; require authentication and use SSH.")
        else:
            row["cleartext_login"] = "yes"
            add("cleartext-telnet", "high", "Telnet enabled", "%s runs Telnet (%s): user names, passwords and the whole session "
                "cross the network in clear text." % (hp, "login prompt" if info["prompt"] == "login" else "no prompt seen"),
                info, "Disable Telnet and manage the system over SSH.")
    elif proto in ("rexec", "rlogin", "rsh"):
        row["cleartext_login"] = "yes"
        add("cleartext-rservices", "high", "BSD %s service listening" % proto, "%s accepts %s connections: clear-text passwords (rexec, "
            "rlogin) or host / user trust files (rsh, rlogin) — .rhosts / hosts.equiv trust is spoofable." % (hp, proto),
            {"service": proto}, "Disable the r-services (inetd / xinetd / systemd units) and use SSH.")
    elif proto == "ftp":
        row["detail"] = info["banner"][:60]
        code = info.get("cleartext_user")
        if not info["tls"]:
            row["cleartext_login"] = "yes"
            add("cleartext-ftp", "medium", "FTP without TLS", "%s offers no AUTH TLS: every FTP login and file crosses the network in "
                "clear text." % hp, info, "Use SFTP / FTPS (AUTH TLS) and turn plain FTP off.")
        elif code in ("331", "230", "332"):
            row["cleartext_login"] = "optional TLS"
            add("cleartext-ftp-tls-optional", "low", "FTP accepts logins without TLS", "%s supports AUTH TLS but answers USER without it "
                "(%s): clients that do not insist on TLS send their password in clear text." % (hp, code), info,
                "Require TLS for logins (vsftpd force_local_logins_ssl=YES, IIS: Require SSL connections).")
    elif proto == "smtp":
        row["detail"] = "AUTH %s%s" % (" ".join(info["auth"]) or "-", ", STARTTLS" if info["starttls"] else "")
        plain = [m for m in info["auth"] if m in ("PLAIN", "LOGIN")]
        if plain:
            row["cleartext_login"] = "yes"
            add("cleartext-smtp-auth", "medium", "SMTP AUTH %s offered before STARTTLS" % "/".join(plain), "%s advertises AUTH %s on the "
                "unencrypted session%s: mail clients and devices send their mailbox passwords in clear text." % (hp, " ".join(plain),
                " (STARTTLS exists but is not required)" if info["starttls"] else " and has no STARTTLS"), info,
                "Advertise AUTH only after STARTTLS (Postfix smtpd_tls_auth_only=yes, Exchange: require TLS on the receive connector).")
    elif proto == "pop3":
        row["detail"] = "STLS" if info["starttls"] else "no STLS"
        plain = info["user_pass"] or any(m in ("PLAIN", "LOGIN") for m in info["sasl"])
        if plain:
            row["cleartext_login"] = "yes"
            add("cleartext-pop3", "medium" if not info["starttls"] else "low", "POP3 accepts clear-text logins%s" %
                ("" if info["starttls"] else " (no STLS)"), "%s offers USER/PASS or SASL PLAIN/LOGIN before TLS%s." % (hp,
                "" if info["starttls"] else " and cannot upgrade to TLS at all"), info,
                "Offer POP3S (995) only, or require STLS before authentication (Dovecot disable_plaintext_auth=yes).")
    elif proto == "imap":
        row["detail"] = ("PREAUTH" if info["preauth"] else ("LOGINDISABLED" if info["login_disabled"] else "LOGIN allowed")) + \
            (", STARTTLS" if info["starttls"] else "")
        if info["preauth"]:
            row["cleartext_login"] = "no auth"
            add("cleartext-imap-preauth", "high", "IMAP session pre-authenticated", "%s greets with PREAUTH: a mailbox is open "
                "without credentials." % hp, info, "Require authentication on the IMAP service.")
        elif not info["login_disabled"]:
            row["cleartext_login"] = "yes"
            add("cleartext-imap", "medium" if not info["starttls"] else "low", "IMAP accepts clear-text logins%s" %
                ("" if info["starttls"] else " (no STARTTLS)"), "%s does not announce LOGINDISABLED before TLS: LOGIN sends the "
                "password in clear text." % hp, info, "Offer IMAPS (993) only, or set LOGINDISABLED until STARTTLS (Dovecot "
                "disable_plaintext_auth=yes).")
    elif proto == "http":
        row["detail"] = ("%s %s" % (info["status"], info["title"])).strip()[:60]
        basic = [a for a in info["auth"] if a.lower().startswith("basic")]
        if info["status"] == 401 and basic:
            row["cleartext_login"] = "yes"
            add("cleartext-http-basic", "medium", "HTTP Basic authentication over plain HTTP", "%s%s asks for Basic credentials (%s) on an "
                "unencrypted connection: the password is only base64-encoded." % (hp, args.path, basic[0][:80]), info,
                "Serve the application over HTTPS only and redirect HTTP to HTTPS.")
        elif info["password_form"] and not info["location"].lower().startswith("https://"):
            if info.get("form_action", "").lower().startswith("https://"):
                row["cleartext_login"] = "page only"
                add("cleartext-http-form-page", "low", "Login page served over plain HTTP (posts to HTTPS)", "%s%s serves its login form "
                    "(%s) over HTTP; the form posts to %s, but anyone on the path can rewrite the page and its target first."
                    % (hp, args.path, info["title"] or "untitled", info["form_action"][:80]), info,
                    "Serve the login page itself over HTTPS and redirect HTTP to HTTPS (with HSTS).")
            else:
                row["cleartext_login"] = "yes"
                add("cleartext-http-form", "medium", "Login form served over plain HTTP", "%s%s serves a password field (%s) over HTTP: "
                    "the form posts the password in clear text." % (hp, args.path, info["title"] or "untitled"), info,
                    "Serve the login over HTTPS and redirect HTTP to HTTPS (with HSTS).")
        elif not info["status"]:
            return None
    elif proto == "redis":
        row["detail"] = "auth %s" % info["auth"]
        if info["auth"] == "none":
            return None                                       # no password at all: DBExposure's redis-no-auth
        row["cleartext_login"] = "yes"
        add("cleartext-redis", "medium", "Redis password sent without TLS", "%s requires AUTH on a plain TCP port: every client sends "
            "the Redis password (and all data) in clear text." % hp, info,
            "Enable TLS (tls-port, port 0) and use ACL users; restrict the port to application servers.")
    elif proto == "mqtt":
        rc = info["return_code"]
        row["detail"] = "CONNACK %d" % rc
        if rc not in (4, 5):
            return None                                       # 0 = anonymous: MiddlewareExposure's mqtt-anonymous
        row["cleartext_login"] = "yes"
        add("cleartext-mqtt", "medium", "MQTT credentials sent without TLS", "%s wants a user name and password (CONNACK %d) on "
            "plain MQTT: devices send them, and every message, in clear text." % (hp, rc), info,
            "Use MQTT over TLS (8883) and close 1883, or limit it to an isolated device segment.")
    elif proto == "ldap":
        rc = info["result_code"]
        row["detail"] = "simple bind result %d" % rc
        if rc not in (8, 13):  # strongerAuthRequired / confidentialityRequired = TLS enforced
            row["cleartext_login"] = "yes"
            add("cleartext-ldap-simple-bind", "medium", "LDAP simple binds accepted without TLS", "%s processed a simple bind on plain "
                "LDAP (result %d) instead of answering confidentialityRequired: applications that bind with a password send it in "
                "clear text." % (hp, rc), info, "Require TLS for simple binds (AD: LDAP server signing requirements = Require signing "
                "and channel binding; OpenLDAP: security simple_bind=128).")
    return [row], F


async def run(args) -> int:
    targets = core.build_targets(args, services=tuple(SERVICE_PROTO), ports=tuple(DEFAULT_PORTS))
    targets = core.with_ports(targets, args.ports or DEFAULT_PORTS)
    report = core.Report("cleartextaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "services")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("protocol", "PROTOCOL"), ("cleartext_login", "CLEARTEXT LOGIN"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("cleartextaudit", "Services that take passwords in clear text: Telnet, r-services, FTP, POP3 / IMAP / SMTP "
                         "before STARTTLS, HTTP Basic and login forms over HTTP, LDAP simple binds without TLS. No credential is sent.",
                         __version__, epilog="examples:\n  cleartextaudit 10.0.0.0/24\n  cleartextaudit --from portprobe.json -o cleartext.json\n"
                                             "  cleartextaudit 10.0.0.5:2121 --protocol ftp")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: %s)" % ",".join(map(str, DEFAULT_PORTS)))
    g.add_argument("--protocol", choices=sorted(PROBES), help="force the protocol (default: by service name / port; unknown ports = http)")
    g.add_argument("--path", default="/", help="HTTP path to request (default /)")
    g.add_argument("--connect-timeout", type=float, default=1.5, help="TCP connect timeout (default 1.5)")
    p.set_defaults(timeout=4.0, concurrency=64)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
