import argparse
import socket
import threading

from cleartextaudit import _core as core
from cleartextaudit import cli


class Server:
    """Runs handler(conn, file) for every connection on a random local port."""

    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.received = []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        c.settimeout(3)
        try:
            self.handler(c, c.makefile("rb"), self.received)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.sock.close()


def scripted(greeting, answers, default=b"500 ?\r\n"):
    def h(c, f, rec):
        if greeting:
            c.sendall(greeting)
        for line in f:
            rec.append(line)
            for k, v in answers.items():
                if line.upper().startswith(k):
                    c.sendall(v)
                    break
            else:
                c.sendall(default)
            if line.upper().startswith((b"QUIT", b"A2 LOGOUT")):
                return
    return h


def args(**kw):
    a = argparse.Namespace(timeout=2.0, connect_timeout=1.0, protocol=None, path="/")
    a.__dict__.update(kw)
    return a


def run(srv, proto, **kw):
    return cli.audit(core.Target("127.0.0.1", srv.port), args(protocol=proto, **kw))


def checks(res):
    return {f.check: f for f in res[1]}


# --- telnet -------------------------------------------------------------------------------------------------------------

def telnet_server(after):
    def h(c, f, rec):
        c.sendall(bytes([255, 253, 24, 255, 251, 1, 255, 251, 3]))  # DO TTYPE, WILL ECHO, WILL SGA
        rec.append(c.recv(64))
        c.sendall(after)
        c.recv(64)
    return h


def test_telnet_login_prompt_and_negotiation():
    srv = Server(telnet_server(b"\r\nUbuntu 14.04 LTS\r\nlegacy login: "))
    try:
        res = run(srv, "telnet")
        c = checks(res)
        assert c["cleartext-telnet"].severity == "high" and c["cleartext-telnet"].evidence["prompt"] == "login"
        assert srv.received[0] == bytes([255, 252, 24, 255, 253, 1, 255, 253, 3])  # WONT TTYPE, DO ECHO, DO SGA
    finally:
        srv.close()


def test_telnet_shell_without_login():
    srv = Server(telnet_server(b"\r\nBusyBox v1.19 built-in shell\r\n# "))
    try:
        c = checks(run(srv, "telnet"))
        assert c["cleartext-telnet-shell"].severity == "critical"
    finally:
        srv.close()


def test_telnet_prompt_only_after_enter():
    def h(c, f, rec):
        c.recv(16)  # waits for the client's CR LF
        c.sendall(b"User Access Verification\r\n\r\nUsername: ")
        c.recv(16)
    srv = Server(h)
    try:
        assert run(srv, "telnet")[0][0]["detail"] == "prompt: login"
    finally:
        srv.close()


# --- ftp ----------------------------------------------------------------------------------------------------------------

def test_ftp_without_tls():
    srv = Server(scripted(b"220 vsFTPd 2.3.4\r\n", {b"FEAT": b"211-Features:\r\n PASV\r\n211 End\r\n", b"AUTH": b"530 Please login\r\n",
                                                    b"USER": b"331 Please specify the password.\r\n", b"QUIT": b"221 bye\r\n"}))
    try:
        c = checks(run(srv, "ftp"))
        assert c["cleartext-ftp"].severity == "medium"
        assert not any(l.startswith(b"PASS") for l in srv.received)
    finally:
        srv.close()


def test_ftp_tls_optional_and_required():
    feat = b"211-Features:\r\n AUTH TLS\r\n PBSZ\r\n211 End\r\n"
    srv = Server(scripted(b"220 FileZilla\r\n", {b"FEAT": feat, b"USER": b"331 Password required\r\n", b"QUIT": b"221 bye\r\n"}))
    try:
        c = checks(run(srv, "ftp"))
        assert c["cleartext-ftp-tls-optional"].severity == "low"
    finally:
        srv.close()
    srv = Server(scripted(b"220 FileZilla\r\n", {b"FEAT": feat, b"USER": b"534 Policy requires SSL.\r\n", b"QUIT": b"221 bye\r\n"}))
    try:
        res = run(srv, "ftp")
        assert res[1] == [] and res[0][0]["cleartext_login"] == "no"
    finally:
        srv.close()


def test_ftp_auth_tls_without_feat():
    srv = Server(scripted(b"220 old\r\n", {b"FEAT": b"500 unknown\r\n", b"AUTH TLS": b"234 Proceed\r\n"}))
    try:
        res = run(srv, "ftp")
        assert res[1] == []
    finally:
        srv.close()


# --- mail ---------------------------------------------------------------------------------------------------------------

def test_smtp_auth_before_starttls():
    ehlo = b"250-mail\r\n250-STARTTLS\r\n250-AUTH=LOGIN\r\n250 AUTH PLAIN LOGIN CRAM-MD5\r\n"
    srv = Server(scripted(b"220 mail ESMTP\r\n", {b"EHLO": ehlo, b"QUIT": b"221 bye\r\n"}))
    try:
        c = checks(run(srv, "smtp"))
        f = c["cleartext-smtp-auth"]
        assert f.evidence["auth"] == ["CRAM-MD5", "LOGIN", "PLAIN"] and f.evidence["starttls"]
        assert "not required" in f.detail
    finally:
        srv.close()


def test_smtp_auth_only_after_tls():
    srv = Server(scripted(b"220 mail ESMTP\r\n", {b"EHLO": b"250-mail\r\n250-STARTTLS\r\n250 SIZE 10\r\n", b"QUIT": b"221 bye\r\n"}))
    try:
        assert run(srv, "smtp")[1] == []
    finally:
        srv.close()


def test_pop3():
    srv = Server(scripted(b"+OK ready\r\n", {b"CAPA": b"+OK\r\nUSER\r\nSASL PLAIN\r\nSTLS\r\n.\r\n", b"QUIT": b"+OK\r\n"}))
    try:
        c = checks(run(srv, "pop3"))
        assert c["cleartext-pop3"].severity == "low"
    finally:
        srv.close()
    srv = Server(scripted(b"+OK ready\r\n", {b"CAPA": b"-ERR\r\n", b"QUIT": b"+OK\r\n"}))
    try:
        c = checks(run(srv, "pop3"))
        assert c["cleartext-pop3"].severity == "medium"
    finally:
        srv.close()


def test_imap_variants():
    srv = Server(scripted(b"* OK ready\r\n", {b"A1 CAPABILITY": b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\na1 OK\r\n",
                                              b"A2 LOGOUT": b"a2 OK\r\n"}))
    try:
        assert run(srv, "imap")[1] == []
    finally:
        srv.close()
    srv = Server(scripted(b"* OK ready\r\n", {b"A1 CAPABILITY": b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK\r\n", b"A2 LOGOUT": b"a2 OK\r\n"}))
    try:
        c = checks(run(srv, "imap"))
        assert c["cleartext-imap"].severity == "medium" and c["cleartext-imap"].evidence["auth"] == ["PLAIN"]
    finally:
        srv.close()
    srv = Server(scripted(b"* PREAUTH welcome\r\n", {}))
    try:
        assert checks(run(srv, "imap"))["cleartext-imap-preauth"].severity == "high"
    finally:
        srv.close()


# --- http ---------------------------------------------------------------------------------------------------------------

def http_server(resp):
    def h(c, f, rec):
        rec.append(c.recv(4096))
        c.sendall(resp)
    return h


def test_http_basic():
    srv = Server(http_server(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Printer\"\r\n\r\n"))
    try:
        c = checks(run(srv, None, path="/admin"))
        assert c["cleartext-http-basic"].evidence["auth"] == ['Basic realm="Printer"']
        assert srv.received[0].startswith(b"GET /admin HTTP/1.1")
    finally:
        srv.close()


def test_http_ntlm_is_not_cleartext():
    srv = Server(http_server(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nWWW-Authenticate: Negotiate\r\n\r\n"))
    try:
        assert run(srv, "http")[1] == []
    finally:
        srv.close()


def test_http_login_form():
    body = b"<html><title>Admin Login</title><form><input name=u><input type='password' name=p></form></html>"
    srv = Server(http_server(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body))
    try:
        c = checks(run(srv, "http"))
        assert "Admin Login" in c["cleartext-http-form"].detail
    finally:
        srv.close()


def test_http_redirect_to_https_is_fine():
    srv = Server(http_server(b"HTTP/1.1 301 Moved\r\nLocation: https://app/\r\n\r\n<input type=password>"))
    try:
        assert run(srv, "http")[1] == []
    finally:
        srv.close()


def test_non_http_answer_is_skipped():
    srv = Server(http_server(b"SSH-2.0-OpenSSH_9.6\r\n"))
    try:
        assert run(srv, "http") is None
    finally:
        srv.close()


# --- ldap / r-services --------------------------------------------------------------------------------------------------

def ldap_server(code):
    def h(c, f, rec):
        rec.append(c.recv(4096))
        c.sendall(bytes.fromhex("300c02010161070a01") + bytes([code]) + bytes.fromhex("04000400"))
    return h


def test_ldap_simple_bind():
    srv = Server(ldap_server(49))
    try:
        c = checks(run(srv, "ldap"))
        assert c["cleartext-ldap-simple-bind"].evidence == {"result_code": 49}
        assert srv.received[0][-2:] == b"\x80\x00"  # empty password: nothing secret is sent
    finally:
        srv.close()
    for code in (8, 13):
        srv = Server(ldap_server(code))
        try:
            assert run(srv, "ldap")[1] == []
        finally:
            srv.close()


def test_rservices_listening():
    srv = Server(lambda c, f, rec: c.recv(10))
    try:
        c = checks(run(srv, "rsh"))
        assert c["cleartext-rservices"].title == "BSD rsh service listening"
    finally:
        srv.close()


def test_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args(protocol="ftp")) is None


def test_protocol_selection():
    a = args()
    assert cli.proto_for(core.Target("h", 23), a) == "telnet"
    assert cli.proto_for(core.Target("h", 2121, "ftp"), a) == "ftp"
    assert cli.proto_for(core.Target("h", 9999), a) == "http"
    assert cli.proto_for(core.Target("h", 23), args(protocol="ftp")) == "ftp"


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "--protocol", "imap", "-p", "143"])
    assert a.protocol == "imap" and a.ports == [143] and a.connect_timeout == 1.5


# --- final pass: Redis, MQTT, one same-scheme redirect, form posting to HTTPS ------------------------------------------

def raw_server(answer):
    def h(c, f, rec):
        rec.append(c.recv(4096))
        c.sendall(answer)
    return h


def test_redis_auth_required_and_open():
    srv = Server(raw_server(b"-NOAUTH Authentication required.\r\n"))
    try:
        res = run(srv, "redis")
        assert res[0][0]["cleartext_login"] == "yes" and "cleartext-redis" in checks(res)
        assert srv.received[0] == b"PING\r\n"
    finally:
        srv.close()
    srv = Server(raw_server(b"+PONG\r\n"))
    try:
        assert run(srv, "redis") is None
    finally:
        srv.close()


def test_mqtt_credentials_required():
    srv = Server(raw_server(bytes([0x20, 2, 0, 5])))
    try:
        res = run(srv, "mqtt")
        assert res[0][0]["detail"] == "CONNACK 5" and "cleartext-mqtt" in checks(res)
        assert srv.received[0][0] == 0x10 and b"MQTT" in srv.received[0]
    finally:
        srv.close()
    srv = Server(raw_server(bytes([0x20, 2, 0, 0])))
    try:
        assert run(srv, "mqtt") is None
    finally:
        srv.close()


def test_redirect_to_login_and_https_action():
    login = b"<title>Login</title><form method=post action='https://sso.corp.local/auth'><input type=password name=p></form>"

    def h(c, f, rec):
        req = c.recv(4096)
        rec.append(req)
        if req.startswith(b"GET / "):
            c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n")
        else:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(login) + login)
    srv = Server(h)
    try:
        res = run(srv, "http")
        c = checks(res)
        assert "cleartext-http-form-page" in c and "cleartext-http-form" not in c
        assert res[0][0]["cleartext_login"] == "page only" and any(r.startswith(b"GET /login ") for r in srv.received)
    finally:
        srv.close()


def test_same_scheme_redirect():
    f = cli.same_scheme_redirect
    assert f({"status": 302, "location": "/login"}, "10.0.0.5", 80) == "/login"
    assert f({"status": 301, "location": "http://10.0.0.5:8080/x"}, "10.0.0.5", 8080) == "/x"
    assert f({"status": 301, "location": "https://10.0.0.5/"}, "10.0.0.5", 80) is None
    assert f({"status": 302, "location": "http://other/"}, "10.0.0.5", 80) is None
    assert f({"status": 302, "location": "//evil/x"}, "10.0.0.5", 80) is None
