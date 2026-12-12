import hashlib
import json
import secrets
import urllib.parse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
ACCOUNTS_FILE = BASE_DIR / "accounts.json"


def load_accounts():
    if not ACCOUNTS_FILE.exists():
        return {}
    try:
        return json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_accounts(accounts):
    ACCOUNTS_FILE.write_text(
        json.dumps(accounts, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120000,
    ).hex()


class CountryQuizHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def send_json(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        payload = self.read_json()
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))

        if path not in ("/api/signup", "/api/login"):
            self.send_json(404, {"ok": False, "message": "Unknown endpoint"})
            return
        if len(username) < 3:
            self.send_json(400, {"ok": False, "message": "아이디는 3자 이상이어야 합니다."})
            return
        if len(password) < 6:
            self.send_json(400, {"ok": False, "message": "비밀번호는 6자 이상이어야 합니다."})
            return

        accounts = load_accounts()
        if path == "/api/signup":
            if username in accounts:
                self.send_json(409, {"ok": False, "message": "이미 사용 중인 아이디입니다."})
                return
            salt = secrets.token_hex(16)
            accounts[username] = {
                "password": password_hash(password, salt),
                "salt": salt,
                "bestScore": 0,
            }
            save_accounts(accounts)
            self.send_json(201, {"ok": True, "message": "회원가입이 완료되었습니다.", "username": username})
            return

        account = accounts.get(username)
        if not account:
            self.send_json(401, {"ok": False, "message": "아이디 또는 비밀번호가 틀렸습니다."})
            return
        if account["password"] != password_hash(password, account["salt"]):
            self.send_json(401, {"ok": False, "message": "아이디 또는 비밀번호가 틀렸습니다."})
            return
        self.send_json(200, {"ok": True, "message": "로그인 성공", "username": username})

    def do_PUT(self):
        if urllib.parse.urlparse(self.path).path != "/api/score":
            self.send_json(404, {"ok": False, "message": "Unknown endpoint"})
            return
        payload = self.read_json()
        username = str(payload.get("username", "")).strip()
        score = max(0, int(payload.get("score", 0)))
        accounts = load_accounts()
        if username not in accounts:
            self.send_json(404, {"ok": False, "message": "Account not found"})
            return
        accounts[username]["bestScore"] = max(accounts[username].get("bestScore", 0), score)
        save_accounts(accounts)
        self.send_json(200, {"ok": True, "bestScore": accounts[username]["bestScore"]})

    def do_GET(self):
        if urllib.parse.urlparse(self.path).path == "/api/health":
            self.send_json(200, {"ok": True})
            return
        super().do_GET()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8080), CountryQuizHandler)
    print("Country Quiz: http://127.0.0.1:8080", flush=True)
    server.serve_forever()
