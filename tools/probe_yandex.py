"""Verify the developer's credential without printing it or visiting submitted URLs."""
import json
import sys
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import quote

root = Path(__file__).resolve().parents[1]
lines = (root / "secrets.properties").read_text(encoding="utf-8-sig").splitlines()
key = next((line.split("=", 1)[1].strip() for line in lines if line.startswith("YANDEX_API_KEY=")), "")
if not key:
    print(json.dumps({"configured": False}))
    sys.exit(1)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(NoRedirect())
tests = [
    ("lists", "threatLists", None),
    ("benign_lookup", "threatMatches:find", {
        "client": {"clientId": "qrshield", "clientVersion": "1.1"},
        "threatInfo": {"threatTypes": ["SOCIAL_ENGINEERING"], "platformTypes": ["ANY_PLATFORM"],
                       "threatEntryTypes": ["URL"], "threatEntries": [{"url": "https://example.org/"}]}})
]
for name, endpoint, data in tests:
    request = urllib.request.Request(
        "https://sba.yandex.net/v4/" + endpoint + "?key=" + quote(key, safe=""),
        data=json.dumps(data).encode("utf-8") if data else None,
        headers={"Content-Type": "application/json", "User-Agent": "QRShield/1.1"})
    try:
        with opener.open(request, timeout=12) as response:
            body = response.read(1024 * 1024).decode("utf-8")
            parsed = json.loads(body) if body.strip() else {}
            out = {"test": name, "http_status": response.status}
            if name == "lists":
                out["social_engineering_available"] = any(
                    x.get("threatType") == "SOCIAL_ENGINEERING" and x.get("threatEntryType") == "URL"
                    for x in parsed.get("threatLists", []))
            else:
                out["match_count"] = len(parsed.get("matches", []))
            print(json.dumps(out))
    except urllib.error.HTTPError as error:
        print(json.dumps({"test": name, "http_status": error.code}))
    except Exception as error:
        # Exception messages can contain the credential-bearing URL. Never print them.
        print(json.dumps({"test": name, "error_type": type(error).__name__}))
