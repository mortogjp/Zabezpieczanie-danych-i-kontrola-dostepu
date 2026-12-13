"""
Live security demo - runs attacks against the running API and shows they are blocked.
Run (with the backend running in another terminal):
    python demo_attacks.py
Tip: run "python seed.py" before, and wait 1 minute between runs (rate limit).
"""
import base64
import json
import sys

import httpx

API = "http://localhost:8000/api"
ANNA = ("anna@test.pl", "AnnaDemo2026!")
BARTEK = ("bartek@test.pl", "BartekDemo2026!")
VICTIM_EMAIL = "victim@test.pl"


# ---------- helpers ----------

def title(text: str) -> None:
    print("\n" + "=" * 70 + f"\n  {text}\n" + "=" * 70)


def result(label: str, resp: httpx.Response, expected: int) -> None:
    ok = resp.status_code == expected
    mark = "as expected" if ok else "UNEXPECTED!"
    try:
        detail = resp.json().get("detail", resp.json()) if isinstance(resp.json(), dict) else resp.json()
    except ValueError:
        detail = resp.text
    print(f"  {label:<45} -> {resp.status_code}  [{mark}]  {str(detail)[:60]}")


def refresh_cookie_from(resp: httpx.Response) -> str:
    """Reads the raw refresh token from the Set-Cookie header."""
    for header in resp.headers.get_list("set-cookie"):
        if header.startswith("refresh_token="):
            return header.split(";", 1)[0].split("=", 1)[1]
    raise RuntimeError("No refresh_token cookie in response")


def login(email: str, password: str) -> tuple[str, str]:
    resp = httpx.post(f"{API}/auth/login", json={"email": email, "password": password})
    resp.raise_for_status()
    return resp.json()["access_token"], refresh_cookie_from(resp)


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def b64url_decode(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def b64url_encode(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=").decode()


# ---------- attacks ----------

def demo_tampered_jwt(anna_token: str) -> None:
    title("1. JWT tampering: change role 'user' -> 'admin' inside the token")
    header, payload, signature = anna_token.split(".")
    data = b64url_decode(payload)
    print(f"  Original payload: {data}")
    data["role"] = "admin"
    forged = f"{header}.{b64url_encode(data)}.{signature}"
    print(f"  Forged payload:   {data}")
    result("GET /admin/users with forged token", httpx.get(f"{API}/admin/users", headers=auth(forged)), 401)

    title("2. 'alg: none' attack: token without any signature")
    none_header = b64url_encode({"alg": "none", "typ": "JWT"})
    unsigned = f"{none_header}.{b64url_encode(data)}."
    result("GET /admin/users with alg=none token", httpx.get(f"{API}/admin/users", headers=auth(unsigned)), 401)


def demo_rbac(anna_token: str) -> None:
    title("3. RBAC: normal user calls an admin endpoint")
    result("GET /admin/users as Anna (role=user)", httpx.get(f"{API}/admin/users", headers=auth(anna_token)), 403)
    result("GET /auth/me without any token", httpx.get(f"{API}/auth/me"), 401)


def demo_idor(anna_token: str, bartek_token: str) -> None:
    title("4. IDOR: Anna tries to read Bartek's note by guessing its id")
    bartek_notes = httpx.get(f"{API}/notes", headers=auth(bartek_token)).json()
    note_id = bartek_notes[0]["id"]
    print(f"  Bartek's note id = {note_id}")
    result(f"GET /notes/{note_id} as Bartek (owner)", httpx.get(f"{API}/notes/{note_id}", headers=auth(bartek_token)), 200)
    result(f"GET /notes/{note_id} as Anna (not owner)", httpx.get(f"{API}/notes/{note_id}", headers=auth(anna_token)), 404)


def demo_refresh_reuse() -> None:
    title("5. Stolen refresh token: rotation + reuse detection")
    _, stolen = login(*ANNA)
    print(f"  Attacker copies Anna's refresh token: {stolen[:20]}...")

    resp = httpx.post(f"{API}/auth/refresh", cookies={"refresh_token": stolen})
    result("Anna refreshes normally (token rotated)", resp, 200)
    new_token = refresh_cookie_from(resp)

    resp = httpx.post(f"{API}/auth/refresh", cookies={"refresh_token": stolen})
    result("Attacker uses the OLD (stolen) token", resp, 401)

    resp = httpx.post(f"{API}/auth/refresh", cookies={"refresh_token": new_token})
    result("Even the newest token is now revoked", resp, 401)
    print("  -> Whole session (token family) was killed. See 'refresh_reuse_detected' in the audit log.")


def demo_brute_force() -> None:
    title("6. Brute force: many wrong passwords")
    for i in range(1, 9):
        resp = httpx.post(f"{API}/auth/login", json={"email": VICTIM_EMAIL, "password": f"WrongPassword{i}"})
        expected = 401 if i < 6 else (423 if resp.status_code == 423 else 429)
        result(f"Attempt {i} with wrong password", resp, expected)
    print("  401 = wrong password, 423 = account locked, 429 = rate limit (too many requests)")


def main() -> None:
    try:
        httpx.get(f"{API}/health").raise_for_status()
    except httpx.HTTPError:
        sys.exit("Backend is not running. Start it with: uvicorn app.main:app --reload")

    anna_token, _ = login(*ANNA)
    bartek_token, _ = login(*BARTEK)

    demo_tampered_jwt(anna_token)
    demo_rbac(anna_token)
    demo_idor(anna_token, bartek_token)
    demo_refresh_reuse()
    demo_brute_force()
    print("\nDone. Log in as admin@test.pl in the browser and open the Admin page to see the audit log.\n")


if __name__ == "__main__":
    main()
