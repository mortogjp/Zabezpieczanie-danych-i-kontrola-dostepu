# Secure Login – bezpieczne logowanie i kontrola dostępu

Projekt na przedmiot **Zabezpieczanie danych i kontrola dostępu**.
Aplikacja webowa z bezpiecznym uwierzytelnianiem (JWT access token + rotowany refresh token),
zarządzaniem sesjami oraz autoryzacją opartą na rolach (RBAC).

**Stack:** Python 3.12 · FastAPI · SQLAlchemy · SQLite · React 18 · Vite

## Zaimplementowane zabezpieczenia

| Zagrożenie | Zabezpieczenie | Gdzie w kodzie |
|---|---|---|
| Wyciek bazy danych | Hasła hashowane **Argon2id**, refresh tokeny zapisane tylko jako **SHA-256** | `security.py`, `models.py` |
| Kradzież tokena przez XSS | Access token tylko w pamięci JS, refresh token w ciasteczku **HttpOnly** | `api.js`, `routers/auth.py` |
| CSRF | Ciasteczko `SameSite=Strict`, `Secure`, ograniczone do ścieżki `/api/auth` | `routers/auth.py` |
| Kradzież refresh tokena | **Rotacja** przy każdym użyciu + **wykrywanie ponownego użycia** (unieważnienie całej sesji) | `routers/auth.py` → `refresh()` |
| Podrobienie / modyfikacja JWT | Podpis HMAC-SHA256, jawna lista algorytmów (blokada `alg: none`), wymagane `exp` | `security.py` |
| Długo ważny skradziony access token | Krótki czas życia (1–15 min) | `.env` → `ACCESS_TTL_MIN` |
| Brute force | Rate limiting (10/min na IP) + blokada konta po 5 błędnych próbach na 15 min | `routers/auth.py`, `config.py` |
| Enumeracja kont | Ten sam komunikat błędu i ten sam czas odpowiedzi dla złego e-maila i złego hasła | `routers/auth.py`, `security.py` |
| Słabe hasła | Min. 12 znaków, litery + cyfry, lista popularnych haseł | `schemas.py` |
| Eskalacja uprawnień | **RBAC** sprawdzany na backendzie; rola czytana z bazy, nie z tokena | `deps.py` → `require_role()` |
| IDOR | Sprawdzanie właściciela zasobu, 404 zamiast 403 | `routers/notes.py` |
| Brak rozliczalności | **Audit log** (logowania, nieudane próby, blokady, reuse, IDOR, zmiany ról) | `audit.py`, `routers/admin.py` |
| Clickjacking, sniffing | Nagłówki `X-Frame-Options`, `X-Content-Type-Options`, `CSP`, `Cache-Control: no-store` | `main.py` |
| Wyciek sekretów | Klucz JWT w `.env` (poza repozytorium), walidacja długości klucza | `config.py`, `.gitignore` |

## Przepływ uwierzytelniania

```
1. POST /api/auth/login     -> access token (JSON) + refresh token (HttpOnly cookie)
2. GET  /api/...            -> nagłówek Authorization: Bearer <access token>
3. access token wygasa      -> API zwraca 401
4. POST /api/auth/refresh   -> stary refresh token unieważniony, nowy access + nowy refresh
5. POST /api/auth/logout    -> refresh token unieważniony w bazie, cookie usunięte
```

## Endpointy

| Metoda | Ścieżka | Dostęp |
|---|---|---|
| POST | `/api/auth/register` | publiczny |
| POST | `/api/auth/login` | publiczny |
| POST | `/api/auth/refresh` | refresh cookie |
| POST | `/api/auth/logout` | refresh cookie |
| POST | `/api/auth/logout-all` | zalogowany |
| GET | `/api/auth/me` | zalogowany |
| GET | `/api/auth/sessions` | zalogowany |
| GET / POST | `/api/notes` | zalogowany (tylko własne) |
| GET / DELETE | `/api/notes/{id}` | właściciel (GET także admin) |
| GET | `/api/admin/users` | admin |
| PATCH | `/api/admin/users/{id}/role` | admin |
| POST | `/api/admin/users/{id}/unlock` | admin |
| GET | `/api/admin/audit` | admin |

Pełna dokumentacja API: http://localhost:8000/docs (Swagger).

## Uruchomienie

Wymagania: Python 3.12+, Node.js LTS.

**Backend** (terminal 1):
```
cd backend
python -m venv venv
venv\Scripts\activate          # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env         # Linux/macOS: cp .env.example .env
# w pliku .env ustaw JWT_SECRET (wygeneruj: python -c "import secrets; print(secrets.token_urlsafe(64))")
python seed.py
uvicorn app.main:app --reload
```

**Frontend** (terminal 2):
```
cd frontend
npm install
npm run dev
```

Aplikacja: http://localhost:5173

## Konta testowe (tworzone przez `seed.py`)

| Rola | E-mail | Hasło |
|---|---|---|
| admin | admin@test.pl | AdminDemo2026! |
| user | anna@test.pl | AnnaDemo2026! |
| user | bartek@test.pl | BartekDemo2026! |
| user | victim@test.pl | VictimDemo2026! |

Hasła są wyłącznie demonstracyjne.

## Demonstracja ataków

Przy uruchomionym backendzie:
```
cd backend
python demo_attacks.py
```
Skrypt wykonuje: modyfikację JWT, atak `alg: none`, próbę dostępu bez uprawnień (RBAC), IDOR,
ponowne użycie skradzionego refresh tokena oraz brute force – i pokazuje, że każdy z nich jest blokowany.

## Ograniczenia (świadome uproszczenia)

- Rate limiter trzyma dane w pamięci – w produkcji należałoby użyć Redis.
- Brak HTTPS lokalnie – w produkcji aplikacja działałaby za reverse proxy z TLS.
- Klucz symetryczny HS256 – przy wielu usługach lepszy byłby RS256 (klucz publiczny/prywatny).
- Dwie karty przeglądarki odświeżające token w tej samej chwili mogą wywołać wykrycie reuse
  (rozwiązanie produkcyjne: krótki „grace period” dla właśnie zrotowanego tokena).
- Możliwe rozszerzenia: 2FA (TOTP), weryfikacja e-maila, reset hasła.
