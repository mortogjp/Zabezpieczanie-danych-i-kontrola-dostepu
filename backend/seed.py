"""
Resets the database and creates demo accounts.
Run:  python seed.py
WARNING: deletes all existing data!
"""
from app.db import Base, SessionLocal, engine
from app.models import Note, User
from app.security import hash_password

DEMO_USERS = [
    # (email, password, role)
    ("admin@test.pl", "AdminDemo2026!", "admin"),
    ("anna@test.pl", "AnnaDemo2026!", "user"),
    ("bartek@test.pl", "BartekDemo2026!", "user"),
    ("victim@test.pl", "VictimDemo2026!", "user"),  # used in the brute-force demo
]

DEMO_NOTES = {
    "anna@test.pl": ["Anna: my private note", "Anna: shopping list"],
    "bartek@test.pl": ["Bartek: exam on Friday", "Bartek: SECRET - bank PIN 1234"],
}


def main() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    users = {}
    for email, password, role in DEMO_USERS:
        user = User(email=email, password_hash=hash_password(password), role=role)
        db.add(user)
        users[email] = user
    db.flush()

    for email, contents in DEMO_NOTES.items():
        for content in contents:
            db.add(Note(owner_id=users[email].id, content=content))

    db.commit()
    db.close()

    print("Database reset. Demo accounts:")
    for email, password, role in DEMO_USERS:
        print(f"  {role:6} {email:18} {password}")


if __name__ == "__main__":
    main()
