from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..audit import audit
from ..db import get_db
from ..deps import get_current_user
from ..models import Note, User
from ..schemas import NoteIn

router = APIRouter(prefix="/notes", tags=["notes"])


def note_to_dict(note: Note) -> dict:
    return {"id": note.id, "owner_id": note.owner_id, "content": note.content, "created_at": note.created_at}


@router.get("")
def list_my_notes(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Always filtered by the logged-in user - never by an id sent from the client
    notes = db.query(Note).filter_by(owner_id=user.id).order_by(Note.id.desc()).all()
    return [note_to_dict(n) for n in notes]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_note(data: NoteIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    note = Note(owner_id=user.id, content=data.content)
    db.add(note)
    db.commit()
    return note_to_dict(note)


@router.get("/{note_id}")
def get_note(note_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    note = db.get(Note, note_id)
    # IDOR protection: ownership check. 404 instead of 403 hides that the note exists.
    if note is None or (note.owner_id != user.id and user.role != "admin"):
        if note is not None:
            audit(db, request, "idor_attempt", user.id, details=f"note {note_id}")
            db.commit()
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return note_to_dict(note)


@router.delete("/{note_id}")
def delete_note(note_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    note = db.get(Note, note_id)
    if note is None or note.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    db.delete(note)
    db.commit()
    return {"ok": True}
