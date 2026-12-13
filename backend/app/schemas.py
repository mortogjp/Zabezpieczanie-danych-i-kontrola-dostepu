from pydantic import BaseModel, EmailStr, Field, field_validator

from .security import COMMON_PASSWORDS


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def password_policy(cls, value: str) -> str:
        if value.lower() in COMMON_PASSWORDS:
            raise ValueError("Password is too common")
        if not any(c.isdigit() for c in value) or not any(c.isalpha() for c in value):
            raise ValueError("Password must contain letters and digits")
        return value


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class NoteIn(BaseModel):
    content: str = Field(min_length=1, max_length=1000)


class RoleIn(BaseModel):
    role: str = Field(pattern="^(user|admin)$")
