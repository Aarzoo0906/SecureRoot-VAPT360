from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128  # Argon2 handles long inputs; cap to bound request size.


class RegisterRequest(BaseModel):
    """Public registration. Deliberately has no `role` field: extra keys are
    rejected so a client cannot smuggle one in."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=255)
    full_name: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("full_name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("full_name must not be blank")
        return value

    @field_validator("password")
    @classmethod
    def _password_not_trivial(cls, value: str) -> str:
        if value.strip() != value or value.isspace():
            raise ValueError("password must not start or end with whitespace")
        if value.lower() == value and value.isalpha():
            raise ValueError("password must contain more than lowercase letters")
        return value


class PasswordChangeRequest(BaseModel):
    """Signed-in user changes their own password. Same rules as registration."""

    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)
    new_password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("new_password")
    @classmethod
    def _new_password_not_trivial(cls, value: str) -> str:
        return RegisterRequest._password_not_trivial(value)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=255)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Lifetime in seconds")
