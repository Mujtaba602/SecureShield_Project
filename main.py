import os
import sqlite3
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

# =========================
# Configuration
# =========================
DATABASE_NAME = "secure_shield.db"
SECURITY_LOG_FILE = "security.log"
SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret-key-before-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI(
    title="SecureShield RBAC API",
    description="A Role-Based Access Control API using FastAPI, JWT, bcrypt, and SQLite.",
    version="1.0.0",
)

# Helpful for testing from local frontend tools if needed
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer(auto_error=False)

# =========================
# Security logging
# =========================
logging.basicConfig(
    filename=SECURITY_LOG_FILE,
    level=logging.WARNING,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


def log_unauthorized_attempt(request: Request, username: str = "unknown", role: str = "unknown") -> None:
    """Log every forbidden attempt to security.log."""
    attempted_action = f"{request.method} {request.url.path}"
    client_ip = request.client.host if request.client else "unknown"
    logging.warning(
        "403 Forbidden | user=%s | role=%s | action=%s | ip=%s",
        username,
        role,
        attempted_action,
        client_ip,
    )


# =========================
# Database helpers
# =========================
def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'admin'))
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS token_blacklist (
            token TEXT PRIMARY KEY,
            blacklisted_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


@app.on_event("startup")
def startup_event() -> None:
    init_db()


# =========================
# Pydantic schemas
# =========================
class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6)
    role: str = Field(default="user", pattern="^(user|admin)$")


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int


# =========================
# Password hashing
# =========================
def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


# =========================
# JWT helpers
# =========================
def create_access_token(username: str, role: str, user_id: int) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": username,
        "username": username,
        "role": role,
        "user_id": user_id,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token or signature",
        )


def is_token_blacklisted(token: str) -> bool:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT token FROM token_blacklist WHERE token = ?", (token,))
    result = cursor.fetchone()
    conn.close()
    return result is not None


def blacklist_token(token: str, expires_at: str) -> None:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT OR IGNORE INTO token_blacklist (token, blacklisted_at, expires_at) VALUES (?, ?, ?)",
        (token, datetime.now(timezone.utc).isoformat(), expires_at),
    )
    conn.commit()
    conn.close()


# =========================
# Authentication dependencies
# =========================
def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header. Use: Bearer <token>",
        )

    token = credentials.credentials

    if is_token_blacklisted(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked. Please login again.",
        )

    payload = decode_token(token)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, role FROM users WHERE username = ?", (payload.get("username"),))
    user = cursor.fetchone()
    conn.close()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User no longer exists",
        )

    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "token": token,
        "payload": payload,
    }


def require_admin(request: Request, current_user: dict = Depends(get_current_user)) -> dict:
    if current_user["role"] != "admin":
        log_unauthorized_attempt(
            request=request,
            username=current_user.get("username", "unknown"),
            role=current_user.get("role", "unknown"),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: admin role required",
        )
    return current_user


# =========================
# Routes
# =========================
@app.get("/")
def home() -> dict:
    return {
        "message": "Welcome to SecureShield RBAC API",
        "docs": "/docs",
        "required_routes": ["/register", "/login", "/profile", "/logout", "DELETE /user/{id}"],
    }


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: RegisterRequest) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM users WHERE username = ?", (data.username,))
    existing_user = cursor.fetchone()

    if existing_user:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    password_hash = hash_password(data.password)
    cursor.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (data.username, password_hash, data.role),
    )
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()

    return {
        "message": "User registered successfully",
        "user": {
            "id": user_id,
            "username": data.username,
            "role": data.role,
        },
    }


@app.post("/login", response_model=TokenResponse)
def login(data: LoginRequest) -> TokenResponse:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password_hash, role FROM users WHERE username = ?", (data.username,))
    user = cursor.fetchone()
    conn.close()

    if user is None or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(
        username=user["username"],
        role=user["role"],
        user_id=user["id"],
    )

    return TokenResponse(
        access_token=token,
        expires_in_minutes=ACCESS_TOKEN_EXPIRE_MINUTES,
    )


@app.get("/profile")
def profile(current_user: dict = Depends(get_current_user)) -> dict:
    return {
        "message": "Profile access granted",
        "user": {
            "id": current_user["id"],
            "username": current_user["username"],
            "role": current_user["role"],
        },
    }


@app.post("/logout")
def logout(current_user: dict = Depends(get_current_user)) -> dict:
    payload = current_user["payload"]
    exp_timestamp = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_timestamp, timezone.utc).isoformat() if exp_timestamp else "unknown"

    blacklist_token(current_user["token"], expires_at)

    return {"message": "Logged out successfully. Token has been revoked."}


@app.delete("/user/{user_id}")
def delete_user(user_id: int, admin_user: dict = Depends(require_admin)) -> dict:
    if admin_user["id"] == user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admin cannot delete their own account while authenticated",
        )

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()

    if user is None:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    return {
        "message": "User deleted successfully",
        "deleted_user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
        },
    }
