# SecureShield - RBAC API

A Python FastAPI backend that implements authentication with JWT, secure password hashing with bcrypt, token revocation through blacklisting, and role-based access control.

## Features

- Register users with bcrypt-hashed passwords
- Login and receive a JWT access token
- Validate JWTs on protected routes
- User/Admin role-based authorization
- Logout using token blacklisting
- Log every 403 Forbidden attempt to `security.log`
- SQLite database storage

## Project Structure

```txt
SecureShield_Project/
├── main.py
├── requirements.txt
├── README.md
├── report.md
├── demo_script.md
└── test_requests.http
```

## Installation

```bash
python -m venv venv
source venv/bin/activate      # macOS/Linux
# venv\\Scripts\\activate     # Windows

pip install -r requirements.txt
```

## Run the API

```bash
uvicorn main:app --reload
```

Open the API docs:

```txt
http://127.0.0.1:8000/docs
```

## API Endpoints

| Method | Endpoint | Access | Description |
|---|---|---|---|
| GET | `/` | Public | Home route |
| POST | `/register` | Public | Create user or admin |
| POST | `/login` | Public | Login and receive JWT |
| GET | `/profile` | User + Admin | View profile |
| POST | `/logout` | User + Admin | Blacklist current JWT |
| DELETE | `/user/{id}` | Admin only | Delete a user |

## Quick Test Flow

### 1. Register a normal user

```bash
curl -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"student","password":"password123","role":"user"}'
```

### 2. Register an admin

```bash
curl -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123","role":"admin"}'
```

### 3. Login as normal user

```bash
curl -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"student","password":"password123"}'
```

Copy the returned `access_token`.

### 4. Access profile

```bash
curl -X GET http://127.0.0.1:8000/profile \
  -H "Authorization: Bearer USER_TOKEN_HERE"
```

### 5. Try admin route as normal user

```bash
curl -X DELETE http://127.0.0.1:8000/user/1 \
  -H "Authorization: Bearer USER_TOKEN_HERE"
```

Expected result:

```json
{
  "detail": "Access denied: admin role required"
}
```

A 403 attempt will be logged in `security.log`.

### 6. Login as admin and delete a user

```bash
curl -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}'
```

Then:

```bash
curl -X DELETE http://127.0.0.1:8000/user/1 \
  -H "Authorization: Bearer ADMIN_TOKEN_HERE"
```

### 7. Logout

```bash
curl -X POST http://127.0.0.1:8000/logout \
  -H "Authorization: Bearer TOKEN_HERE"
```

After logout, using the same token again should return:

```json
{
  "detail": "Token has been revoked. Please login again."
}
```

## JWT Tamper Test

1. Copy a token from `/login`.
2. Paste it into jwt.io.
3. Change the payload role from `user` to `admin`.
4. Copy the modified token.
5. Try using it on `DELETE /user/{id}`.
6. The server should reject it with `Invalid token or signature` because the modified token was not signed with the server secret key.

## Important Security Note

The default `SECRET_KEY` in `main.py` is for local testing only. For real deployment, set it as an environment variable:

```bash
export SECRET_KEY="your-long-random-secret-key"
```
