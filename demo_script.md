# SecureShield Demo Video Script 2–5 Minutes

## 1. Introduction

Hello, this is the SecureShield RBAC API project. It is built with FastAPI and implements secure authentication using bcrypt password hashing, JWT tokens, role-based access control, token blacklisting, and defensive logging.

## 2. Run the Server

Show the terminal:

```bash
uvicorn main:app --reload
```

Open:

```txt
http://127.0.0.1:8000/docs
```

## 3. Successful Login Demo

Register a user:

```json
{
  "username": "student",
  "password": "password123",
  "role": "user"
}
```

Register an admin:

```json
{
  "username": "admin",
  "password": "admin123",
  "role": "admin"
}
```

Login as student:

```json
{
  "username": "student",
  "password": "password123"
}
```

Show the returned JWT access token.

## 4. Access Denied Demo

Copy the student token, click Authorize in Swagger, and enter:

```txt
Bearer STUDENT_TOKEN
```

Try:

```txt
DELETE /user/1
```

Show the response:

```json
{
  "detail": "Access denied: admin role required"
}
```

Explain that this is the expected result because normal users cannot access admin-only routes.

Then open `security.log` and show that the 403 Forbidden attempt was recorded.

## 5. Tamper Test

Copy the student JWT and paste it into jwt.io. Change the payload role from:

```json
"role": "user"
```

to:

```json
"role": "admin"
```

Copy the modified token and try the admin DELETE route again.

Show that the server rejects it with an invalid token/signature error. Explain that the token was edited without being re-signed with the server secret key.

## 6. Logout Demo

Login again, copy the valid token, and call:

```txt
POST /logout
```

Then try using the same token again on `/profile`. Show that the server rejects it because the token has been blacklisted.

## 7. Closing

This project demonstrates secure password storage, JWT authentication, token validation, admin/user role authorization, token revocation, and logging of forbidden access attempts.
