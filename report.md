# SecureShield Brief Report

## 1. Why Salting is Necessary to Prevent Rainbow Table Attacks

Passwords should never be stored as plain text. If an attacker gains access to a database containing plain text passwords, every account is immediately compromised. Hashing improves security because the system stores a one-way representation of the password instead of the original password.

However, simple hashing alone is not enough. Attackers can use rainbow tables, which are large precomputed lists of common passwords and their hash values. If two users have the same password and the system uses only a basic hash function, they will have the same stored hash. This makes it easier for attackers to compare the stolen hashes with rainbow table entries.

Salting solves this problem by adding a unique random value to each password before hashing it. Because each user gets a different salt, the same password produces a different hash for different users. This makes precomputed rainbow tables ineffective and forces attackers to crack each password individually. In this project, bcrypt automatically generates a salt and stores it as part of the final password hash, making password storage safer.

## 2. Risks of Storing Sensitive Data Inside a JWT Payload

A JWT payload is encoded, not encrypted. This means anyone who has the token can decode it and read the data inside the payload using tools such as jwt.io. For that reason, sensitive information such as passwords, national IDs, credit card numbers, or private personal data should never be stored inside a JWT payload.

JWTs are usually stored by clients and sent with requests in the Authorization header. If a token is stolen through malware, browser storage exposure, network mistakes, or logging errors, the attacker can read the payload and may also use the token until it expires or is revoked. Even though the server can detect tampering through the JWT signature, the signature does not hide the payload contents.

The safer approach is to store only the minimum required identity and authorization claims, such as username, user ID, role, issue time, and expiration time. This follows the principle of least privilege. The server should keep sensitive data in the database and use the JWT only as a temporary proof of authentication.
