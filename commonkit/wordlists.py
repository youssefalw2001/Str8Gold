"""Embedded wordlists for weak-secret bruteforce and common-value probing.

Kept small and high-signal. Not a replacement for a full rockyou pass.
"""
from __future__ import annotations

# JWT weak-secret candidates. Sourced from framework defaults, common
# tutorial values, and known-bad production secrets.
JWT_WEAK_SECRETS: list[str] = [
    "secret", "your-secret", "your-256-bit-secret", "changeme", "change_me",
    "changemenow", "jwt", "jwt_secret", "jwtsecret", "jwt-secret", "jwtSecret",
    "supersecret", "topsecret", "mysecret", "mysecretkey", "mypassword",
    "password", "password123", "pass", "admin", "administrator", "root",
    "test", "testing", "hello", "welcome", "abc123", "123456", "qwerty",
    "letmein", "iloveyou", "monkey", "dragon", "master",
    "1234567890", "0987654321", "qwertyuiop",
    # framework defaults
    "your-secret-key", "django-insecure-key", "flask-secret",
    "rails-secret-key-base", "express-jwt-secret", "keycloak",
    "auth0-signing-key", "cognito-secret",
    # HS256 tutorial "example" secrets that ship in prod
    "example", "sample", "demo", "prod", "development", "staging",
    "api", "api-secret", "api_secret",
    # short byte patterns
    "1234", "12345", "abcd", "abcdef", "a", "aa", "aaaa",
    # base64-y placeholder-looking
    "eyJhbGciOiJIUzI1NiJ9", "TG9yZW1JcHN1bQ==",
    # known compromised leaks
    "hunter2", "P@ssw0rd", "Password1", "Passw0rd",
    "keyboard-cat", "aardvark", "opensesame",
    # NextAuth / Auth.js defaults if unconfigured
    "NEXTAUTH_SECRET", "nextauth", "next-auth",
    # Supabase / PostgREST
    "super-secret-jwt-token-with-at-least-32-characters-long",
    "your-super-secret-jwt-token-with-at-least-32-characters-long",
]

# Common admin path candidates for auth-bypass probing
ADMIN_PATHS: list[str] = [
    "/admin", "/admin/", "/admin/dashboard", "/admin/users", "/admin/api",
    "/administrator", "/wp-admin", "/wp-admin/", "/cpanel",
    "/api/admin", "/api/admin/", "/api/v1/admin", "/api/v2/admin",
    "/api/admin/users", "/api/admin/settings",
    "/admin/console", "/console", "/dashboard", "/manage", "/management",
    "/panel", "/control", "/backend", "/backoffice",
    "/api/users", "/api/user", "/api/me", "/api/profile", "/api/account",
    "/api/settings", "/api/config", "/api/system",
    "/graphql", "/graphiql", "/api/graphql",
    "/swagger", "/swagger-ui", "/swagger.json", "/openapi.json",
    "/api-docs", "/docs", "/redoc",
    "/.well-known/openid-configuration", "/.well-known/jwks.json",
    "/.env", "/.env.local", "/.env.production",
]

# Common CSRF/token/auth header names
AUTH_HEADER_NAMES: list[str] = [
    "Authorization", "X-Auth-Token", "X-Access-Token", "X-Api-Key",
    "X-Session-Token", "Cookie",
]

# X-Forwarded-For style headers used to trick IP-based ACLs
IP_SPOOF_HEADERS: list[str] = [
    "X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP",
    "X-Remote-IP", "X-Remote-Addr", "X-Forwarded-Host",
    "X-Host", "X-Cluster-Client-IP", "Forwarded", "CF-Connecting-IP",
    "True-Client-IP", "X-Original-URL", "X-Rewrite-URL",
]

# Localhost / internal IPs used with the spoof headers
SPOOF_IPS: list[str] = [
    "127.0.0.1", "localhost", "::1", "0.0.0.0",
    "10.0.0.1", "172.16.0.1", "192.168.0.1",
    "169.254.169.254",  # cloud metadata
]

# HTTP verbs to test for verb-tampering
ALL_VERBS: list[str] = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    "TRACE", "CONNECT", "PROPFIND", "MKCOL",
]
