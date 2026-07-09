#!/usr/bin/env python3
import json
import base64

def decode_jwt(token):
    """Decode JWT token without verification"""
    parts = token.split('.')
    if len(parts) != 3:
        return None
    
    # Decode header and payload
    header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
    
    return {
        'header': header,
        'payload': payload
    }

# Fresh token
token = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJnbWduLmFpL2FjY2VzcyIsImRhdGEiOnsidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsImNsaWVudF9pZCI6ImdtZ25fd2ViXzIwMjYwNzA5LTE5MjAtZjAxYjdlZSIsImRldmljZV9pZCI6ImFjZjg5OGM3LTUwNjMtNGQwZi1iOTkyLWQxZTVkNTY4NDA5ZSIsImZhdGhlcl9pZCI6ImIwZTE1ZjAwLWFkM2YtNDEzNS05N2IxLWI1ZmM2N2Q2M2YyZCIsImZpbmdlcnByaW50IjoidjFmMTYwODU4OWNmZDU3Yjk1MDQzNDVhYTgyZGNlYTQxMiIsImFwcCI6ImdtZ24iLCJwbGF0Zm9ybSI6IndlYiJ9LCJleHAiOjE3ODM2MzAxOTEsImlhdCI6MTc4MzYyODM5MSwiaXNzIjoiZ21nbi5haS9zaWduZXIiLCJqdGkiOiI5YTU3ZjkyNC1iYmVkLTRkMGUtYTE2Yy01NTJmYzkyYzZhMWEiLCJuYmYiOjE7ODM2MjgzOTEsInN1YiI6ImdtZ24uYWkvYWNjZXNzIiwidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsInZlciI6IjEuMCJ9.9suRWsbWuMEYXuxF899IsSEZWrVGkVmgoMdQw1SJ9oxWSNwbbtShl84xV9m2lkdGwvRY1jm9AywgsZA6NVqhmg"

decoded = decode_jwt(token)
print("Fresh Token Analysis:")
print("=" * 50)
print(json.dumps(decoded, indent=2))

# Check expiry
import time
current_time = int(time.time())
exp_time = decoded['payload']['exp']
time_remaining = exp_time - current_time

print(f"\nToken Status:")
print(f"Current time: {current_time}")
print(f"Expires at: {exp_time}")
print(f"Time remaining: {time_remaining} seconds ({time_remaining/60:.1f} minutes)")
print(f"Valid: {'YES' if time_remaining > 0 else 'NO'}")