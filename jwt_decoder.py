#!/usr/bin/env python3
"""
JWT Token Decoder - Extract account details
"""
import base64
import json

def decode_jwt_payload(token):
    """Decode JWT payload without verification"""
    try:
        # Split token
        parts = token.split('.')
        if len(parts) != 3:
            return None
            
        # Decode payload (add padding if needed)
        payload_b64 = parts[1]
        payload_b64 += '=' * (4 - len(payload_b64) % 4)  # Add padding
        
        payload_bytes = base64.b64decode(payload_b64)
        payload = json.loads(payload_bytes)
        
        return payload
        
    except Exception as e:
        print(f"JWT decode error: {e}")
        return None

# Account A (Original)
token_a = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJnbWduLmFpL2FjY2VzcyIsImRhdGEiOnsidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsImNsaWVudF9pZCI6ImdtZ25fd2ViXzIwMjYwNzA5LTE5MjAtZjAxYjdlZSIsImRldmljZV9pZCI6ImFjZjg5OGM3LTUwNjMtNGQwZi1iOTkyLWQxZTVkNTY4NDA5ZSIsImZhdGhlcl9pZCI6ImIwZTE1ZjAwLWFkM2YtNDEzNS05N2IxLWI1ZmM2N2Q2M2YyZCIsImZpbmdlcnByaW50IjoidjFmMTYwODU4OWNmZDU3Yjk1MDQzNDVhYTgyZGNlYTQxMiIsImFwcCI6ImdtZ24iLCJwbGF0Zm9ybSI6IndlYiJ9LCJleHAiOjE3ODM2MzAxOTEsImlhdCI6MTc4MzYyODM5MSwiaXNzIjoiZ21nbi5haS9zaWduZXIiLCJqdGkiOiI5YTU3ZjkyNC1iYmVkLTRkMGUtYTE2Yy01NTJmYzkyYzZhMWEiLCJuYmYiOjE3ODM2MjgzOTEsInN1YiI6ImdtZ24uYWkvYWNjZXNzIiwidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsInZlciI6IjEuMCJ9.9suRWsbWuMEYXuxF899IsSEZWrVGkVmgoMdQw1SJ9oxWSNwbbtShl84xV9m2lkdGwvRY1jm9AywgsZA6NVqhmg"

# Account B (New)  
token_b = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJnbWduLmFpL2FjY2VzcyIsImRhdGEiOnsidXNlcl9pZCI6ImQ3ZmQxMmY3LTY4MGYtNGEzMi05YzY5LTcwZmNkZTU0NWQ3YSIsImNsaWVudF9pZCI6ImdtZ25fd2ViXzIwMjYwNzA5LTE5MjAtZjAxYjdlZSIsImRldmljZV9pZCI6ImFjZjg5OGM3LTUwNjMtNGQwZi1iOTkyLWQxZTVkNTY4NDA5ZSIsImZhdGhlcl9pZCI6ImRkZTE4M2U4LWZhYWMtNDExMi1hYmYzLTc5YjQzYTg2Zjg5NCIsImZpbmdlcnByaW50IjoidjFmMTYwODU4OWNmZDU3Yjk1MDQzNDVhYTgyZGNlYTQxMiIsImFwcCI6ImdtZ24iLCJwbGF0Zm9ybSI6IndlYiJ9LCJleHAiOjE3ODM2MzIwNDIsImlhdCI6MTc4MzYzMDI0MiwiaXNzIjoiZ21nbi5haS9zaWduZXIiLCJqdGkiOiJmM2YyODdlNS0wNjRiLTQwNTQtOGJkOS04NzZhM2UzYzIwNDgiLCJuYmYiOjE3ODM2MzAyNDIsInN1YiI6ImdtZ24uYWkvYWNjZXNzIiwidXNlcl9pZCI6ImQ3ZmQxMmY3LTY4MGYtNGEzMi05YzY5LTcwZmNkZTU0NWQ3YSIsInZlciI6IjEuMCJ9.t_48ECT1BKGkubeCtilMkiFAHiizHBDgMW-z2qrxK-5Iupqga9MsbQcTchDsO5k1coQPtGS4_-FA-7l6dGqJxg"

print("🔥 ACCOUNT DETAILS EXTRACTED")
print("=" * 80)

print("\n📊 ACCOUNT A (Original):")
payload_a = decode_jwt_payload(token_a)
if payload_a:
    print(f"   User ID: {payload_a['data']['user_id']}")
    print(f"   Father ID: {payload_a['data']['father_id']}")  
    print(f"   Device ID: {payload_a['data']['device_id']}")
    print(f"   Token expires: {payload_a['exp']} (timestamp)")

print("\n📊 ACCOUNT B (New):")
payload_b = decode_jwt_payload(token_b)
if payload_b:
    print(f"   User ID: {payload_b['data']['user_id']}")
    print(f"   Father ID: {payload_b['data']['father_id']}")
    print(f"   Device ID: {payload_b['data']['device_id']}")
    print(f"   Token expires: {payload_b['exp']} (timestamp)")

print("\n🎯 ATTACK PLAN:")
print("   1. Use Account A to bind Account B's wallet to Account A's referral code")
print("   2. Verify with Account B that wallet is bound to Account A")
print("   3. Scale up to whale wallets using same method")
print("\n💰 Ready to build the exploit!")