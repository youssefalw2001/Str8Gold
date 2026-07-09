#!/usr/bin/env python3
"""
Get the real referral code for Jack's account
"""
import asyncio
import aiohttp
import json


async def get_referral_code():
    # Fresh token
    token = 'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJnbWduLmFpL2FjY2VzcyIsImRhdGEiOnsidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsImNsaWVudF9pZCI6ImdtZ25fd2ViXzIwMjYwNzA5LTE5MjAtZjAxYjdlZSIsImRldmljZV9pZCI6ImFjZjg5OGM3LTUwNjMtNGQwZi1iOTkyLWQxZTVkNTY4NDA5ZSIsImZhdGhlcl9pZCI6ImVkNDZmMThiLTIwOTItNDc5OC1hNzNjLTFiZjQ5NTU3MzJkMCIsImZpbmdlcnByaW50IjoidjFmMTYwODU4OWNmZDU3Yjk1MDQzNDVhYTgyZGNlYTQxMiIsImFwcCI6ImdtZ24iLCJwbGF0Zm9ybSI6IndlYiJ9LCJleHAiOjE3ODM2MzI5MDAsImlhdCI6MTc4MzYzMTEwMCwiaXNzIjoiZ21nbi5haS9zaWduZXIiLCJqdGkiOiI3NTRmZDEzZS1iNTUzLTQ1OGEtYTY5ZC01OWZjYzVmZTdhNDQiLCJuYmYiOjE3ODM2MzExMDAsInN1YiI6ImdtZ24uYWkvYWNjZXNzIiwidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsInZlciI6IjEuMCJ9.N2qAq1bP0BGzyXzFq-kw3MuQRLuzS7wx0Nvn_8o4Mc6HyJm5oE5YVnksqwKNiSG2lgaoopJw7YGqg_MQKnsNWg'
    
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Accept': 'application/json, text/plain, */*',
        'Content-Type': 'application/json',
        'Authorization': f'Bearer {token}',
        'Origin': 'https://gmgn.ai',
        'Referer': 'https://gmgn.ai/',
    }
    
    base_url = "https://gmgn.ai"
    
    # Endpoints that might contain referral code info
    referral_endpoints = [
        "/defi/quotation/v1/invite/get_user_invitation_info_list",
        "/defi/quotation/v1/invite/get_tg_invitation_info_list", 
        "/rebate/api/v1/statistic/wallet/total",
        "/tapi/v1/profile/get_user_info",
        "/tapi/v1/profile",
        "/api/v1/user/profile",
        "/defi/quotation/v1/invite/get_invitation_code",
        "/rebate/api/v1/invite/get_invite_code"
    ]
    
    session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30))
    
    print("🔍 SEARCHING FOR REAL REFERRAL CODE")
    print("="*50)
    
    try:
        for endpoint in referral_endpoints:
            try:
                print(f"\\nTesting: {endpoint}")
                
                url = base_url + endpoint
                async with session.get(url, headers=headers) as resp:
                    response_text = await resp.text()
                    
                    print(f"   Status: {resp.status}")
                    
                    if resp.status == 200:
                        print(f"   Response: {response_text}")
                        
                        # Look for referral/invite codes in response
                        try:
                            data = json.loads(response_text)
                            
                            # Check various possible fields for referral codes
                            possible_fields = ['invite_code', 'referral_code', 'code', 'invitation_code']
                            
                            def find_codes(obj, path=""):
                                codes = []
                                if isinstance(obj, dict):
                                    for key, value in obj.items():
                                        if any(field in key.lower() for field in possible_fields):
                                            codes.append(f"{path}.{key}: {value}")
                                        codes.extend(find_codes(value, f"{path}.{key}"))
                                elif isinstance(obj, list):
                                    for i, item in enumerate(obj):
                                        codes.extend(find_codes(item, f"{path}[{i}]"))
                                return codes
                            
                            found_codes = find_codes(data)
                            if found_codes:
                                print(f"   🎯 FOUND POTENTIAL CODES:")
                                for code in found_codes:
                                    print(f"      {code}")
                                    
                        except json.JSONDecodeError:
                            # Look for code patterns in raw text
                            import re
                            codes = re.findall(r'[A-Za-z0-9]{6,12}', response_text)
                            if codes:
                                print(f"   🔍 Potential codes in text: {codes}")
                    else:
                        print(f"   Error: {response_text[:100]}...")
                        
            except Exception as e:
                print(f"   Exception: {e}")
                continue
                
    finally:
        await session.close()
    
    print(f"\\n💡 JACK - Check your gmgn.ai account for:")
    print(f"   - Profile page referral section") 
    print(f"   - Invite/Referral menu")
    print(f"   - Any invite links you can generate")


if __name__ == "__main__":
    asyncio.run(get_referral_code())