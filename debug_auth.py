#!/usr/bin/env python3
"""
Debug gmgn.ai authentication and API structure
"""
import asyncio
import aiohttp
import json


async def debug_gmgn_auth():
    token = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJnbWduLmFpL2FjY2VzcyIsImRhdGEiOnsidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsImNsaWVudF9pZCI6ImdtZ25fd2ViXzIwMjYwNzA5LTE5MjAtZjAxYjdlZSIsImRldmljZV9pZCI6ImFjZjg5OGM3LTUwNjMtNGQwZi1iOTkyLWQxZTVkNTY4NDA5ZSIsImZhdGhlcl9pZCI6ImIwZTE1ZjAwLWFkM2YtNDEzNS05N2IxLWI1ZmM2N2Q2M2YyZCIsImZpbmdlcnByaW50IjoidjFmMTYwODU4OWNmZDU3Yjk1MDQzNDVhYTgyZGNlYTQxMiIsImFwcCI6ImdtZ24iLCJwbGF0Zm9ybSI6IndlYiJ9LCJleHAiOjE3ODM2MjcwOTMsImlhdCI6MTc4MzYyNTI5MywiaXNzIjoiZ21nbi5haS9zaWduZXIiLCJqdGkiOiJmMzAyMjk1Zi0wYTBiLTQyODQtYTI3Yi0yZDZhNzRlMmU2NWUiLCJuYmYiOjE3ODM2MjUyOTMsInN1YiI6ImdtZ24uYWkvYWNjZXNzIiwidXNlcl9pZCI6IjAwZGFlODcwLTg0OTAtNGQxOS1iZmMwLTM5Y2U0OWU5MDZiNSIsInZlciI6IjEuMCJ9.WTUgXEIzm_TCxKv0WVQqPpFBqO0qplbFu9ENVKQ0z9ICoiabbb86cd3yMIflz9JLlFfUTCMog-8G9ttH4Fa64w"
    
    # Different authentication methods to try
    auth_methods = [
        {'Authorization': f'Bearer {token}'},
        {'Authorization': token},
        {'access-token': token},
        {'X-Access-Token': token},
        {'token': token}
    ]
    
    # Different base URLs to try
    base_urls = [
        'https://gmgn.ai',
        'https://api.gmgn.ai', 
        'https://app.gmgn.ai',
        'https://backend.gmgn.ai'
    ]
    
    # Different endpoint patterns
    endpoints = [
        '/',
        '/api',
        '/api/v1',
        '/api/v1/user',
        '/api/v1/user/me',
        '/api/v1/profile',
        '/api/user',
        '/api/user/me',
        '/api/profile',
        '/user/me',
        '/profile',
        '/me',
        '/health',
        '/status'
    ]
    
    print("🔍 Testing gmgn.ai authentication methods...")
    
    for base_url in base_urls:
        print(f"\n🌐 Testing base URL: {base_url}")
        
        for auth_method in auth_methods:
            headers = {
                **auth_method,
                'Content-Type': 'application/json',
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'application/json, text/plain, */*'
            }
            
            print(f"  🔑 Auth method: {list(auth_method.keys())[0]}")
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                for endpoint in endpoints:
                    try:
                        url = base_url + endpoint
                        async with session.get(url, headers=headers) as resp:
                            data = await resp.text()
                            
                            if resp.status != 404:  # Skip 404s
                                print(f"    ✅ {endpoint}: {resp.status} ({len(data)} bytes)")
                                
                                # Show response preview for successful requests
                                if 200 <= resp.status < 300:
                                    print(f"       Preview: {data[:200]}...")
                                elif resp.status in [401, 403]:
                                    print(f"       Auth issue: {data[:100]}...")
                                    
                    except Exception as e:
                        if "timeout" not in str(e).lower():
                            print(f"    ❌ {endpoint}: {e}")
                        
            await asyncio.sleep(0.5)  # Rate limiting
            
    print(f"\n🔍 Testing without authentication (to find public endpoints)...")
    
    # Test without auth to see what's publicly accessible
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
        for base_url in base_urls:
            for endpoint in endpoints:
                try:
                    url = base_url + endpoint
                    async with session.get(url) as resp:
                        if resp.status != 404:
                            data = await resp.text()
                            print(f"{base_url}{endpoint}: {resp.status}")
                            if 200 <= resp.status < 300:
                                print(f"  Public access: {data[:150]}...")
                except:
                    continue


asyncio.run(debug_gmgn_auth())