#!/usr/bin/env python3
"""
gmgn.ai API Reconnaissance 
Maps endpoints, discovers referral system structure
"""
import asyncio
import aiohttp
import json
from typing import Dict, List


class GmgnRecon:
    def __init__(self, access_token: str):
        self.token = access_token
        self.base_url = "https://gmgn.ai"
        self.session = None
        
        self.headers = {
            'Authorization': f'Bearer {self.token}',
            'Content-Type': 'application/json',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        # Common API paths to probe
        self.probe_paths = [
            '/api/v1/user/profile',
            '/api/v1/user/me',
            '/api/v1/user/info',
            '/api/user/profile',
            '/api/profile',
            '/api/v1/referral/status',
            '/api/v1/referral/code',
            '/api/v1/referral/stats',
            '/api/v1/referral/link',
            '/api/referral/status', 
            '/api/referral/code',
            '/api/referral/link',
            '/api/v1/wallet/info',
            '/api/v1/wallet/address',
            '/api/v1/wallet/link',
            '/api/wallet/info',
            '/api/wallet/address',
            '/api/v1/user/1',  # Test IDOR directly
            '/api/v1/user/2',
            '/api/v1/user/100',
            '/api/user/1',
            '/api/user/2'
        ]

    async def __aenter__(self):
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10),
            headers=self.headers
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()

    async def probe_endpoint(self, path: str) -> Dict:
        """Probe a single endpoint and return results"""
        url = self.base_url + path
        
        try:
            async with self.session.get(url) as resp:
                body = await resp.text()
                
                return {
                    'path': path,
                    'status': resp.status,
                    'headers': dict(resp.headers),
                    'body_preview': body[:500],
                    'body_size': len(body),
                    'contains_user_id': 'user_id' in body.lower() or 'userid' in body.lower(),
                    'contains_wallet': 'wallet' in body.lower() or '0x' in body,
                    'contains_referral': 'referral' in body.lower() or 'ref_code' in body.lower(),
                    'success': 200 <= resp.status < 300
                }
        except Exception as e:
            return {
                'path': path,
                'error': str(e),
                'success': False
            }

    async def discover_endpoints(self) -> List[Dict]:
        """Discover available API endpoints"""
        print(f"🔍 Probing {len(self.probe_paths)} potential endpoints...")
        
        tasks = [self.probe_endpoint(path) for path in self.probe_paths]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        valid_endpoints = []
        for result in results:
            if isinstance(result, dict) and result.get('success'):
                valid_endpoints.append(result)
                
        return valid_endpoints

    async def test_idor_pattern(self) -> Dict:
        """Test basic IDOR patterns"""
        print("🎯 Testing IDOR patterns...")
        
        idor_tests = []
        
        # Test user ID enumeration
        for user_id in [1, 2, 10, 100, 1000]:
            for pattern in ['/api/v1/user/{id}', '/api/user/{id}', '/api/profile/{id}']:
                path = pattern.replace('{id}', str(user_id))
                result = await self.probe_endpoint(path)
                if result.get('success'):
                    idor_tests.append({
                        'pattern': pattern,
                        'test_id': user_id,
                        'result': result
                    })
                    
        return {'idor_tests': idor_tests}

    async def analyze_referral_system(self) -> Dict:
        """Analyze referral system structure"""
        print("💰 Analyzing referral system...")
        
        referral_endpoints = [
            '/api/v1/referral/me',
            '/api/v1/referral/stats', 
            '/api/v1/referral/code',
            '/api/referral/me',
            '/api/referral/stats'
        ]
        
        referral_data = {}
        for endpoint in referral_endpoints:
            result = await self.probe_endpoint(endpoint)
            if result.get('success'):
                referral_data[endpoint] = result
                
        return referral_data


async def run_recon(access_token: str):
    """Main reconnaissance function"""
    print("🚀 Starting gmgn.ai API reconnaissance")
    
    async with GmgnRecon(access_token) as recon:
        # Discovery phase
        endpoints = await recon.discover_endpoints()
        print(f"✅ Discovered {len(endpoints)} accessible endpoints")
        
        # IDOR testing
        idor_results = await recon.test_idor_pattern()
        
        # Referral analysis
        referral_analysis = await recon.analyze_referral_system()
        
        # Compile results
        results = {
            'timestamp': asyncio.get_event_loop().time(),
            'discovered_endpoints': endpoints,
            'idor_analysis': idor_results,
            'referral_analysis': referral_analysis
        }
        
        # Save results
        with open('gmgn_recon_results.json', 'w') as f:
            json.dump(results, f, indent=2)
            
        print(f"\n📊 RECONNAISSANCE SUMMARY:")
        print(f"   Accessible endpoints: {len(endpoints)}")
        print(f"   Potential IDOR vectors: {len(idor_results.get('idor_tests', []))}")
        print(f"   Referral endpoints found: {len(referral_analysis)}")
        
        # Highlight interesting findings
        print(f"\n🎯 INTERESTING FINDINGS:")
        
        for endpoint in endpoints:
            flags = []
            if endpoint.get('contains_user_id'):
                flags.append('USER_ID')
            if endpoint.get('contains_wallet'):
                flags.append('WALLET')
            if endpoint.get('contains_referral'):
                flags.append('REFERRAL')
                
            if flags:
                print(f"   {endpoint['path']}: {', '.join(flags)}")
                
        print(f"\n📋 Full results saved to gmgn_recon_results.json")


if __name__ == "__main__":
    ACCESS_TOKEN = "YOUR_GMGN_ACCESS_TOKEN_HERE"
    asyncio.run(run_recon(ACCESS_TOKEN))