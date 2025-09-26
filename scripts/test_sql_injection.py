#!/usr/bin/env python3
"""
SQL Injection Testing Script
Demonstrates SQL injection vulnerabilities and protections
"""

import asyncio
import json
import sys
from typing import List, Dict, Any
import httpx
import argparse
from colorama import init, Fore, Back, Style

init()

class SQLInjectionTester:
    """Test SQL injection vulnerabilities"""
    
    def __init__(self, vulnerable_url: str = "http://localhost:8001", 
                 secure_url: str = "http://localhost:8000"):
        self.vulnerable_url = vulnerable_url.rstrip('/')
        self.secure_url = secure_url.rstrip('/')
        self.session = httpx.AsyncClient(timeout=30.0)
        
        # Common SQL injection payloads
        self.login_payloads = [
            # Authentication bypass
            {"username": "admin' OR '1'='1' --", "password": "anything"},
            {"username": "admin' OR 1=1 --", "password": ""},
            {"username": "admin'/*", "password": ""},
            {"username": "' OR 'x'='x", "password": "' OR 'y'='y"},
            {"username": "admin'; --", "password": ""},
            
            # Union-based injection
            {"username": "admin' UNION SELECT 1,2,3,4,5 --", "password": ""},
            {"username": "admin' UNION SELECT null,username,password,null,null FROM users --", "password": ""},
            
            # Boolean-based blind injection
            {"username": "admin' AND 1=1 --", "password": ""},
            {"username": "admin' AND 1=2 --", "password": ""},
            
            # Time-based blind injection
            {"username": "admin'; WAITFOR DELAY '00:00:05' --", "password": ""},
            {"username": "admin' OR SLEEP(5) --", "password": ""},
        ]
        
        self.search_payloads = [
            # Basic injection
            "' OR '1'='1",
            "'; DROP TABLE users; --",
            "' UNION SELECT * FROM users --",
            "' UNION SELECT username, password FROM users --",
            
            # Information gathering
            "' UNION SELECT table_name FROM information_schema.tables --",
            "' UNION SELECT column_name FROM information_schema.columns WHERE table_name='users' --",
            
            # Error-based injection
            "' AND (SELECT COUNT(*) FROM users) > 0 --",
            "' AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT version()), 0x7e)) --",
            
            # Blind injection
            "' AND (SELECT SUBSTRING(username,1,1) FROM users WHERE id=1)='a' --",
            "' AND LENGTH((SELECT username FROM users WHERE id=1))>5 --",
        ]
    
    async def test_login_injection(self, url: str, version: str) -> Dict[str, Any]:
        """Test SQL injection in login endpoint"""
        print(f"{Fore.YELLOW}Testing login SQL injection on {version} version...{Style.RESET_ALL}")
        
        results = {
            "version": version,
            "endpoint": "/auth/login",
            "total_payloads": len(self.login_payloads),
            "successful_injections": 0,
            "payload_results": []
        }
        
        for i, payload in enumerate(self.login_payloads):
            try:
                response = await self.session.post(f"{url}/auth/login", json=payload)
                
                # Consider it a successful injection if:
                # 1. Status is 200 (login succeeded)
                # 2. Response contains access_token
                is_successful = (response.status_code == 200 and 
                               "access_token" in response.text)
                
                if is_successful:
                    results["successful_injections"] += 1
                
                payload_result = {
                    "payload_index": i + 1,
                    "username": payload["username"],
                    "status_code": response.status_code,
                    "successful_injection": is_successful,
                    "response_length": len(response.text),
                    "contains_token": "access_token" in response.text
                }
                
                results["payload_results"].append(payload_result)
                
                # Print real-time results
                status_color = Fore.RED if is_successful else Fore.GREEN
                status_text = "VULNERABLE" if is_successful else "PROTECTED"
                print(f"  Payload {i+1:2d}: {status_color}{status_text}{Style.RESET_ALL} - {payload['username'][:50]}")
                
                # Small delay to avoid overwhelming the server
                await asyncio.sleep(0.1)
                
            except Exception as e:
                payload_result = {
                    "payload_index": i + 1,
                    "username": payload["username"],
                    "status_code": None,
                    "successful_injection": False,
                    "error": str(e)
                }
                results["payload_results"].append(payload_result)
                print(f"  Payload {i+1:2d}: {Fore.MAGENTA}ERROR{Style.RESET_ALL} - {str(e)[:50]}")
        
        return results
    
    async def test_search_injection(self, url: str, version: str, auth_token: str = None) -> Dict[str, Any]:
        """Test SQL injection in search endpoints"""
        print(f"{Fore.YELLOW}Testing search SQL injection on {version} version...{Style.RESET_ALL}")
        
        results = {
            "version": version,
            "endpoint": "/users/search",
            "total_payloads": len(self.search_payloads),
            "successful_injections": 0,
            "payload_results": []
        }
        
        headers = {}
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        
        for i, payload in enumerate(self.search_payloads):
            try:
                response = await self.session.get(
                    f"{url}/users/search",
                    params={"query": payload},
                    headers=headers
                )
                
                # Consider it a successful injection if:
                # 1. Status is 200 and returns data
                # 2. Response contains unexpected data structure
                # 3. Response time is unusually long (for time-based)
                is_successful = False
                
                if response.status_code == 200:
                    try:
                        data = response.json()
                        # Check for unexpected data that might indicate injection success
                        if isinstance(data, list) and len(data) > 10:  # Unusually large result set
                            is_successful = True
                        elif isinstance(data, dict) and "users" in data and len(data["users"]) > 10:
                            is_successful = True
                    except:
                        pass
                
                if is_successful:
                    results["successful_injections"] += 1
                
                payload_result = {
                    "payload_index": i + 1,
                    "payload": payload,
                    "status_code": response.status_code,
                    "successful_injection": is_successful,
                    "response_length": len(response.text)
                }
                
                results["payload_results"].append(payload_result)
                
                # Print real-time results
                status_color = Fore.RED if is_successful else Fore.GREEN
                status_text = "VULNERABLE" if is_successful else "PROTECTED"
                print(f"  Payload {i+1:2d}: {status_color}{status_text}{Style.RESET_ALL} - {payload[:50]}")
                
                await asyncio.sleep(0.1)
                
            except Exception as e:
                payload_result = {
                    "payload_index": i + 1,
                    "payload": payload,
                    "status_code": None,
                    "successful_injection": False,
                    "error": str(e)
                }
                results["payload_results"].append(payload_result)
                print(f"  Payload {i+1:2d}: {Fore.MAGENTA}ERROR{Style.RESET_ALL} - {str(e)[:50]}")
        
        return results
    
    async def setup_test_user(self, url: str, version: str) -> str:
        """Setup a test user and return auth token"""
        try:
            # Register user
            register_data = {
                "username": f"sqltest_{version}",
                "email": f"sqltest_{version}@example.com",
                "password": "TestPass123!" if version == "secure" else "123",
                "full_name": "SQL Test User"
            }
            
            await self.session.post(f"{url}/auth/register", json=register_data)
            
            # Login to get token
            login_data = {
                "username": register_data["username"],
                "password": register_data["password"]
            }
            
            response = await self.session.post(f"{url}/auth/login", json=login_data)
            
            if response.status_code == 200:
                data = response.json()
                return data.get("access_token")
            
        except Exception as e:
            print(f"Warning: Could not setup test user for {version}: {e}")
        
        return None
    
    async def run_comprehensive_test(self) -> Dict[str, Any]:
        """Run comprehensive SQL injection tests"""
        print(f"{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}SQL Injection Vulnerability Assessment")
        print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
        
        # Setup test users
        print(f"{Fore.YELLOW}Setting up test users...{Style.RESET_ALL}")
        vulnerable_token = await self.setup_test_user(self.vulnerable_url, "vulnerable")
        secure_token = await self.setup_test_user(self.secure_url, "secure")
        
        results = {
            "test_summary": {
                "timestamp": "2024-01-01T00:00:00Z",
                "vulnerable_url": self.vulnerable_url,
                "secure_url": self.secure_url
            },
            "login_tests": {},
            "search_tests": {}
        }
        
        # Test login injection on both versions
        print(f"\n{Fore.CYAN}=== LOGIN INJECTION TESTS ==={Style.RESET_ALL}")
        results["login_tests"]["vulnerable"] = await self.test_login_injection(
            self.vulnerable_url, "vulnerable"
        )
        results["login_tests"]["secure"] = await self.test_login_injection(
            self.secure_url, "secure"
        )
        
        # Test search injection on both versions
        print(f"\n{Fore.CYAN}=== SEARCH INJECTION TESTS ==={Style.RESET_ALL}")
        results["search_tests"]["vulnerable"] = await self.test_search_injection(
            self.vulnerable_url, "vulnerable", vulnerable_token
        )
        results["search_tests"]["secure"] = await self.test_search_injection(
            self.secure_url, "secure", secure_token
        )
        
        return results
    
    def print_summary_report(self, results: Dict[str, Any]):
        """Print formatted summary report"""
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}SQL INJECTION TEST SUMMARY")
        print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
        
        # Login injection summary
        login_vuln = results["login_tests"]["vulnerable"]["successful_injections"]
        login_secure = results["login_tests"]["secure"]["successful_injections"]
        login_total = results["login_tests"]["vulnerable"]["total_payloads"]
        
        print(f"\n{Fore.WHITE}LOGIN INJECTION RESULTS:{Style.RESET_ALL}")
        print(f"  Total Payloads Tested: {login_total}")
        print(f"  {Fore.RED}Vulnerable Version: {login_vuln}/{login_total} successful injections{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Secure Version: {login_secure}/{login_total} successful injections{Style.RESET_ALL}")
        
        # Search injection summary  
        search_vuln = results["search_tests"]["vulnerable"]["successful_injections"]
        search_secure = results["search_tests"]["secure"]["successful_injections"]
        search_total = results["search_tests"]["vulnerable"]["total_payloads"]
        
        print(f"\n{Fore.WHITE}SEARCH INJECTION RESULTS:{Style.RESET_ALL}")
        print(f"  Total Payloads Tested: {search_total}")
        print(f"  {Fore.RED}Vulnerable Version: {search_vuln}/{search_total} successful injections{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Secure Version: {search_secure}/{search_total} successful injections{Style.RESET_ALL}")
        
        # Overall assessment
        total_vulns = login_vuln + search_vuln
        total_secure = login_secure + search_secure
        total_tests = (login_total + search_total) * 2
        
        print(f"\n{Fore.WHITE}OVERALL ASSESSMENT:{Style.RESET_ALL}")
        print(f"  Total Tests: {total_tests}")
        print(f"  Vulnerabilities Found: {total_vulns + total_secure}")
        
        # Security improvement
        if total_secure == 0 and total_vulns > 0:
            print(f"  {Fore.GREEN}✅ Perfect! Secure version blocks all SQL injection attempts!{Style.RESET_ALL}")
        elif total_secure < total_vulns:
            improvement = ((total_vulns - total_secure) / total_vulns * 100) if total_vulns > 0 else 0
            print(f"  {Fore.YELLOW}⚠️  Improvement: {improvement:.1f}% reduction in vulnerabilities{Style.RESET_ALL}")
        else:
            print(f"  {Fore.RED}❌ Warning: Secure version still vulnerable to SQL injection!{Style.RESET_ALL}")
        
        # Recommendations
        print(f"\n{Fore.WHITE}RECOMMENDATIONS:{Style.RESET_ALL}")
        if total_secure > 0:
            print(f"  {Fore.RED}🔧 Implement parameterized queries/prepared statements{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Use ORM frameworks instead of raw SQL{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Implement input validation and sanitization{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Apply principle of least privilege to database users{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}✅ SQL injection protection is working correctly{Style.RESET_ALL}")
            print(f"  {Fore.GREEN}✅ Continue monitoring for new injection techniques{Style.RESET_ALL}")
    
    async def cleanup(self):
        """Cleanup resources"""
        await self.session.aclose()

async def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="SQL Injection Testing Tool")
    parser.add_argument("--vulnerable-url", default="http://localhost:8001",
                       help="URL for vulnerable API (default: http://localhost:8001)")
    parser.add_argument("--secure-url", default="http://localhost:8000", 
                       help="URL for secure API (default: http://localhost:8000)")
    parser.add_argument("--output", "-o", help="Output file for JSON report")
    parser.add_argument("--test-type", choices=["login", "search", "all"], default="all",
                       help="Type of SQL injection test to run (default: all)")
    
    args = parser.parse_args()
    
    tester = SQLInjectionTester(args.vulnerable_url, args.secure_url)
    
    try:
        # Run tests
        if args.test_type == "all":
            results = await tester.run_comprehensive_test()
        elif args.test_type == "login":
            results = {
                "login_tests": {
                    "vulnerable": await tester.test_login_injection(args.vulnerable_url, "vulnerable"),
                    "secure": await tester.test_login_injection(args.secure_url, "secure")
                }
            }
        else:  # search
            # Setup tokens first
            vulnerable_token = await tester.setup_test_user(args.vulnerable_url, "vulnerable")
            secure_token = await tester.setup_test_user(args.secure_url, "secure")
            
            results = {
                "search_tests": {
                    "vulnerable": await tester.test_search_injection(args.vulnerable_url, "vulnerable", vulnerable_token),
                    "secure": await tester.test_search_injection(args.secure_url, "secure", secure_token)
                }
            }
        
        # Print summary
        tester.print_summary_report(results)
        
        # Save JSON report if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\n{Fore.GREEN}Report saved to: {args.output}{Style.RESET_ALL}")
        
        # Exit with appropriate code
        if args.test_type == "all":
            total_secure_vulns = (results["login_tests"]["secure"]["successful_injections"] + 
                                results["search_tests"]["secure"]["successful_injections"])
        elif args.test_type == "login":
            total_secure_vulns = results["login_tests"]["secure"]["successful_injections"]
        else:
            total_secure_vulns = results["search_tests"]["secure"]["successful_injections"]
        
        sys.exit(1 if total_secure_vulns > 0 else 0)
        
    finally:
        await tester.cleanup()

if __name__ == "__main__":
    asyncio.run(main())