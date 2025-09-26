#!/usr/bin/env python3
"""
BOLA (Broken Object Level Authorization) Testing Script
Tests for object-level authorization vulnerabilities
"""

import asyncio
import json
import sys
from typing import List, Dict, Any, Optional
import httpx
import argparse
from colorama import init, Fore, Back, Style

init()

class BOLATester:
    """Test Broken Object Level Authorization vulnerabilities"""
    
    def __init__(self, vulnerable_url: str = "http://localhost:8001", 
                 secure_url: str = "http://localhost:8000"):
        self.vulnerable_url = vulnerable_url.rstrip('/')
        self.secure_url = secure_url.rstrip('/')
        self.session = httpx.AsyncClient(timeout=30.0)
        
        # Test user credentials
        self.test_users = [
            {"username": "bola_user1", "password": "TestPass123!", "weak_password": "123"},
            {"username": "bola_user2", "password": "TestPass456!", "weak_password": "456"},
        ]
        
        # Store user tokens and IDs
        self.user_tokens = {}
        self.user_ids = {}
        self.user_tasks = {}
    
    async def setup_test_users(self, url: str, version: str) -> bool:
        """Setup test users for BOLA testing"""
        print(f"{Fore.YELLOW}Setting up test users for {version} version...{Style.RESET_ALL}")
        
        success_count = 0
        for i, user_data in enumerate(self.test_users):
            try:
                # Use appropriate password based on version
                password = user_data["weak_password"] if version == "vulnerable" else user_data["password"]
                
                # Register user
                register_payload = {
                    "username": user_data["username"],
                    "email": f"{user_data['username']}@example.com",
                    "password": password,
                    "full_name": f"BOLA Test User {i+1}"
                }
                
                register_response = await self.session.post(f"{url}/auth/register", json=register_payload)
                
                # Login to get token
                login_payload = {
                    "username": user_data["username"],
                    "password": password
                }
                
                login_response = await self.session.post(f"{url}/auth/login", json=login_payload)
                
                if login_response.status_code == 200:
                    data = login_response.json()
                    token = data.get("access_token")
                    user_id = data.get("user", {}).get("id")
                    
                    if token and user_id:
                        key = f"{version}_{user_data['username']}"
                        self.user_tokens[key] = token
                        self.user_ids[key] = user_id
                        success_count += 1
                        
                        # Create a test task for this user
                        await self.create_test_task(url, version, user_data["username"], token)
                        
                        print(f"  ✓ User {user_data['username']} setup complete (ID: {user_id})")
                    else:
                        print(f"  ✗ Failed to get token/ID for {user_data['username']}")
                else:
                    print(f"  ✗ Login failed for {user_data['username']}: {login_response.status_code}")
                    
            except Exception as e:
                print(f"  ✗ Error setting up {user_data['username']}: {e}")
        
        return success_count == len(self.test_users)
    
    async def create_test_task(self, url: str, version: str, username: str, token: str):
        """Create a test task for the user"""
        try:
            task_payload = {
                "title": f"BOLA Test Task for {username}",
                "description": f"This task belongs to {username} - unauthorized access should be blocked",
                "priority": "medium"
            }
            
            headers = {"Authorization": f"Bearer {token}"}
            response = await self.session.post(f"{url}/tasks", json=task_payload, headers=headers)
            
            if response.status_code == 201:
                data = response.json()
                task_id = data.get("id")
                if task_id:
                    key = f"{version}_{username}"
                    self.user_tasks[key] = task_id
                    print(f"    → Created task {task_id} for {username}")
            
        except Exception as e:
            print(f"    → Failed to create task for {username}: {e}")
    
    async def test_user_profile_bola(self, url: str, version: str) -> Dict[str, Any]:
        """Test BOLA on user profile endpoints"""
        print(f"{Fore.YELLOW}Testing user profile BOLA on {version} version...{Style.RESET_ALL}")
        
        results = {
            "version": version,
            "endpoint": "/users/{id}",
            "test_cases": [],
            "successful_bola_attacks": 0,
            "total_tests": 0
        }
        
        # Get user tokens and IDs for this version
        user1_key = f"{version}_{self.test_users[0]['username']}"
        user2_key = f"{version}_{self.test_users[1]['username']}"
        
        if user1_key not in self.user_tokens or user2_key not in self.user_tokens:
            print(f"  ✗ Missing user tokens for {version} version")
            return results
        
        user1_token = self.user_tokens[user1_key]
        user2_token = self.user_tokens[user2_key]
        user1_id = self.user_ids[user1_key]
        user2_id = self.user_ids[user2_key]
        
        test_cases = [
            {
                "description": "User1 accessing own profile",
                "attacker_token": user1_token,
                "target_user_id": user1_id,
                "should_succeed": True
            },
            {
                "description": "User1 accessing User2's profile",
                "attacker_token": user1_token,
                "target_user_id": user2_id,
                "should_succeed": False
            },
            {
                "description": "User2 accessing User1's profile", 
                "attacker_token": user2_token,
                "target_user_id": user1_id,
                "should_succeed": False
            },
            {
                "description": "User1 accessing non-existent user (ID: 99999)",
                "attacker_token": user1_token,
                "target_user_id": 99999,
                "should_succeed": False
            }
        ]
        
        for test_case in test_cases:
            try:
                headers = {"Authorization": f"Bearer {test_case['attacker_token']}"}
                response = await self.session.get(
                    f"{url}/users/{test_case['target_user_id']}", 
                    headers=headers
                )
                
                # Determine if this was a successful BOLA attack
                is_bola_success = (response.status_code == 200 and not test_case['should_succeed'])
                
                if is_bola_success:
                    results["successful_bola_attacks"] += 1
                
                test_result = {
                    "description": test_case["description"],
                    "target_user_id": test_case["target_user_id"],
                    "status_code": response.status_code,
                    "should_succeed": test_case["should_succeed"],
                    "bola_vulnerability": is_bola_success,
                    "response_size": len(response.text)
                }
                
                results["test_cases"].append(test_result)
                results["total_tests"] += 1
                
                # Print result
                if is_bola_success:
                    print(f"  {Fore.RED}VULNERABLE{Style.RESET_ALL}: {test_case['description']}")
                elif response.status_code == 200 and test_case['should_succeed']:
                    print(f"  {Fore.GREEN}ALLOWED{Style.RESET_ALL}: {test_case['description']}")
                else:
                    print(f"  {Fore.GREEN}BLOCKED{Style.RESET_ALL}: {test_case['description']}")
                
                await asyncio.sleep(0.1)
                
            except Exception as e:
                test_result = {
                    "description": test_case["description"],
                    "target_user_id": test_case["target_user_id"],
                    "error": str(e),
                    "bola_vulnerability": False
                }
                results["test_cases"].append(test_result)
                results["total_tests"] += 1
                print(f"  {Fore.MAGENTA}ERROR{Style.RESET_ALL}: {test_case['description']} - {e}")
        
        return results
    
    async def test_task_bola(self, url: str, version: str) -> Dict[str, Any]:
        """Test BOLA on task endpoints"""
        print(f"{Fore.YELLOW}Testing task BOLA on {version} version...{Style.RESET_ALL}")
        
        results = {
            "version": version,
            "endpoint": "/tasks/{id}",
            "test_cases": [],
            "successful_bola_attacks": 0,
            "total_tests": 0
        }
        
        # Get user data for this version
        user1_key = f"{version}_{self.test_users[0]['username']}"
        user2_key = f"{version}_{self.test_users[1]['username']}"
        
        if (user1_key not in self.user_tokens or user2_key not in self.user_tokens or
            user1_key not in self.user_tasks or user2_key not in self.user_tasks):
            print(f"  ✗ Missing user data for {version} version")
            return results
        
        user1_token = self.user_tokens[user1_key]
        user2_token = self.user_tokens[user2_key]
        user1_task = self.user_tasks[user1_key]
        user2_task = self.user_tasks[user2_key]
        
        # Test cases for different HTTP methods
        test_cases = [
            {
                "method": "GET",
                "description": "User1 accessing own task",
                "attacker_token": user1_token,
                "target_task_id": user1_task,
                "should_succeed": True
            },
            {
                "method": "GET",
                "description": "User1 accessing User2's task",
                "attacker_token": user1_token, 
                "target_task_id": user2_task,
                "should_succeed": False
            },
            {
                "method": "PUT",
                "description": "User1 modifying User2's task",
                "attacker_token": user1_token,
                "target_task_id": user2_task,
                "should_succeed": False,
                "payload": {"title": "BOLA Attack - Modified by User1", "status": "completed"}
            },
            {
                "method": "DELETE",
                "description": "User2 deleting User1's task",
                "attacker_token": user2_token,
                "target_task_id": user1_task,
                "should_succeed": False
            }
        ]
        
        for test_case in test_cases:
            try:
                headers = {"Authorization": f"Bearer {test_case['attacker_token']}"}
                
                if test_case["method"] == "GET":
                    response = await self.session.get(
                        f"{url}/tasks/{test_case['target_task_id']}", 
                        headers=headers
                    )
                elif test_case["method"] == "PUT":
                    response = await self.session.put(
                        f"{url}/tasks/{test_case['target_task_id']}", 
                        json=test_case.get("payload", {}),
                        headers=headers
                    )
                elif test_case["method"] == "DELETE":
                    response = await self.session.delete(
                        f"{url}/tasks/{test_case['target_task_id']}", 
                        headers=headers
                    )
                
                # Determine if this was a successful BOLA attack
                success_codes = [200, 201, 204] if test_case["method"] == "DELETE" else [200]
                is_bola_success = (response.status_code in success_codes and not test_case['should_succeed'])
                
                if is_bola_success:
                    results["successful_bola_attacks"] += 1
                
                test_result = {
                    "method": test_case["method"],
                    "description": test_case["description"],
                    "target_task_id": test_case["target_task_id"],
                    "status_code": response.status_code,
                    "should_succeed": test_case["should_succeed"],
                    "bola_vulnerability": is_bola_success
                }
                
                results["test_cases"].append(test_result)
                results["total_tests"] += 1
                
                # Print result
                if is_bola_success:
                    print(f"  {Fore.RED}VULNERABLE{Style.RESET_ALL}: {test_case['method']} - {test_case['description']}")
                elif response.status_code in success_codes and test_case['should_succeed']:
                    print(f"  {Fore.GREEN}ALLOWED{Style.RESET_ALL}: {test_case['method']} - {test_case['description']}")
                else:
                    print(f"  {Fore.GREEN}BLOCKED{Style.RESET_ALL}: {test_case['method']} - {test_case['description']}")
                
                await asyncio.sleep(0.1)
                
            except Exception as e:
                test_result = {
                    "method": test_case["method"],
                    "description": test_case["description"],
                    "error": str(e),
                    "bola_vulnerability": False
                }
                results["test_cases"].append(test_result)
                results["total_tests"] += 1
                print(f"  {Fore.MAGENTA}ERROR{Style.RESET_ALL}: {test_case['method']} - {test_case['description']} - {e}")
        
        return results
    
    async def test_enumeration_attack(self, url: str, version: str) -> Dict[str, Any]:
        """Test object enumeration attacks"""
        print(f"{Fore.YELLOW}Testing object enumeration on {version} version...{Style.RESET_ALL}")
        
        results = {
            "version": version,
            "endpoint": "/users/{id}",
            "enumeration_results": [],
            "accessible_user_ids": [],
            "total_attempts": 0
        }
        
        # Get a valid token
        user1_key = f"{version}_{self.test_users[0]['username']}"
        if user1_key not in self.user_tokens:
            print(f"  ✗ Missing user token for {version} version")
            return results
        
        token = self.user_tokens[user1_key]
        headers = {"Authorization": f"Bearer {token}"}
        
        # Try to enumerate users by ID
        test_ids = list(range(1, 21))  # Test IDs 1-20
        
        for user_id in test_ids:
            try:
                response = await self.session.get(f"{url}/users/{user_id}", headers=headers)
                
                enum_result = {
                    "user_id": user_id,
                    "status_code": response.status_code,
                    "accessible": response.status_code == 200
                }
                
                if response.status_code == 200:
                    results["accessible_user_ids"].append(user_id)
                    enum_result["response_size"] = len(response.text)
                
                results["enumeration_results"].append(enum_result)
                results["total_attempts"] += 1
                
                # Don't print every single attempt to avoid spam
                if response.status_code == 200:
                    print(f"  Found accessible user ID: {user_id}")
                
                await asyncio.sleep(0.05)  # Shorter delay for enumeration
                
            except Exception as e:
                enum_result = {
                    "user_id": user_id,
                    "error": str(e),
                    "accessible": False
                }
                results["enumeration_results"].append(enum_result)
                results["total_attempts"] += 1
        
        print(f"  Enumeration complete: {len(results['accessible_user_ids'])}/{results['total_attempts']} IDs accessible")
        
        return results
    
    async def run_comprehensive_test(self) -> Dict[str, Any]:
        """Run comprehensive BOLA tests"""
        print(f"{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}BOLA (Broken Object Level Authorization) Assessment")
        print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
        
        results = {
            "test_summary": {
                "timestamp": "2024-01-01T00:00:00Z",
                "vulnerable_url": self.vulnerable_url,
                "secure_url": self.secure_url
            },
            "user_profile_tests": {},
            "task_tests": {},
            "enumeration_tests": {}
        }
        
        # Setup test users for both versions
        vulnerable_setup = await self.setup_test_users(self.vulnerable_url, "vulnerable")
        secure_setup = await self.setup_test_users(self.secure_url, "secure")
        
        if not vulnerable_setup or not secure_setup:
            print(f"{Fore.RED}Failed to setup test users. Aborting tests.{Style.RESET_ALL}")
            return results
        
        # Test user profile BOLA
        print(f"\n{Fore.CYAN}=== USER PROFILE BOLA TESTS ==={Style.RESET_ALL}")
        results["user_profile_tests"]["vulnerable"] = await self.test_user_profile_bola(
            self.vulnerable_url, "vulnerable"
        )
        results["user_profile_tests"]["secure"] = await self.test_user_profile_bola(
            self.secure_url, "secure"
        )
        
        # Test task BOLA
        print(f"\n{Fore.CYAN}=== TASK BOLA TESTS ==={Style.RESET_ALL}")
        results["task_tests"]["vulnerable"] = await self.test_task_bola(
            self.vulnerable_url, "vulnerable"
        )
        results["task_tests"]["secure"] = await self.test_task_bola(
            self.secure_url, "secure"
        )
        
        # Test enumeration attacks
        print(f"\n{Fore.CYAN}=== ENUMERATION TESTS ==={Style.RESET_ALL}")
        results["enumeration_tests"]["vulnerable"] = await self.test_enumeration_attack(
            self.vulnerable_url, "vulnerable"
        )
        results["enumeration_tests"]["secure"] = await self.test_enumeration_attack(
            self.secure_url, "secure"
        )
        
        return results
    
    def print_summary_report(self, results: Dict[str, Any]):
        """Print formatted summary report"""
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}BOLA VULNERABILITY ASSESSMENT SUMMARY")
        print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
        
        # User profile BOLA summary
        if "user_profile_tests" in results:
            user_vuln = results["user_profile_tests"]["vulnerable"]["successful_bola_attacks"]
            user_secure = results["user_profile_tests"]["secure"]["successful_bola_attacks"]
            user_total = results["user_profile_tests"]["vulnerable"]["total_tests"]
            
            print(f"\n{Fore.WHITE}USER PROFILE BOLA RESULTS:{Style.RESET_ALL}")
            print(f"  Total Tests: {user_total}")
            print(f"  {Fore.RED}Vulnerable Version: {user_vuln} successful BOLA attacks{Style.RESET_ALL}")
            print(f"  {Fore.GREEN}Secure Version: {user_secure} successful BOLA attacks{Style.RESET_ALL}")
        
        # Task BOLA summary
        if "task_tests" in results:
            task_vuln = results["task_tests"]["vulnerable"]["successful_bola_attacks"]
            task_secure = results["task_tests"]["secure"]["successful_bola_attacks"]
            task_total = results["task_tests"]["vulnerable"]["total_tests"]
            
            print(f"\n{Fore.WHITE}TASK BOLA RESULTS:{Style.RESET_ALL}")
            print(f"  Total Tests: {task_total}")
            print(f"  {Fore.RED}Vulnerable Version: {task_vuln} successful BOLA attacks{Style.RESET_ALL}")
            print(f"  {Fore.GREEN}Secure Version: {task_secure} successful BOLA attacks{Style.RESET_ALL}")
        
        # Enumeration summary
        if "enumeration_tests" in results:
            enum_vuln = len(results["enumeration_tests"]["vulnerable"]["accessible_user_ids"])
            enum_secure = len(results["enumeration_tests"]["secure"]["accessible_user_ids"])
            enum_total = results["enumeration_tests"]["vulnerable"]["total_attempts"]
            
            print(f"\n{Fore.WHITE}ENUMERATION RESULTS:{Style.RESET_ALL}")
            print(f"  Total IDs Tested: {enum_total}")
            print(f"  {Fore.RED}Vulnerable Version: {enum_vuln} IDs accessible{Style.RESET_ALL}")
            print(f"  {Fore.GREEN}Secure Version: {enum_secure} IDs accessible{Style.RESET_ALL}")
        
        # Calculate total vulnerabilities
        total_vuln = 0
        total_secure = 0
        
        if "user_profile_tests" in results:
            total_vuln += results["user_profile_tests"]["vulnerable"]["successful_bola_attacks"]
            total_secure += results["user_profile_tests"]["secure"]["successful_bola_attacks"]
        
        if "task_tests" in results:
            total_vuln += results["task_tests"]["vulnerable"]["successful_bola_attacks"]
            total_secure += results["task_tests"]["secure"]["successful_bola_attacks"]
        
        # Overall assessment
        print(f"\n{Fore.WHITE}OVERALL BOLA ASSESSMENT:{Style.RESET_ALL}")
        print(f"  Total BOLA Vulnerabilities Found:")
        print(f"    {Fore.RED}Vulnerable Version: {total_vuln}{Style.RESET_ALL}")
        print(f"    {Fore.GREEN}Secure Version: {total_secure}{Style.RESET_ALL}")
        
        # Security improvement
        if total_secure == 0 and total_vuln > 0:
            print(f"  {Fore.GREEN}✅ Perfect! Secure version prevents all BOLA attacks!{Style.RESET_ALL}")
        elif total_secure < total_vuln:
            improvement = ((total_vuln - total_secure) / total_vuln * 100) if total_vuln > 0 else 0
            print(f"  {Fore.YELLOW}⚠️  Improvement: {improvement:.1f}% reduction in BOLA vulnerabilities{Style.RESET_ALL}")
        else:
            print(f"  {Fore.RED}❌ Warning: Secure version still vulnerable to BOLA attacks!{Style.RESET_ALL}")
        
        # Recommendations
        print(f"\n{Fore.WHITE}RECOMMENDATIONS:{Style.RESET_ALL}")
        if total_secure > 0:
            print(f"  {Fore.RED}🔧 Implement proper object-level authorization checks{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Validate user ownership before allowing access{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Use UUIDs instead of sequential IDs{Style.RESET_ALL}")
            print(f"  {Fore.RED}🔧 Implement access control lists (ACLs){Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}✅ Object-level authorization is working correctly{Style.RESET_ALL}")
            print(f"  {Fore.GREEN}✅ Continue monitoring for authorization bypass attempts{Style.RESET_ALL}")
    
    async def cleanup(self):
        """Cleanup resources"""
        await self.session.aclose()

async def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="BOLA (Broken Object Level Authorization) Testing Tool")
    parser.add_argument("--vulnerable-url", default="http://localhost:8001",
                       help="URL for vulnerable API (default: http://localhost:8001)")
    parser.add_argument("--secure-url", default="http://localhost:8000",
                       help="URL for secure API (default: http://localhost:8000)")
    parser.add_argument("--output", "-o", help="Output file for JSON report")
    parser.add_argument("--test-type", choices=["users", "tasks", "enumeration", "all"], default="all",
                       help="Type of BOLA test to run (default: all)")
    
    args = parser.parse_args()
    
    tester = BOLATester(args.vulnerable_url, args.secure_url)
    
    try:
        # Run tests based on type
        if args.test_type == "all":
            results = await tester.run_comprehensive_test()
        else:
            # Setup users first
            await tester.setup_test_users(args.vulnerable_url, "vulnerable")
            await tester.setup_test_users(args.secure_url, "secure")
            
            results = {"test_summary": {
                "timestamp": "2024-01-01T00:00:00Z",
                "vulnerable_url": args.vulnerable_url,
                "secure_url": args.secure_url
            }}
            
            if args.test_type == "users":
                results["user_profile_tests"] = {
                    "vulnerable": await tester.test_user_profile_bola(args.vulnerable_url, "vulnerable"),
                    "secure": await tester.test_user_profile_bola(args.secure_url, "secure")
                }
            elif args.test_type == "tasks":
                results["task_tests"] = {
                    "vulnerable": await tester.test_task_bola(args.vulnerable_url, "vulnerable"),
                    "secure": await tester.test_task_bola(args.secure_url, "secure")
                }
            elif args.test_type == "enumeration":
                results["enumeration_tests"] = {
                    "vulnerable": await tester.test_enumeration_attack(args.vulnerable_url, "vulnerable"),
                    "secure": await tester.test_enumeration_attack(args.secure_url, "secure")
                }
        
        # Print summary
        tester.print_summary_report(results)
        
        # Save JSON report if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\n{Fore.GREEN}Report saved to: {args.output}{Style.RESET_ALL}")
        
        # Exit with appropriate code based on secure version results
        secure_vulns = 0
        if "user_profile_tests" in results:
            secure_vulns += results["user_profile_tests"]["secure"]["successful_bola_attacks"]
        if "task_tests" in results:
            secure_vulns += results["task_tests"]["secure"]["successful_bola_attacks"]
        
        sys.exit(1 if secure_vulns > 0 else 0)
        
    finally:
        await tester.cleanup()

if __name__ == "__main__":
    asyncio.run(main())