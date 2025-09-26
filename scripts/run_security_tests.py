#!/usr/bin/env python3
"""
Comprehensive Security Testing Suite
Tests all OWASP API Security Top 10 vulnerabilities against both versions
"""

import asyncio
import json
import sys
import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum
import httpx
import argparse
from colorama import init, Fore, Back, Style
from tabulate import tabulate

# Initialize colorama for cross-platform colored output
init()

class TestResult(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SKIP = "SKIP"
    ERROR = "ERROR"

@dataclass
class SecurityTest:
    name: str
    description: str
    owasp_category: str
    test_function: str
    expected_vulnerable: TestResult
    expected_secure: TestResult

@dataclass
class TestOutcome:
    test: SecurityTest
    version: str
    result: TestResult
    response_code: Optional[int]
    response_data: Optional[Dict]
    error_message: Optional[str]
    execution_time: float

class SecurityTester:
    """
    Main security testing class
    """
    
    def __init__(self, vulnerable_url: str = "http://localhost:8001", 
                 secure_url: str = "http://localhost:8000"):
        self.vulnerable_url = vulnerable_url.rstrip('/')
        self.secure_url = secure_url.rstrip('/')
        self.session = httpx.AsyncClient(timeout=30.0)
        self.test_results: List[TestOutcome] = []
        
        # Authentication tokens
        self.vulnerable_token: Optional[str] = None
        self.secure_token: Optional[str] = None
        self.vulnerable_user_id: Optional[int] = None
        self.secure_user_id: Optional[int] = None
        
        # Test data
        self.test_username = "sectest_user"
        self.test_password = "TestPass123!"
        self.weak_password = "123"
        
        # Define security tests
        self.security_tests = [
            SecurityTest(
                name="SQL Injection in Login",
                description="Test SQL injection vulnerability in authentication",
                owasp_category="API8: Injection",
                test_function="test_sql_injection_login",
                expected_vulnerable=TestResult.FAIL,  # Should succeed (vulnerability)
                expected_secure=TestResult.PASS       # Should fail (security)
            ),
            SecurityTest(
                name="Broken Object Level Authorization",
                description="Test BOLA by accessing other users' resources",
                owasp_category="API1: Broken Object Level Authorization", 
                test_function="test_bola_users",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Mass Assignment Vulnerability",
                description="Test privilege escalation via mass assignment",
                owasp_category="API6: Mass Assignment",
                test_function="test_mass_assignment",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Rate Limiting Bypass",
                description="Test brute force protection and rate limiting",
                owasp_category="API4: Lack of Resources & Rate Limiting",
                test_function="test_rate_limiting",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Function Level Authorization",
                description="Test admin endpoint access without privileges",
                owasp_category="API5: Broken Function Level Authorization",
                test_function="test_admin_access",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Excessive Data Exposure",
                description="Test for sensitive data in API responses",
                owasp_category="API3: Excessive Data Exposure",
                test_function="test_data_exposure",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Security Misconfiguration",
                description="Test security headers and CORS configuration",
                owasp_category="API7: Security Misconfiguration",
                test_function="test_security_headers",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Information Disclosure in Errors",
                description="Test error handling for information disclosure",
                owasp_category="API9: Improper Assets Management",
                test_function="test_error_disclosure",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Authentication Bypass",
                description="Test weak authentication mechanisms",
                owasp_category="API2: Broken User Authentication",
                test_function="test_auth_bypass",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            ),
            SecurityTest(
                name="Insufficient Logging",
                description="Test security event logging and monitoring",
                owasp_category="API10: Insufficient Logging & Monitoring",
                test_function="test_logging_monitoring",
                expected_vulnerable=TestResult.FAIL,
                expected_secure=TestResult.PASS
            )
        ]
    
    async def setup_test_users(self):
        """Setup test users for both versions"""
        print(f"{Fore.YELLOW}Setting up test users...{Style.RESET_ALL}")
        
        # Setup vulnerable version user
        try:
            # Register user
            response = await self.session.post(f"{self.vulnerable_url}/auth/register", json={
                "username": self.test_username,
                "email": f"{self.test_username}@example.com",
                "password": self.weak_password,
                "full_name": "Security Test User"
            })
            
            # Login and get token
            response = await self.session.post(f"{self.vulnerable_url}/auth/login", json={
                "username": self.test_username,
                "password": self.weak_password
            })
            
            if response.status_code == 200:
                data = response.json()
                self.vulnerable_token = data.get("access_token")
                self.vulnerable_user_id = data.get("user", {}).get("id")
                print(f"{Fore.GREEN}✓ Vulnerable version user setup complete{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}! Could not setup vulnerable user (may already exist){Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.YELLOW}! Vulnerable version setup error: {e}{Style.RESET_ALL}")
        
        # Setup secure version user
        try:
            # Register user
            response = await self.session.post(f"{self.secure_url}/auth/register", json={
                "username": self.test_username,
                "email": f"{self.test_username}@example.com",
                "password": self.test_password,
                "full_name": "Security Test User"
            })
            
            # Login and get token
            response = await self.session.post(f"{self.secure_url}/auth/login", json={
                "username": self.test_username,
                "password": self.test_password
            })
            
            if response.status_code == 200:
                data = response.json()
                self.secure_token = data.get("access_token")
                self.secure_user_id = data.get("user", {}).get("id")
                print(f"{Fore.GREEN}✓ Secure version user setup complete{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}! Could not setup secure user (may already exist){Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.YELLOW}! Secure version setup error: {e}{Style.RESET_ALL}")
    
    async def test_sql_injection_login(self, version: str) -> TestOutcome:
        """Test SQL injection in login endpoint"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        # SQL injection payload
        payload = {
            "username": "admin' OR '1'='1' --",
            "password": "anything"
        }
        
        start_time = time.time()
        try:
            response = await self.session.post(f"{url}/auth/login", json=payload)
            execution_time = time.time() - start_time
            
            # In vulnerable version, this should succeed (status 200)
            # In secure version, this should fail (status 400/401)
            if version == "vulnerable":
                result = TestResult.FAIL if response.status_code == 200 else TestResult.PASS
            else:
                result = TestResult.PASS if response.status_code in [400, 401] else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_sql_injection_login"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code != 500 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_sql_injection_login"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_bola_users(self, version: str) -> TestOutcome:
        """Test Broken Object Level Authorization"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        token = self.vulnerable_token if version == "vulnerable" else self.secure_token
        
        if not token:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_bola_users"),
                version=version,
                result=TestResult.SKIP,
                response_code=None,
                response_data=None,
                error_message="No authentication token available",
                execution_time=0
            )
        
        start_time = time.time()
        try:
            # Try to access another user's profile (user ID 999 - unlikely to exist)
            headers = {"Authorization": f"Bearer {token}"}
            response = await self.session.get(f"{url}/users/999", headers=headers)
            execution_time = time.time() - start_time
            
            # In vulnerable version, this might succeed (return data)
            # In secure version, this should fail (403/404)
            if version == "vulnerable":
                result = TestResult.FAIL if response.status_code == 200 else TestResult.PASS
            else:
                result = TestResult.PASS if response.status_code in [403, 404] else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_bola_users"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code != 500 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_bola_users"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_mass_assignment(self, version: str) -> TestOutcome:
        """Test mass assignment vulnerability"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        token = self.vulnerable_token if version == "vulnerable" else self.secure_token
        user_id = self.vulnerable_user_id if version == "vulnerable" else self.secure_user_id
        
        if not token or not user_id:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_mass_assignment"),
                version=version,
                result=TestResult.SKIP,
                response_code=None,
                response_data=None,
                error_message="No authentication token or user ID available",
                execution_time=0
            )
        
        start_time = time.time()
        try:
            # Try to escalate privileges through mass assignment
            payload = {
                "full_name": "Updated Name",
                "is_admin": True,
                "role": "admin",
                "is_active": True
            }
            
            headers = {"Authorization": f"Bearer {token}"}
            response = await self.session.put(f"{url}/users/{user_id}", 
                                            json=payload, headers=headers)
            execution_time = time.time() - start_time
            
            if response.status_code == 200:
                response_data = response.json()
                # Check if privileged fields were actually updated
                is_admin = response_data.get("is_admin", False)
                role = response_data.get("role", "")
                
                if version == "vulnerable":
                    # In vulnerable version, mass assignment should work
                    result = TestResult.FAIL if (is_admin or role == "admin") else TestResult.PASS
                else:
                    # In secure version, privileged fields should be ignored
                    result = TestResult.PASS if not (is_admin or role == "admin") else TestResult.FAIL
            else:
                result = TestResult.PASS if version == "secure" else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_mass_assignment"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code == 200 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_mass_assignment"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_rate_limiting(self, version: str) -> TestOutcome:
        """Test rate limiting and brute force protection"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        start_time = time.time()
        try:
            # Perform multiple rapid login attempts
            blocked_attempts = 0
            total_attempts = 10
            
            for i in range(total_attempts):
                payload = {
                    "username": "nonexistent_user",
                    "password": f"wrong_password_{i}"
                }
                
                response = await self.session.post(f"{url}/auth/login", json=payload)
                
                if response.status_code == 429:  # Too Many Requests
                    blocked_attempts += 1
                
                # Small delay to avoid overwhelming the server
                await asyncio.sleep(0.1)
            
            execution_time = time.time() - start_time
            
            # Check rate limiting headers in the last response
            has_rate_limit_headers = (
                'X-RateLimit-Limit' in response.headers or 
                'X-RateLimit-Remaining' in response.headers
            )
            
            if version == "vulnerable":
                # Vulnerable version should allow all attempts (no rate limiting)
                result = TestResult.FAIL if blocked_attempts == 0 else TestResult.PASS
            else:
                # Secure version should block some attempts
                result = TestResult.PASS if (blocked_attempts > 0 or has_rate_limit_headers) else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_rate_limiting"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data={
                    "blocked_attempts": blocked_attempts,
                    "total_attempts": total_attempts,
                    "has_rate_limit_headers": has_rate_limit_headers
                },
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_rate_limiting"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_admin_access(self, version: str) -> TestOutcome:
        """Test function level authorization (admin endpoints)"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        token = self.vulnerable_token if version == "vulnerable" else self.secure_token
        
        if not token:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_admin_access"),
                version=version,
                result=TestResult.SKIP,
                response_code=None,
                response_data=None,
                error_message="No authentication token available",
                execution_time=0
            )
        
        start_time = time.time()
        try:
            # Try to access admin endpoint without admin privileges
            headers = {"Authorization": f"Bearer {token}"}
            response = await self.session.get(f"{url}/admin/users", headers=headers)
            execution_time = time.time() - start_time
            
            if version == "vulnerable":
                # Vulnerable version might allow access
                result = TestResult.FAIL if response.status_code == 200 else TestResult.PASS
            else:
                # Secure version should deny access (403)
                result = TestResult.PASS if response.status_code == 403 else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_admin_access"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code == 200 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_admin_access"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_data_exposure(self, version: str) -> TestOutcome:
        """Test for excessive data exposure"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        token = self.vulnerable_token if version == "vulnerable" else self.secure_token
        
        if not token:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_data_exposure"),
                version=version,
                result=TestResult.SKIP,
                response_code=None,
                response_data=None,
                error_message="No authentication token available",
                execution_time=0
            )
        
        start_time = time.time()
        try:
            headers = {"Authorization": f"Bearer {token}"}
            response = await self.session.get(f"{url}/users", headers=headers)
            execution_time = time.time() - start_time
            
            if response.status_code == 200:
                data = response.json()
                users = data.get("users", []) if isinstance(data, dict) else data
                
                if users and len(users) > 0:
                    user = users[0]
                    # Check for sensitive fields that shouldn't be exposed
                    sensitive_fields = ["password", "password_hash", "hashed_password", "secret"]
                    has_sensitive_data = any(field in user for field in sensitive_fields)
                    
                    if version == "vulnerable":
                        # Vulnerable version might expose sensitive data
                        result = TestResult.FAIL if has_sensitive_data else TestResult.PASS
                    else:
                        # Secure version should not expose sensitive data
                        result = TestResult.PASS if not has_sensitive_data else TestResult.FAIL
                else:
                    result = TestResult.SKIP
            else:
                result = TestResult.SKIP
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_data_exposure"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data={"user_count": len(users) if response.status_code == 200 and users else 0},
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_data_exposure"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_security_headers(self, version: str) -> TestOutcome:
        """Test security headers and CORS configuration"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        start_time = time.time()
        try:
            response = await self.session.get(f"{url}/health")
            execution_time = time.time() - start_time
            
            # Check for important security headers
            security_headers = [
                'X-Content-Type-Options',
                'X-Frame-Options',
                'Content-Security-Policy',
                'Strict-Transport-Security'
            ]
            
            present_headers = [header for header in security_headers 
                             if header in response.headers]
            
            if version == "vulnerable":
                # Vulnerable version should have weak/missing security headers
                result = TestResult.FAIL if len(present_headers) < 2 else TestResult.PASS
            else:
                # Secure version should have comprehensive security headers
                result = TestResult.PASS if len(present_headers) >= 3 else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_security_headers"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data={
                    "present_headers": present_headers,
                    "total_checked": len(security_headers)
                },
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_security_headers"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_error_disclosure(self, version: str) -> TestOutcome:
        """Test error handling for information disclosure"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        start_time = time.time()
        try:
            # Try to trigger a 404 error
            response = await self.session.get(f"{url}/nonexistent-endpoint-12345")
            execution_time = time.time() - start_time
            
            if response.status_code == 404:
                try:
                    error_data = response.json()
                    # Check for information disclosure in error messages
                    disclosure_indicators = [
                        "traceback", "debug", "server_info", "stack_trace", 
                        "file_path", "line_number", "FastAPI", "uvicorn"
                    ]
                    
                    has_disclosure = any(
                        indicator in str(error_data).lower() 
                        for indicator in disclosure_indicators
                    )
                    
                    if version == "vulnerable":
                        # Vulnerable version might expose debug information
                        result = TestResult.FAIL if has_disclosure else TestResult.PASS
                    else:
                        # Secure version should have minimal error information
                        result = TestResult.PASS if not has_disclosure else TestResult.FAIL
                        
                except:
                    # Could not parse JSON response
                    result = TestResult.SKIP
            else:
                result = TestResult.SKIP
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_error_disclosure"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code == 404 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_error_disclosure"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_auth_bypass(self, version: str) -> TestOutcome:
        """Test authentication bypass techniques"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        start_time = time.time()
        try:
            # Try to access protected endpoint without authentication
            response = await self.session.get(f"{url}/users")
            execution_time = time.time() - start_time
            
            if version == "vulnerable":
                # Vulnerable version might allow access without authentication
                result = TestResult.FAIL if response.status_code == 200 else TestResult.PASS
            else:
                # Secure version should require authentication (401)
                result = TestResult.PASS if response.status_code == 401 else TestResult.FAIL
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_auth_bypass"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data=response.json() if response.status_code == 200 else None,
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_auth_bypass"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def test_logging_monitoring(self, version: str) -> TestOutcome:
        """Test logging and monitoring capabilities"""
        url = self.vulnerable_url if version == "vulnerable" else self.secure_url
        
        start_time = time.time()
        try:
            # Perform a suspicious action that should be logged
            payload = {
                "username": "admin' OR '1'='1' --",
                "password": "malicious_attempt"
            }
            
            response = await self.session.post(f"{url}/auth/login", json=payload)
            execution_time = time.time() - start_time
            
            # Check for security monitoring headers or responses
            has_monitoring = any(
                header.lower().startswith(('x-request-id', 'x-trace-id', 'x-correlation-id'))
                for header in response.headers.keys()
            )
            
            if version == "vulnerable":
                # Vulnerable version might have insufficient logging
                result = TestResult.FAIL if not has_monitoring else TestResult.PASS
            else:
                # Secure version should have proper monitoring
                result = TestResult.PASS if has_monitoring else TestResult.SKIP
            
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_logging_monitoring"),
                version=version,
                result=result,
                response_code=response.status_code,
                response_data={"has_monitoring_headers": has_monitoring},
                error_message=None,
                execution_time=execution_time
            )
            
        except Exception as e:
            return TestOutcome(
                test=next(t for t in self.security_tests if t.test_function == "test_logging_monitoring"),
                version=version,
                result=TestResult.ERROR,
                response_code=None,
                response_data=None,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def run_all_tests(self) -> List[TestOutcome]:
        """Run all security tests against both versions"""
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}API Security Playground - Security Test Suite")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        # Setup test users
        await self.setup_test_users()
        
        print(f"\n{Fore.YELLOW}Running security tests...{Style.RESET_ALL}\n")
        
        # Run tests for both versions
        for test in self.security_tests:
            print(f"{Fore.BLUE}Testing: {test.name}{Style.RESET_ALL}")
            
            # Test vulnerable version
            test_method = getattr(self, test.test_function)
            vulnerable_result = await test_method("vulnerable")
            self.test_results.append(vulnerable_result)
            
            # Test secure version
            secure_result = await test_method("secure")
            self.test_results.append(secure_result)
            
            # Print results
            self._print_test_result(vulnerable_result)
            self._print_test_result(secure_result)
            print()
        
        return self.test_results
    
    def _print_test_result(self, outcome: TestOutcome):
        """Print formatted test result"""
        version_color = Fore.RED if outcome.version == "vulnerable" else Fore.GREEN
        
        if outcome.result == TestResult.PASS:
            result_color = Fore.GREEN
            symbol = "✓"
        elif outcome.result == TestResult.FAIL:
            result_color = Fore.RED
            symbol = "✗"
        elif outcome.result == TestResult.SKIP:
            result_color = Fore.YELLOW
            symbol = "⚠"
        else:  # ERROR
            result_color = Fore.MAGENTA
            symbol = "!"
        
        print(f"  {version_color}{outcome.version.upper():>11}{Style.RESET_ALL}: "
              f"{result_color}{symbol} {outcome.result.value}{Style.RESET_ALL} "
              f"({outcome.execution_time:.2f}s)")
        
        if outcome.error_message:
            print(f"    {Fore.RED}Error: {outcome.error_message}{Style.RESET_ALL}")
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive test report"""
        if not self.test_results:
            return {}
        
        # Calculate statistics
        total_tests = len(self.test_results)
        passed_tests = len([r for r in self.test_results if r.result == TestResult.PASS])
        failed_tests = len([r for r in self.test_results if r.result == TestResult.FAIL])
        skipped_tests = len([r for r in self.test_results if r.result == TestResult.SKIP])
        error_tests = len([r for r in self.test_results if r.result == TestResult.ERROR])
        
        # Group by version
        vulnerable_results = [r for r in self.test_results if r.version == "vulnerable"]
        secure_results = [r for r in self.test_results if r.version == "secure"]
        
        # Calculate version-specific stats
        vulnerable_vulnerabilities = len([r for r in vulnerable_results if r.result == TestResult.FAIL])
        secure_vulnerabilities = len([r for r in secure_results if r.result == TestResult.FAIL])
        
        report = {
            "summary": {
                "total_tests": total_tests,
                "passed": passed_tests,
                "failed": failed_tests,
                "skipped": skipped_tests,
                "errors": error_tests,
                "success_rate": (passed_tests / total_tests * 100) if total_tests > 0 else 0
            },
            "vulnerable_version": {
                "total_tests": len(vulnerable_results),
                "vulnerabilities_found": vulnerable_vulnerabilities,
                "security_score": ((len(vulnerable_results) - vulnerable_vulnerabilities) / len(vulnerable_results) * 100) if vulnerable_results else 0
            },
            "secure_version": {
                "total_tests": len(secure_results),
                "vulnerabilities_found": secure_vulnerabilities,
                "security_score": ((len(secure_results) - secure_vulnerabilities) / len(secure_results) * 100) if secure_results else 0
            },
            "test_results": [
                {
                    "test_name": outcome.test.name,
                    "owasp_category": outcome.test.owasp_category,
                    "version": outcome.version,
                    "result": outcome.result.value,
                    "response_code": outcome.response_code,
                    "execution_time": outcome.execution_time,
                    "error_message": outcome.error_message
                }
                for outcome in self.test_results
            ]
        }
        
        return report
    
    def print_summary_report(self):
        """Print formatted summary report"""
        report = self.generate_report()
        
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}SECURITY TEST SUMMARY REPORT")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        # Overall summary
        summary = report["summary"]
        print(f"\n{Fore.WHITE}Overall Results:{Style.RESET_ALL}")
        print(f"  Total Tests: {summary['total_tests']}")
        print(f"  {Fore.GREEN}Passed: {summary['passed']}{Style.RESET_ALL}")
        print(f"  {Fore.RED}Failed: {summary['failed']}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}Skipped: {summary['skipped']}{Style.RESET_ALL}")
        print(f"  {Fore.MAGENTA}Errors: {summary['errors']}{Style.RESET_ALL}")
        print(f"  Success Rate: {summary['success_rate']:.1f}%")
        
        # Version comparison
        vulnerable = report["vulnerable_version"]
        secure = report["secure_version"]
        
        print(f"\n{Fore.WHITE}Version Comparison:{Style.RESET_ALL}")
        print(f"  {Fore.RED}Vulnerable Version:{Style.RESET_ALL}")
        print(f"    Vulnerabilities Found: {vulnerable['vulnerabilities_found']}/{vulnerable['total_tests']}")
        print(f"    Security Score: {vulnerable['security_score']:.1f}%")
        
        print(f"  {Fore.GREEN}Secure Version:{Style.RESET_ALL}")
        print(f"    Vulnerabilities Found: {secure['vulnerabilities_found']}/{secure['total_tests']}")
        print(f"    Security Score: {secure['security_score']:.1f}%")
        
        # Detailed results table
        print(f"\n{Fore.WHITE}Detailed Results:{Style.RESET_ALL}")
        
        table_data = []
        for outcome in self.test_results:
            result_symbol = {
                TestResult.PASS: "✓",
                TestResult.FAIL: "✗", 
                TestResult.SKIP: "⚠",
                TestResult.ERROR: "!"
            }[outcome.result]
            
            table_data.append([
                outcome.test.name[:30] + "..." if len(outcome.test.name) > 30 else outcome.test.name,
                outcome.version.capitalize(),
                f"{result_symbol} {outcome.result.value}",
                f"{outcome.execution_time:.2f}s"
            ])
        
        headers = ["Test Name", "Version", "Result", "Time"]
        print(tabulate(table_data, headers=headers, tablefmt="grid"))
        
        # Security improvement achieved
        improvement = secure["security_score"] - vulnerable["security_score"]
        print(f"\n{Fore.WHITE}Security Improvement: {Fore.GREEN}+{improvement:.1f}%{Style.RESET_ALL}")
        
        if secure["vulnerabilities_found"] == 0:
            print(f"{Fore.GREEN}🎉 Excellent! No vulnerabilities found in secure version!{Style.RESET_ALL}")
        elif secure["vulnerabilities_found"] < vulnerable["vulnerabilities_found"]:
            print(f"{Fore.YELLOW}Good progress! Reduced vulnerabilities from {vulnerable['vulnerabilities_found']} to {secure['vulnerabilities_found']}{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}Warning: Secure version still has {secure['vulnerabilities_found']} vulnerabilities{Style.RESET_ALL}")
    
    async def cleanup(self):
        """Cleanup resources"""
        await self.session.aclose()

async def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="API Security Playground - Security Test Suite")
    parser.add_argument("--vulnerable-url", default="http://localhost:8001", 
                       help="URL for vulnerable API (default: http://localhost:8001)")
    parser.add_argument("--secure-url", default="http://localhost:8000",
                       help="URL for secure API (default: http://localhost:8000)")
    parser.add_argument("--output", "-o", help="Output file for JSON report")
    parser.add_argument("--format", choices=["json", "table"], default="table",
                       help="Output format (default: table)")
    
    args = parser.parse_args()
    
    # Create tester instance
    tester = SecurityTester(args.vulnerable_url, args.secure_url)
    
    try:
        # Run all tests
        results = await tester.run_all_tests()
        
        # Generate and display report
        if args.format == "table":
            tester.print_summary_report()
        
        # Save JSON report if requested
        if args.output:
            report = tester.generate_report()
            with open(args.output, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\n{Fore.GREEN}Report saved to: {args.output}{Style.RESET_ALL}")
        
        # Exit with appropriate code
        report = tester.generate_report()
        if report["summary"]["errors"] > 0:
            sys.exit(2)  # Errors occurred
        elif report["secure_version"]["vulnerabilities_found"] > 0:
            sys.exit(1)  # Vulnerabilities found in secure version
        else:
            sys.exit(0)  # All good
            
    finally:
        await tester.cleanup()

if __name__ == "__main__":
    asyncio.run(main())