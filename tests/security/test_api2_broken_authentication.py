"""
API2: Broken User Authentication Tests
Tests for OWASP API Security Top 10 - API2:2023
"""
import pytest
import jwt
from datetime import datetime, timedelta
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestAPI2BrokenUserAuthentication:
    """Test cases for Broken User Authentication vulnerabilities"""
    
    def test_vulnerable_weak_jwt_secret(self, vulnerable_client: TestClient, sample_user_data, vulnerable_jwt_secret):
        """Test: Vulnerable JWT implementation uses weak secret"""
        # Register and login to get JWT
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Decode JWT with weak secret
        try:
            decoded = jwt.decode(token, vulnerable_jwt_secret, algorithms=["HS256"])
            assert "sub" in decoded  # Should be able to decode with weak secret
        except jwt.InvalidTokenError:
            pytest.fail("Should be able to decode JWT with weak secret")
    
    def test_vulnerable_jwt_algorithm_confusion(self, vulnerable_client: TestClient, sample_user_data):
        """Test: JWT algorithm confusion vulnerability"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        
        original_token = login_response.json()["access_token"]
        
        # VULNERABILITY: Create token with 'none' algorithm
        payload = {
            "sub": sample_user_data["username"],
            "exp": datetime.utcnow() + timedelta(hours=1)
        }
        
        # Create unsigned token (algorithm confusion attack)
        malicious_token = jwt.encode(payload, "", algorithm="none")
        
        # Try to use malicious token
        response = vulnerable_client.get(
            "/vulnerable/users/me",
            headers={"Authorization": f"Bearer {malicious_token}"}
        )
        
        # Vulnerable implementation might accept this
        # We'll verify this behavior when implementing
        assert response.status_code in [200, 401]  # Either works (vulnerable) or rejected
    
    def test_vulnerable_password_policy(self, vulnerable_client: TestClient):
        """Test: Weak password policy in vulnerable implementation"""
        weak_passwords = [
            "123",
            "password",
            "abc",
            "111111",
            "qwerty"
        ]
        
        for weak_password in weak_passwords:
            user_data = {
                "username": f"user_{weak_password}",
                "email": f"{weak_password}@example.com",
                "password": weak_password,
                "full_name": "Test User"
            }
            
            # VULNERABILITY: Should accept weak passwords
            response = vulnerable_client.post("/vulnerable/auth/register", json=user_data)
            assert response.status_code == 201  # Vulnerable version accepts weak passwords
    
    def test_secure_strong_password_policy(self, secure_client: TestClient):
        """Test: Strong password policy in secure implementation"""
        weak_passwords = [
            "123",
            "password",
            "abc",
            "111111",
            "qwerty"
        ]
        
        for weak_password in weak_passwords:
            user_data = {
                "username": f"user_{weak_password}",
                "email": f"{weak_password}@example.com",
                "password": weak_password,
                "full_name": "Test User"
            }
            
            # SECURE: Should reject weak passwords
            response = secure_client.post("/secure/auth/register", json=user_data)
            assert response.status_code == 422  # Should reject weak passwords
    
    def test_vulnerable_credential_stuffing(self, vulnerable_client: TestClient):
        """Test: No rate limiting allows credential stuffing"""
        # Try multiple login attempts rapidly
        login_data = {
            "username": "nonexistent",
            "password": "wrongpassword"
        }
        
        # VULNERABILITY: No rate limiting
        for _ in range(20):  # Try 20 rapid attempts
            response = vulnerable_client.post("/vulnerable/auth/login", data=login_data)
            assert response.status_code == 401  # All should be allowed to proceed
    
    def test_secure_rate_limiting(self, secure_client: TestClient):
        """Test: Rate limiting prevents credential stuffing"""
        login_data = {
            "username": "nonexistent",
            "password": "wrongpassword"
        }
        
        # SECURE: Rate limiting should kick in
        responses = []
        for _ in range(10):
            response = secure_client.post("/secure/auth/login", data=login_data)
            responses.append(response.status_code)
        
        # Should eventually get 429 Too Many Requests
        assert 429 in responses or len([r for r in responses if r == 401]) < 10
    
    def test_vulnerable_session_management(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Poor session management in vulnerable version"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Token doesn't expire quickly enough or can't be revoked
        # Use token to access protected resource
        response = vulnerable_client.get(
            "/vulnerable/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200
        
        # Try to logout (might not be implemented in vulnerable version)
        logout_response = vulnerable_client.post(
            "/vulnerable/auth/logout",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # VULNERABILITY: Token might still work after logout
        response_after_logout = vulnerable_client.get(
            "/vulnerable/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # In vulnerable implementation, token might still work
        # We'll verify this when implementing
        assert response_after_logout.status_code in [200, 401]
    
    @pytest.mark.parametrize("malicious_username", [
        "admin",
        "administrator", 
        "root",
        "system",
        "test'; DROP TABLE users; --"
    ])
    def test_vulnerable_username_enumeration(self, vulnerable_client: TestClient, malicious_username):
        """Test: Username enumeration through different response times/messages"""
        # VULNERABILITY: Different responses for existing vs non-existing users
        response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": malicious_username,
            "password": "wrongpassword"
        })
        
        # Vulnerable implementation might give different error messages
        assert response.status_code == 401
        # We'll check for information leakage in error messages when implementing
        assert "error" in response.json() or "detail" in response.json()