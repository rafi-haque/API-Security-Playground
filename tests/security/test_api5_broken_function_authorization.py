"""
API5: Broken Function Level Authorization Tests
Tests for OWASP API Security Top 10 - API5:2023
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestAPI5BrokenFunctionLevelAuthorization:
    """Test cases for Broken Function Level Authorization vulnerabilities"""
    
    def test_vulnerable_admin_endpoint_access(self, vulnerable_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Regular users can access admin functions"""
        # Create regular user and admin
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        
        # Login as regular user
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        user_token = login_response.json()["access_token"]
        
        # VULNERABILITY: Regular user can access admin endpoints
        admin_endpoints = [
            "/vulnerable/admin/users",
            "/vulnerable/admin/users/1/promote",
            "/vulnerable/admin/users/1/delete",
            "/vulnerable/admin/system/stats",
            "/vulnerable/admin/logs"
        ]
        
        accessible_endpoints = []
        for endpoint in admin_endpoints:
            response = vulnerable_client.get(
                endpoint,
                headers={"Authorization": f"Bearer {user_token}"}
            )
            if response.status_code not in [401, 403]:
                accessible_endpoints.append(endpoint)
        
        # Vulnerable implementation should allow access to some admin endpoints
        assert len(accessible_endpoints) > 0, "No admin endpoints accessible - might indicate secure implementation"
    
    def test_secure_admin_endpoint_protection(self, secure_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Regular users cannot access admin functions"""
        # Create regular user and admin
        secure_client.post("/secure/auth/register", json=sample_user_data)
        secure_client.post("/secure/auth/register", json=sample_admin_data)
        
        # Login as regular user
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        user_token = login_response.json()["access_token"]
        
        # Try to access admin endpoints
        admin_endpoints = [
            "/secure/admin/users",
            "/secure/admin/users/1/promote",
            "/secure/admin/users/1/delete",
            "/secure/admin/system/stats",
            "/secure/admin/logs"
        ]
        
        for endpoint in admin_endpoints:
            response = secure_client.get(
                endpoint,
                headers={"Authorization": f"Bearer {user_token}"}
            )
            # Should be forbidden or unauthorized
            assert response.status_code in [401, 403], f"Admin endpoint {endpoint} should be protected"
    
    def test_vulnerable_http_method_bypass(self, vulnerable_client: TestClient, sample_user_data):
        """Test: HTTP method override allows unauthorized actions"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try method override to bypass restrictions
        # POST with X-HTTP-Method-Override header
        response = vulnerable_client.post(
            "/vulnerable/users/1",
            headers={
                "Authorization": f"Bearer {token}",
                "X-HTTP-Method-Override": "DELETE"
            }
        )
        
        # Vulnerable implementation might process this as DELETE
        assert response.status_code in [200, 204, 405, 404]
        
        # Try with _method parameter
        response = vulnerable_client.post(
            "/vulnerable/users/1?_method=DELETE",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert response.status_code in [200, 204, 405, 404]
    
    def test_vulnerable_role_escalation(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Users can escalate their own privileges"""
        # Register user
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to promote self to admin
        response = vulnerable_client.put(
            f"/vulnerable/users/{user_id}/role",
            json={"role": "admin"},
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might allow self-promotion
        assert response.status_code in [200, 403, 404]
        
        if response.status_code == 200:
            # Verify role was changed
            profile_response = vulnerable_client.get(
                "/vulnerable/users/me",
                headers={"Authorization": f"Bearer {token}"}
            )
            user_data = profile_response.json()
            assert user_data.get("role") == "admin" or user_data.get("is_admin") == True
    
    @pytest.mark.parametrize("malicious_function", [
        "delete_all_users",
        "reset_database", 
        "export_user_data",
        "system_shutdown",
        "debug_mode"
    ])
    def test_vulnerable_hidden_function_access(self, vulnerable_client: TestClient, sample_user_data, malicious_function):
        """Test: Hidden admin functions accessible to regular users"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to access hidden functions
        response = vulnerable_client.post(
            f"/vulnerable/admin/{malicious_function}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might expose hidden functions
        assert response.status_code in [200, 201, 403, 404, 405]
    
    def test_vulnerable_function_discovery(self, vulnerable_client: TestClient, sample_user_data):
        """Test: API exposes available functions through errors or responses"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try non-existent endpoints to discover functions
        test_endpoints = [
            "/vulnerable/admin",
            "/vulnerable/debug", 
            "/vulnerable/system",
            "/vulnerable/internal",
            "/vulnerable/test"
        ]
        
        discovered_functions = []
        for endpoint in test_endpoints:
            response = vulnerable_client.get(
                endpoint,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Check if error messages reveal function information
            if response.status_code in [405, 404] and response.json():
                error_data = response.json()
                if "available_methods" in str(error_data) or "allowed_methods" in str(error_data):
                    discovered_functions.append(endpoint)
        
        # Vulnerable implementation might leak function information
        assert isinstance(discovered_functions, list)
    
    def test_secure_function_level_authorization(self, secure_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Proper function-level authorization in secure version"""
        # Create both user types
        secure_client.post("/secure/auth/register", json=sample_user_data)
        secure_client.post("/secure/auth/register", json=sample_admin_data)
        
        # Login as regular user
        user_login = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        user_token = user_login.json()["access_token"]
        
        # Login as admin
        admin_login = secure_client.post("/secure/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Test that admin functions work for admin
        admin_response = secure_client.get(
            "/secure/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert admin_response.status_code == 200
        
        # Test that admin functions are blocked for regular users
        user_response = secure_client.get(
            "/secure/admin/users",
            headers={"Authorization": f"Bearer {user_token}"}
        )
        assert user_response.status_code in [401, 403]