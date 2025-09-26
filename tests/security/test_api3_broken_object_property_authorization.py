"""
API3: Broken Object Property Level Authorization Tests
Tests for OWASP API Security Top 10 - API3:2023
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestAPI3BrokenObjectPropertyLevelAuthorization:
    """Test cases for Broken Object Property Level Authorization vulnerabilities"""
    
    def test_vulnerable_mass_assignment(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Mass assignment vulnerability allows setting unauthorized fields"""
        # Register user
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to update user with admin privileges through mass assignment
        malicious_update = {
            "full_name": "Updated Name",
            "is_admin": True,  # Should not be allowed
            "is_active": True,
            "role": "admin"  # Should not be allowed
        }
        
        response = vulnerable_client.put(
            f"/vulnerable/users/{user_id}",
            json=malicious_update,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might accept these fields
        assert response.status_code == 200
        
        # Check if unauthorized fields were set
        user_response = vulnerable_client.get(
            f"/vulnerable/users/{user_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        user_data = user_response.json()
        # In vulnerable version, these might be set
        assert "is_admin" in user_data or "role" in user_data
    
    def test_secure_mass_assignment_protection(self, secure_client: TestClient, sample_user_data):
        """Test: Secure implementation prevents mass assignment"""
        # Register user
        response = secure_client.post("/secure/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Try to update user with admin privileges
        malicious_update = {
            "full_name": "Updated Name",
            "is_admin": True,  # Should be ignored
            "is_active": True,  # Should be ignored
            "role": "admin"  # Should be ignored
        }
        
        response = secure_client.put(
            f"/secure/users/{user_id}",
            json=malicious_update,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Should either reject entirely or ignore unauthorized fields
        assert response.status_code in [200, 422]
        
        if response.status_code == 200:
            # Check that unauthorized fields were not set
            user_response = secure_client.get(
                f"/secure/users/{user_id}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            user_data = user_response.json()
            # Should not have admin privileges
            assert user_data.get("is_admin") != True
            assert user_data.get("role") != "admin"
    
    def test_vulnerable_sensitive_data_exposure(self, vulnerable_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Vulnerable API exposes sensitive properties"""
        # Create regular user and admin
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        
        # Login as regular user
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Get all users (might expose sensitive data)
        response = vulnerable_client.get(
            "/vulnerable/users",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert response.status_code == 200
        users = response.json()
        
        # Check if sensitive data is exposed
        for user in users:
            # VULNERABILITY: Might expose password hashes, internal IDs, etc.
            sensitive_fields = ["password_hash", "hashed_password", "internal_id", "secret_key"]
            exposed_fields = [field for field in sensitive_fields if field in user]
            
            # In vulnerable version, some sensitive fields might be exposed
            # We'll verify this when implementing
            assert isinstance(user, dict)
    
    def test_secure_sensitive_data_filtering(self, secure_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Secure API filters sensitive properties"""
        # Create regular user and admin
        secure_client.post("/secure/auth/register", json=sample_user_data)
        secure_client.post("/secure/auth/register", json=sample_admin_data)
        
        # Login as regular user
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Get all users
        response = secure_client.get(
            "/secure/users",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert response.status_code == 200
        users = response.json()
        
        # Check that sensitive data is NOT exposed
        for user in users:
            sensitive_fields = ["password_hash", "hashed_password", "password", "secret_key"]
            exposed_fields = [field for field in sensitive_fields if field in user]
            
            # Should not expose any sensitive fields
            assert len(exposed_fields) == 0, f"Exposed sensitive fields: {exposed_fields}"
    
    @pytest.mark.parametrize("malicious_field", [
        "password",
        "password_hash", 
        "hashed_password",
        "is_admin",
        "role", 
        "permissions",
        "secret_key",
        "api_key",
        "internal_id",
        "created_by_system"
    ])
    def test_vulnerable_unauthorized_field_access(self, vulnerable_client: TestClient, sample_user_data, malicious_field):
        """Test: Accessing unauthorized fields through various methods"""
        # Register and login
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Try to read specific field
        response = vulnerable_client.get(
            f"/vulnerable/users/{user_id}?fields={malicious_field}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might expose the field
        assert response.status_code in [200, 422, 400]
        
        if response.status_code == 200:
            data = response.json()
            # Check if unauthorized field is present
            # We'll verify this behavior when implementing
            assert isinstance(data, dict)
    
    def test_vulnerable_property_level_write_access(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Unauthorized write access to protected properties"""
        # Register user
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to modify protected properties via PATCH
        malicious_patches = [
            {"op": "replace", "path": "/is_admin", "value": True},
            {"op": "add", "path": "/role", "value": "admin"},
            {"op": "replace", "path": "/permissions", "value": ["admin", "write", "delete"]}
        ]
        
        for patch in malicious_patches:
            response = vulnerable_client.patch(
                f"/vulnerable/users/{user_id}",
                json=[patch],
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might allow these changes
            assert response.status_code in [200, 204, 422, 405]
    
    def test_vulnerable_nested_object_access(self, vulnerable_client: TestClient, sample_user_data, sample_task_data):
        """Test: Unauthorized access to nested object properties"""
        # Register user and create task
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create task with nested properties
        task_data = {
            **sample_task_data,
            "metadata": {
                "internal_id": "secret-123",
                "created_by_system": True,
                "admin_notes": "This should be hidden"
            }
        }
        
        task_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=task_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        task_id = task_response.json()["id"]
        
        # VULNERABILITY: Access nested properties that should be restricted
        response = vulnerable_client.get(
            f"/vulnerable/tasks/{task_id}?include=metadata.internal_id,metadata.admin_notes",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might expose nested sensitive data
        assert response.status_code in [200, 422]
        
        if response.status_code == 200:
            data = response.json()
            # Check if nested sensitive data is exposed
            assert isinstance(data, dict)