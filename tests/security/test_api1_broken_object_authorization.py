"""
API1: Broken Object Level Authorization Tests
Tests for OWASP API Security Top 10 - API1:2023
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestAPI1BrokenObjectLevelAuthorization:
    """Test cases for Broken Object Level Authorization vulnerabilities"""
    
    def test_vulnerable_direct_object_access(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Vulnerable endpoint allows access to other users' objects"""
        # This test will fail initially (TDD approach)
        # Will pass once vulnerable implementation is created
        
        # Create two users
        user1_response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user2_data = {**sample_user_data, "username": "user2", "email": "user2@example.com"}
        user2_response = vulnerable_client.post("/vulnerable/auth/register", json=user2_data)
        
        # Login as user1
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        user1_token = login_response.json()["access_token"]
        
        # Create task as user1
        task_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json={"title": "User1 Task", "description": "Private task"},
            headers={"Authorization": f"Bearer {user1_token}"}
        )
        task_id = task_response.json()["id"]
        
        # Login as user2
        login2_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": user2_data["username"],
            "password": user2_data["password"]
        })
        user2_token = login2_response.json()["access_token"]
        
        # VULNERABILITY: user2 should NOT be able to access user1's task
        # But vulnerable implementation will allow it
        response = vulnerable_client.get(
            f"/vulnerable/tasks/{task_id}",
            headers={"Authorization": f"Bearer {user2_token}"}
        )
        
        # In vulnerable version, this should succeed (demonstrating vulnerability)
        assert response.status_code == 200
        assert "User1 Task" in response.json()["title"]
    
    def test_secure_object_level_authorization(self, secure_client: TestClient, sample_user_data):
        """Test: Secure endpoint properly validates object ownership"""
        # This test should pass with secure implementation
        
        # Create two users
        user1_response = secure_client.post("/secure/auth/register", json=sample_user_data)
        user2_data = {**sample_user_data, "username": "user2", "email": "user2@example.com"}
        user2_response = secure_client.post("/secure/auth/register", json=user2_data)
        
        # Login as user1
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        user1_token = login_response.json()["access_token"]
        
        # Create task as user1
        task_response = secure_client.post(
            "/secure/tasks",
            json={"title": "User1 Task", "description": "Private task"},
            headers={"Authorization": f"Bearer {user1_token}"}
        )
        task_id = task_response.json()["id"]
        
        # Login as user2
        login2_response = secure_client.post("/secure/auth/login", data={
            "username": user2_data["username"],
            "password": user2_data["password"]
        })
        user2_token = login2_response.json()["access_token"]
        
        # SECURE: user2 should NOT be able to access user1's task
        response = secure_client.get(
            f"/secure/tasks/{task_id}",
            headers={"Authorization": f"Bearer {user2_token}"}
        )
        
        # Should return 403 Forbidden or 404 Not Found
        assert response.status_code in [403, 404]
    
    def test_vulnerable_bulk_object_access(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Vulnerable bulk endpoints expose unauthorized data"""
        # Test bulk operations that might expose other users' data
        
        # Create user and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Get all tasks (should only return user's tasks)
        response = vulnerable_client.get(
            "/vulnerable/tasks",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might return all tasks in system
        assert response.status_code == 200
        # This assertion will help us verify the vulnerability exists
        # when we implement the vulnerable version
    
    @pytest.mark.parametrize("object_id", [
        "1", "2", "999", "../admin", "null", "undefined"
    ])
    def test_vulnerable_id_enumeration(self, vulnerable_client: TestClient, sample_user_data, object_id):
        """Test: ID enumeration attacks on vulnerable endpoints"""
        # Create user and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Try to access various object IDs
        response = vulnerable_client.get(
            f"/vulnerable/tasks/{object_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation should reveal information through different responses
        # We'll verify this behavior exists when implementing
        assert response.status_code in [200, 404, 403, 422]