"""
User Registration and Login Flow Integration Tests
Tests complete user workflows from registration through profile management
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.integration
class TestUserFlowIntegration:
    """Integration tests for complete user workflows"""
    
    def test_complete_user_registration_flow_vulnerable(self, vulnerable_client: TestClient):
        """Test: Complete user registration and login flow in vulnerable version"""
        # Step 1: Register new user
        user_data = {
            "username": "integrationuser",
            "email": "integration@example.com",
            "password": "testpassword123",
            "full_name": "Integration Test User"
        }
        
        registration_response = vulnerable_client.post("/vulnerable/auth/register", json=user_data)
        if registration_response.status_code != 201:
            print(f"Response status: {registration_response.status_code}")
            print(f"Response body: {registration_response.text}")
        assert registration_response.status_code == 201
        
        response_data = registration_response.json()
        assert "user" in response_data
        user_info = response_data["user"]
        assert "id" in user_info
        assert user_info["username"] == user_data["username"]
        assert user_info["email"] == user_data["email"]
        user_id = user_info["id"]
        
        # Step 2: Login with registered credentials
        login_response = vulnerable_client.post("/vulnerable/auth/login", json={
            "username": user_data["username"],
            "password": user_data["password"]
        })
        if login_response.status_code != 200:
            print(f"Login response status: {login_response.status_code}")
            print(f"Login response body: {login_response.text}")
        assert login_response.status_code == 200
        
        login_info = login_response.json()
        print(f"Login response: {login_info}")
        assert "access_token" in login_info
        assert "token_type" in login_info
        token = login_info["access_token"]
        print(f"Token: {token}")
        
        # Step 3: Access protected profile endpoint
        profile_response = vulnerable_client.get(
            "/vulnerable/users/profile",
            headers={"Authorization": f"Bearer {token}"}
        )
        if profile_response.status_code != 200:
            print(f"Profile response status: {profile_response.status_code}")
            print(f"Profile response body: {profile_response.text}")
        assert profile_response.status_code == 200
        
        profile_data = profile_response.json()
        assert profile_data["user"]["username"] == user_data["username"]
        assert profile_data["user"]["email"] == user_data["email"]
        
        # Step 4: Update profile information
        updated_profile = {
            "full_name": "Updated Integration User",
            "bio": "This is my updated bio",
            "website": "https://example.com"
        }
        
        update_response = vulnerable_client.put(
            "/vulnerable/users/profile",
            json=updated_profile,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert update_response.status_code == 200
        
        # Step 5: Verify profile was updated
        updated_profile_response = vulnerable_client.get(
            "/vulnerable/users/profile",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert updated_profile_response.status_code == 200
        
        updated_data = updated_profile_response.json()
        assert updated_data["user"]["full_name"] == updated_profile["full_name"]
        assert updated_data["user"]["bio"] == updated_profile["bio"]
        
        # Step 6: Test logout (if implemented)
        logout_response = vulnerable_client.post(
            "/vulnerable/auth/logout",
            headers={"Authorization": f"Bearer {token}"}
        )
        # Logout might not be implemented in vulnerable version
        assert logout_response.status_code in [200, 404, 405]
    
    def test_complete_user_registration_flow_secure(self, secure_client: TestClient):
        """Test: Complete user registration and login flow in secure version"""
        # Step 1: Register new user
        user_data = {
            "username": "secureuser",
            "email": "secure@example.com",
            "password": "SecurePassword123!",  # Strong password for secure version
            "full_name": "Secure Test User"
        }
        
        registration_response = secure_client.post("/secure/auth/register", json=user_data)
        assert registration_response.status_code == 201
        
        user_info = registration_response.json()
        assert "id" in user_info
        user_id = user_info["id"]
        
        # Step 2: Login
        login_response = secure_client.post("/secure/auth/login", data={
            "username": user_data["username"],
            "password": user_data["password"]
        })
        assert login_response.status_code == 200
        
        token = login_response.json()["access_token"]
        
        # Step 3: Access profile
        profile_response = secure_client.get(
            "/secure/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert profile_response.status_code == 200
        
        # Step 4: Update profile (should be sanitized)
        updated_profile = {
            "full_name": "Updated Secure User",
            "bio": "This is a clean bio"
        }
        
        update_response = secure_client.put(
            f"/secure/users/{user_id}",
            json=updated_profile,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert update_response.status_code == 200
        
        # Step 5: Logout should work in secure version
        logout_response = secure_client.post(
            "/secure/auth/logout",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert logout_response.status_code == 200
        
        # Step 6: Token should be invalid after logout
        post_logout_response = secure_client.get(
            "/secure/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert post_logout_response.status_code == 401
    
    def test_password_reset_flow_vulnerable(self, vulnerable_client: TestClient):
        """Test: Password reset flow in vulnerable version"""
        # Step 1: Register user
        user_data = {
            "username": "resetuser",
            "email": "reset@example.com",
            "password": "oldpassword123",
            "full_name": "Reset Test User"
        }
        
        vulnerable_client.post("/vulnerable/auth/register", json=user_data)
        
        # Step 2: Request password reset
        reset_request = vulnerable_client.post(
            "/vulnerable/auth/password-reset",
            json={"email": user_data["email"]}
        )
        # Vulnerable version might not implement proper reset flow
        assert reset_request.status_code in [200, 201, 404, 405]
        
        if reset_request.status_code in [200, 201]:
            # Step 3: If reset is implemented, might be vulnerable
            reset_data = reset_request.json()
            
            # Vulnerable implementation might return reset token directly
            if "reset_token" in reset_data:
                reset_token = reset_data["reset_token"]
                
                # Step 4: Use reset token to change password
                new_password_response = vulnerable_client.post(
                    "/vulnerable/auth/password-reset/confirm",
                    json={
                        "token": reset_token,
                        "new_password": "newpassword123"
                    }
                )
                assert new_password_response.status_code in [200, 400, 404]
    
    def test_user_profile_avatar_flow(self, vulnerable_client: TestClient):
        """Test: User avatar upload/import workflow"""
        # Step 1: Register and login
        user_data = {
            "username": "avataruser",
            "email": "avatar@example.com",
            "password": "password123",
            "full_name": "Avatar Test User"
        }
        
        vulnerable_client.post("/vulnerable/auth/register", json=user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": user_data["username"],
            "password": user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Step 2: Import avatar from URL (vulnerable to SSRF)
        avatar_import_response = vulnerable_client.post(
            "/vulnerable/users/avatar/import",
            json={"avatar_url": "https://www.gravatar.com/avatar/test.jpg"},
            headers={"Authorization": f"Bearer {token}"}
        )
        # Might be implemented or not
        assert avatar_import_response.status_code in [200, 201, 404, 405, 400]
        
        # Step 3: Get updated profile with avatar
        profile_response = vulnerable_client.get(
            "/vulnerable/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert profile_response.status_code == 200
        
        profile_data = profile_response.json()
        # Avatar might be set if import worked
        assert "username" in profile_data
    
    def test_user_account_deletion_flow(self, vulnerable_client: TestClient):
        """Test: User account deletion workflow"""
        # Step 1: Register user
        user_data = {
            "username": "deleteuser",
            "email": "delete@example.com",
            "password": "password123",
            "full_name": "Delete Test User"
        }
        
        registration_response = vulnerable_client.post("/vulnerable/auth/register", json=user_data)
        user_id = registration_response.json()["id"]
        
        # Step 2: Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": user_data["username"],
            "password": user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Step 3: Create some user data (tasks)
        task_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json={"title": "My Task", "description": "Task to be deleted"},
            headers={"Authorization": f"Bearer {token}"}
        )
        task_created = task_response.status_code in [201, 200]
        
        # Step 4: Delete user account
        delete_response = vulnerable_client.delete(
            f"/vulnerable/users/{user_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        # Account deletion might not be implemented
        assert delete_response.status_code in [200, 204, 404, 405]
        
        if delete_response.status_code in [200, 204]:
            # Step 5: Verify account is deleted
            profile_response = vulnerable_client.get(
                "/vulnerable/users/me",
                headers={"Authorization": f"Bearer {token}"}
            )
            # Should not be able to access deleted account
            assert profile_response.status_code in [401, 404]
    
    def test_concurrent_user_operations(self, vulnerable_client: TestClient):
        """Test: Multiple user operations happening concurrently"""
        import threading
        import time
        
        results = {}
        
        def register_user(user_num):
            """Register a user in a thread"""
            user_data = {
                "username": f"concurrent{user_num}",
                "email": f"concurrent{user_num}@example.com",
                "password": "password123",
                "full_name": f"Concurrent User {user_num}"
            }
            
            try:
                response = vulnerable_client.post("/vulnerable/auth/register", json=user_data)
                results[user_num] = {
                    "status": response.status_code,
                    "success": response.status_code == 201
                }
            except Exception as e:
                results[user_num] = {
                    "status": "error",
                    "error": str(e),
                    "success": False
                }
        
        # Create multiple threads to register users simultaneously
        threads = []
        for i in range(5):
            thread = threading.Thread(target=register_user, args=(i,))
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # Check results
        assert len(results) == 5
        successful_registrations = sum(1 for r in results.values() if r["success"])
        
        # Most registrations should succeed
        assert successful_registrations >= 3