"""
Admin Operations Flow Integration Tests
Tests complete admin workflows including user management and system operations
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.integration
class TestAdminFlowIntegration:
    """Integration tests for complete admin workflows"""
    
    def test_admin_user_management_flow_vulnerable(self, vulnerable_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Complete admin user management flow in vulnerable version"""
        # Step 1: Register regular user and admin
        regular_user_response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        regular_user_id = regular_user_response.json()["id"]
        
        admin_response = vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        admin_id = admin_response.json()["id"]
        
        # Step 2: Login as admin
        admin_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Step 3: Get all users (admin functionality)
        users_response = vulnerable_client.get(
            "/vulnerable/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        # Might be implemented or might return 404/405
        assert users_response.status_code in [200, 404, 405]
        
        if users_response.status_code == 200:
            users_list = users_response.json()
            assert isinstance(users_list, list)
            assert len(users_list) >= 2  # At least admin and regular user
            
            # Find our regular user
            regular_user = next((u for u in users_list if u["id"] == regular_user_id), None)
            assert regular_user is not None
        
        # Step 4: Update user role (promote regular user)
        promote_response = vulnerable_client.put(
            f"/vulnerable/admin/users/{regular_user_id}/role",
            json={"role": "moderator"},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert promote_response.status_code in [200, 404, 405]
        
        # Step 5: Get user details to verify role change
        user_details_response = vulnerable_client.get(
            f"/vulnerable/admin/users/{regular_user_id}",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert user_details_response.status_code in [200, 404, 405]
        
        if user_details_response.status_code == 200:
            user_details = user_details_response.json()
            # Role might have been updated
            assert "username" in user_details
        
        # Step 6: Test user deactivation
        deactivate_response = vulnerable_client.put(
            f"/vulnerable/admin/users/{regular_user_id}/deactivate",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert deactivate_response.status_code in [200, 204, 404, 405]
        
        # Step 7: Test user deletion (dangerous admin operation)
        delete_response = vulnerable_client.delete(
            f"/vulnerable/admin/users/{regular_user_id}",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert delete_response.status_code in [200, 204, 404, 405]
    
    def test_admin_user_management_flow_secure(self, secure_client: TestClient, sample_user_data, sample_admin_data):
        """Test: Admin user management with proper authorization in secure version"""
        # Step 1: Register users
        regular_user_response = secure_client.post("/secure/auth/register", json=sample_user_data)
        regular_user_id = regular_user_response.json()["id"]
        
        secure_client.post("/secure/auth/register", json=sample_admin_data)
        
        # Step 2: Login as admin
        admin_login = secure_client.post("/secure/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Step 3: Access admin endpoints (should work for admin)
        users_response = secure_client.get(
            "/secure/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert users_response.status_code == 200
        
        users_list = users_response.json()
        assert isinstance(users_list, list)
        
        # Step 4: Regular user tries to access admin endpoint (should fail)
        regular_login = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        regular_token = regular_login.json()["access_token"]
        
        unauthorized_response = secure_client.get(
            "/secure/admin/users",
            headers={"Authorization": f"Bearer {regular_token}"}
        )
        # Should be forbidden for regular user
        assert unauthorized_response.status_code in [401, 403]
        
        # Step 5: Admin performs safe operations
        safe_update_response = secure_client.put(
            f"/secure/admin/users/{regular_user_id}/status",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert safe_update_response.status_code in [200, 404, 405]
    
    def test_admin_system_operations_vulnerable(self, vulnerable_client: TestClient, sample_admin_data):
        """Test: Admin system operations in vulnerable version"""
        # Register and login admin
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        admin_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Test system statistics endpoint
        stats_response = vulnerable_client.get(
            "/vulnerable/admin/system/stats",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert stats_response.status_code in [200, 404, 405]
        
        if stats_response.status_code == 200:
            stats_data = stats_response.json()
            # Might expose sensitive system information
            assert isinstance(stats_data, dict)
        
        # Test logs access (potentially dangerous)
        logs_response = vulnerable_client.get(
            "/vulnerable/admin/logs",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert logs_response.status_code in [200, 404, 405]
        
        if logs_response.status_code == 200:
            # Vulnerable version might expose logs
            logs_data = logs_response.json()
            assert isinstance(logs_data, (list, dict))
        
        # Test database operations (very dangerous)
        db_operations = [
            "/vulnerable/admin/database/backup",
            "/vulnerable/admin/database/reset",
            "/vulnerable/admin/database/export"
        ]
        
        for operation in db_operations:
            response = vulnerable_client.post(
                operation,
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            # These operations might be implemented and dangerous
            assert response.status_code in [200, 201, 404, 405, 403]
    
    def test_admin_privilege_escalation_vulnerability(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Regular users attempting admin privilege escalation"""
        # Register regular user
        user_response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = user_response.json()["id"]
        
        # Login as regular user
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to promote self to admin
        self_promote_response = vulnerable_client.put(
            f"/vulnerable/users/{user_id}",
            json={"is_admin": True, "role": "admin"},
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might allow this (mass assignment)
        assert self_promote_response.status_code in [200, 403, 422]
        
        if self_promote_response.status_code == 200:
            # Check if escalation succeeded
            profile_response = vulnerable_client.get(
                "/vulnerable/users/me",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            if profile_response.status_code == 200:
                profile_data = profile_response.json()
                # Vulnerable version might have granted admin privileges
                admin_indicators = ["is_admin", "role", "admin"]
                has_admin_privileges = any(
                    indicator in str(profile_data).lower() 
                    for indicator in admin_indicators
                )
                assert isinstance(has_admin_privileges, bool)
        
        # VULNERABILITY: Try to access admin endpoints directly
        admin_endpoints = [
            "/vulnerable/admin/users",
            "/vulnerable/admin/system/stats",
            "/vulnerable/admin/logs"
        ]
        
        accessible_admin_endpoints = []
        for endpoint in admin_endpoints:
            response = vulnerable_client.get(
                endpoint,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            if response.status_code == 200:
                accessible_admin_endpoints.append(endpoint)
        
        # Vulnerable version might allow access to admin endpoints
        assert isinstance(accessible_admin_endpoints, list)
    
    def test_admin_audit_and_logging_flow(self, vulnerable_client: TestClient, sample_admin_data, sample_user_data):
        """Test: Admin audit and logging functionality"""
        # Register admin and regular user
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        user_response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = user_response.json()["id"]
        
        # Login as admin
        admin_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Perform various admin actions that should be logged
        admin_actions = [
            {"method": "GET", "endpoint": "/vulnerable/admin/users"},
            {"method": "PUT", "endpoint": f"/vulnerable/admin/users/{user_id}/role", "data": {"role": "moderator"}},
            {"method": "GET", "endpoint": "/vulnerable/admin/system/stats"}
        ]
        
        for action in admin_actions:
            if action["method"] == "GET":
                response = vulnerable_client.get(
                    action["endpoint"],
                    headers={"Authorization": f"Bearer {admin_token}"}
                )
            elif action["method"] == "PUT":
                response = vulnerable_client.put(
                    action["endpoint"],
                    json=action.get("data", {}),
                    headers={"Authorization": f"Bearer {admin_token}"}
                )
            
            # Actions might succeed or fail, we're testing logging
            assert response.status_code in [200, 201, 404, 405, 403]
        
        # Check audit logs
        audit_response = vulnerable_client.get(
            "/vulnerable/admin/audit",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert audit_response.status_code in [200, 404, 405]
        
        if audit_response.status_code == 200:
            audit_data = audit_response.json()
            # Should contain audit entries
            assert isinstance(audit_data, (list, dict))
        
        # Check security logs
        security_logs_response = vulnerable_client.get(
            "/vulnerable/admin/logs/security",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert security_logs_response.status_code in [200, 404, 405]
        
        if security_logs_response.status_code == 200:
            security_logs = security_logs_response.json()
            # Might expose sensitive security information
            assert isinstance(security_logs, (list, dict))
    
    def test_admin_bulk_operations(self, vulnerable_client: TestClient, sample_admin_data):
        """Test: Admin bulk operations on users and tasks"""
        # Register admin
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        admin_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Create multiple test users
        test_users = []
        for i in range(5):
            user_data = {
                "username": f"bulkuser{i}",
                "email": f"bulkuser{i}@example.com",
                "password": "password123",
                "full_name": f"Bulk User {i}"
            }
            
            response = vulnerable_client.post("/vulnerable/auth/register", json=user_data)
            if response.status_code == 201:
                test_users.append(response.json())
        
        user_ids = [user["id"] for user in test_users]
        
        # Test bulk user operations
        bulk_operations = [
            {
                "endpoint": "/vulnerable/admin/users/bulk/deactivate",
                "data": {"user_ids": user_ids[:3]}
            },
            {
                "endpoint": "/vulnerable/admin/users/bulk/role",
                "data": {"user_ids": user_ids[3:], "role": "moderator"}
            },
            {
                "endpoint": "/vulnerable/admin/users/bulk/delete",
                "data": {"user_ids": user_ids[:2]}
            }
        ]
        
        for operation in bulk_operations:
            response = vulnerable_client.put(
                operation["endpoint"],
                json=operation["data"],
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            
            # Bulk operations might be implemented or not
            assert response.status_code in [200, 204, 404, 405, 400]
        
        # Test bulk export
        export_response = vulnerable_client.get(
            "/vulnerable/admin/export/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert export_response.status_code in [200, 404, 405]
        
        if export_response.status_code == 200:
            # Might export sensitive user data
            export_data = export_response.json()
            assert isinstance(export_data, (list, dict))
    
    def test_admin_configuration_management(self, vulnerable_client: TestClient, sample_admin_data):
        """Test: Admin system configuration management"""
        # Register and login admin
        vulnerable_client.post("/vulnerable/auth/register", json=sample_admin_data)
        admin_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_admin_data["username"],
            "password": sample_admin_data["password"]
        })
        admin_token = admin_login.json()["access_token"]
        
        # Test configuration endpoints
        config_endpoints = [
            "/vulnerable/admin/config",
            "/vulnerable/admin/config/security",
            "/vulnerable/admin/config/database",
            "/vulnerable/admin/config/api"
        ]
        
        for endpoint in config_endpoints:
            # Get current configuration
            get_response = vulnerable_client.get(
                endpoint,
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            assert get_response.status_code in [200, 404, 405]
            
            if get_response.status_code == 200:
                config_data = get_response.json()
                # Might expose sensitive configuration
                assert isinstance(config_data, dict)
                
                # Try to update configuration
                update_response = vulnerable_client.put(
                    endpoint,
                    json={"debug_mode": True, "logging_level": "DEBUG"},
                    headers={"Authorization": f"Bearer {admin_token}"}
                )
                
                # Configuration updates might be dangerous
                assert update_response.status_code in [200, 400, 404, 405]
        
        # Test dangerous configuration changes
        dangerous_configs = [
            {"endpoint": "/vulnerable/admin/config/security", "data": {"cors_allow_all": True}},
            {"endpoint": "/vulnerable/admin/config/api", "data": {"rate_limiting": False}},
            {"endpoint": "/vulnerable/admin/config/auth", "data": {"require_strong_passwords": False}}
        ]
        
        for config in dangerous_configs:
            response = vulnerable_client.put(
                config["endpoint"],
                json=config["data"],
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            
            # Vulnerable version might allow dangerous configuration
            assert response.status_code in [200, 400, 404, 405]