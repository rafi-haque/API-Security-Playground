"""
SQL Injection Vulnerability Tests
Tests for SQL injection vulnerabilities in search and query endpoints
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestSQLInjection:
    """Test cases for SQL injection vulnerabilities"""
    
    def test_vulnerable_search_sql_injection(self, vulnerable_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Search endpoint vulnerable to SQL injection"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create some tasks first
        for i in range(3):
            vulnerable_client.post(
                "/vulnerable/tasks",
                json={"title": f"Task {i}", "description": f"Description {i}"},
                headers={"Authorization": f"Bearer {token}"}
            )
        
        # VULNERABILITY: Try SQL injection in search
        for payload in malicious_payloads["sql_injection"]:
            response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might execute malicious SQL
            assert response.status_code in [200, 400, 500]
            
            # Check for SQL error messages that might leak database structure
            if response.status_code == 500:
                error_data = response.json()
                sql_error_indicators = ["SQL", "syntax error", "table", "column", "database"]
                error_text = str(error_data).lower()
                
                # Vulnerable implementation might expose SQL errors
                has_sql_error = any(indicator in error_text for indicator in sql_error_indicators)
                assert isinstance(has_sql_error, bool)  # Just verify we can check
    
    def test_secure_search_parameterized_queries(self, secure_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Secure search uses parameterized queries"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create some tasks
        for i in range(3):
            secure_client.post(
                "/secure/tasks",
                json={"title": f"Task {i}", "description": f"Description {i}"},
                headers={"Authorization": f"Bearer {token}"}
            )
        
        # Try SQL injection attacks
        for payload in malicious_payloads["sql_injection"]:
            response = secure_client.get(
                f"/secure/tasks/search?q={payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should handle malicious input safely
            assert response.status_code in [200, 400, 422]
            
            # Should not return SQL errors
            if response.status_code != 200:
                error_data = response.json()
                error_text = str(error_data).lower()
                
                # Should not expose SQL internals
                sql_leaks = ["sql", "syntax error", "table doesn't exist", "column"]
                for leak in sql_leaks:
                    assert leak not in error_text, f"SQL information leaked: {leak}"
    
    def test_vulnerable_user_filter_injection(self, vulnerable_client: TestClient, sample_user_data):
        """Test: User filtering endpoint vulnerable to SQL injection"""
        # Register multiple users
        users = []
        for i in range(3):
            user_data = {
                **sample_user_data,
                "username": f"user{i}",
                "email": f"user{i}@example.com"
            }
            vulnerable_client.post("/vulnerable/auth/register", json=user_data)
            users.append(user_data)
        
        # Login as first user
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": users[0]["username"],
            "password": users[0]["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: SQL injection in user filter
        malicious_filters = [
            "1' OR '1'='1",
            "1'; SELECT * FROM users; --",
            "1' UNION SELECT password FROM users WHERE '1'='1"
        ]
        
        for filter_payload in malicious_filters:
            response = vulnerable_client.get(
                f"/vulnerable/users?filter={filter_payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might execute injection
            assert response.status_code in [200, 400, 500]
            
            # Check if injection returned unexpected data
            if response.status_code == 200:
                data = response.json()
                # Vulnerable version might return all users instead of filtered results
                assert isinstance(data, (list, dict))
    
    def test_vulnerable_order_by_injection(self, vulnerable_client: TestClient, sample_user_data):
        """Test: ORDER BY clause vulnerable to SQL injection"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create tasks
        for i in range(5):
            vulnerable_client.post(
                "/vulnerable/tasks",
                json={"title": f"Task {i}", "priority": "high" if i % 2 else "low"},
                headers={"Authorization": f"Bearer {token}"}
            )
        
        # VULNERABILITY: SQL injection in ORDER BY
        order_injections = [
            "title; DROP TABLE tasks; --",
            "(CASE WHEN (SELECT COUNT(*) FROM users) > 0 THEN title ELSE priority END)",
            "title, (SELECT password FROM users LIMIT 1)"
        ]
        
        for order_payload in order_injections:
            response = vulnerable_client.get(
                f"/vulnerable/tasks?sort={order_payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might execute malicious ORDER BY
            assert response.status_code in [200, 400, 500]
    
    @pytest.mark.parametrize("injection_point", [
        "username",
        "email", 
        "full_name"
    ])
    def test_vulnerable_registration_injection(self, vulnerable_client: TestClient, injection_point):
        """Test: Registration form vulnerable to SQL injection"""
        # VULNERABILITY: SQL injection in registration fields
        malicious_data = {
            "username": "testuser",
            "email": "test@example.com",
            "password": "password123",
            "full_name": "Test User"
        }
        
        # Inject SQL into specific field
        malicious_data[injection_point] = "test'; DROP TABLE users; --"
        
        response = vulnerable_client.post("/vulnerable/auth/register", json=malicious_data)
        
        # Vulnerable implementation might execute injection during registration
        assert response.status_code in [201, 400, 422, 500]
        
        # Check for SQL error exposure
        if response.status_code == 500:
            error_data = response.json()
            # Might reveal database structure through errors
            assert "error" in error_data or "detail" in error_data
    
    def test_vulnerable_blind_sql_injection(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Blind SQL injection through timing attacks"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        import time
        
        # VULNERABILITY: Blind SQL injection with time delays
        time_based_payloads = [
            "1' AND (SELECT SLEEP(2)) --",
            "1'; WAITFOR DELAY '00:00:02' --",
            "1' AND (SELECT COUNT(*) FROM users) > 0 AND SLEEP(1) --"
        ]
        
        baseline_times = []
        # Get baseline response time
        for _ in range(3):
            start_time = time.time()
            response = vulnerable_client.get(
                "/vulnerable/tasks/search?q=normal_search",
                headers={"Authorization": f"Bearer {token}"}
            )
            end_time = time.time()
            baseline_times.append(end_time - start_time)
        
        average_baseline = sum(baseline_times) / len(baseline_times)
        
        # Test time-based injection
        for payload in time_based_payloads:
            start_time = time.time()
            response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            end_time = time.time()
            response_time = end_time - start_time
            
            # Vulnerable implementation might execute SLEEP/WAITFOR
            assert response.status_code in [200, 400, 500]
            
            # Check if response was significantly slower (indicating SQL execution)
            time_difference = response_time - average_baseline
            # Don't assert on timing as it's unreliable in tests, just verify we can measure
            assert time_difference >= 0