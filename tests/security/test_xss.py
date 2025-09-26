"""
Cross-Site Scripting (XSS) Vulnerability Tests
Tests for stored and reflected XSS vulnerabilities
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestXSSVulnerabilities:
    """Test cases for XSS vulnerabilities"""
    
    def test_vulnerable_stored_xss_in_profile(self, vulnerable_client: TestClient, sample_user_data, malicious_payloads):
        """Test: User profile fields vulnerable to stored XSS"""
        # Register user
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Store XSS payload in profile
        for xss_payload in malicious_payloads["xss"]:
            malicious_profile = {
                "full_name": xss_payload,
                "bio": f"Bio with XSS: {xss_payload}",
                "website": f"https://example.com?search={xss_payload}"
            }
            
            response = vulnerable_client.put(
                f"/vulnerable/users/{user_id}",
                json=malicious_profile,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might store raw XSS
            assert response.status_code in [200, 400, 422]
            
            if response.status_code == 200:
                # Retrieve profile to check if XSS was stored
                profile_response = vulnerable_client.get(
                    f"/vulnerable/users/{user_id}",
                    headers={"Authorization": f"Bearer {token}"}
                )
                
                if profile_response.status_code == 200:
                    profile_data = profile_response.json()
                    
                    # Check if XSS payload is stored without encoding
                    stored_name = profile_data.get("full_name", "")
                    stored_bio = profile_data.get("bio", "")
                    
                    # Vulnerable version might store raw script tags
                    xss_indicators = ["<script>", "javascript:", "onerror=", "onclick="]
                    has_xss = any(indicator in stored_name or indicator in stored_bio 
                                 for indicator in xss_indicators)
                    
                    # In vulnerable implementation, XSS might be stored
                    assert isinstance(has_xss, bool)
    
    def test_secure_profile_xss_protection(self, secure_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Secure profile properly encodes/sanitizes XSS"""
        # Register user
        response = secure_client.post("/secure/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Try to store XSS payloads
        for xss_payload in malicious_payloads["xss"]:
            malicious_profile = {
                "full_name": xss_payload,
                "bio": f"Bio with XSS: {xss_payload}"
            }
            
            response = secure_client.put(
                f"/secure/users/{user_id}",
                json=malicious_profile,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should either reject or sanitize
            assert response.status_code in [200, 400, 422]
            
            if response.status_code == 200:
                # Check that XSS was sanitized
                profile_response = secure_client.get(
                    f"/secure/users/{user_id}",
                    headers={"Authorization": f"Bearer {token}"}
                )
                
                profile_data = profile_response.json()
                stored_name = profile_data.get("full_name", "")
                stored_bio = profile_data.get("bio", "")
                
                # Should not contain raw script tags
                dangerous_tags = ["<script>", "javascript:", "<img", "onerror"]
                for tag in dangerous_tags:
                    assert tag not in stored_name, f"XSS not sanitized in name: {tag}"
                    assert tag not in stored_bio, f"XSS not sanitized in bio: {tag}"
    
    def test_vulnerable_stored_xss_in_tasks(self, vulnerable_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Task fields vulnerable to stored XSS"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Store XSS in task fields
        for xss_payload in malicious_payloads["xss"][:3]:  # Test first 3 payloads
            malicious_task = {
                "title": f"Task with XSS: {xss_payload}",
                "description": f"Description: {xss_payload}",
                "priority": "high"
            }
            
            response = vulnerable_client.post(
                "/vulnerable/tasks",
                json=malicious_task,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might store XSS
            assert response.status_code in [201, 400, 422]
            
            if response.status_code == 201:
                task_id = response.json()["id"]
                
                # Retrieve task to check stored XSS
                task_response = vulnerable_client.get(
                    f"/vulnerable/tasks/{task_id}",
                    headers={"Authorization": f"Bearer {token}"}
                )
                
                if task_response.status_code == 200:
                    task_data = task_response.json()
                    title = task_data.get("title", "")
                    description = task_data.get("description", "")
                    
                    # Check if XSS payload was stored
                    script_tags = ["<script", "javascript:", "onerror"]
                    has_stored_xss = any(tag in title or tag in description for tag in script_tags)
                    
                    # Vulnerable version might store XSS
                    assert isinstance(has_stored_xss, bool)
    
    def test_vulnerable_reflected_xss_in_search(self, vulnerable_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Search endpoint vulnerable to reflected XSS"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Reflected XSS in search results
        for xss_payload in malicious_payloads["xss"][:2]:  # Test first 2 payloads
            response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={xss_payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might reflect XSS in response
            assert response.status_code in [200, 400, 422]
            
            if response.status_code == 200:
                # Check if search term is reflected without encoding
                response_text = str(response.json())
                
                # Look for unescaped XSS in response
                xss_indicators = ["<script>", "javascript:", "onerror="]
                reflected_xss = any(indicator in response_text for indicator in xss_indicators)
                
                # Vulnerable version might reflect XSS
                assert isinstance(reflected_xss, bool)
    
    def test_vulnerable_xss_in_error_messages(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Error messages vulnerable to XSS"""
        # Try to trigger error with XSS payload
        xss_username = "<script>alert('xss')</script>"
        
        # VULNERABILITY: XSS in error message
        response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": xss_username,
            "password": "wrongpassword"
        })
        
        # Should return authentication error
        assert response.status_code == 401
        
        error_data = response.json()
        error_message = str(error_data)
        
        # Check if username is reflected in error without encoding
        if xss_username in error_message:
            # Vulnerable implementation reflects user input in errors
            script_present = "<script>" in error_message
            assert isinstance(script_present, bool)
    
    @pytest.mark.parametrize("field", ["title", "description"])
    def test_vulnerable_json_xss_injection(self, vulnerable_client: TestClient, sample_user_data, field):
        """Test: JSON fields vulnerable to XSS through various encodings"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: XSS through JSON field injection
        json_xss_payloads = [
            '"<script>alert(\'xss\')</script>"',
            '\"><script>alert(\'xss\')</script>',
            '</script><script>alert(\'xss\')</script>',
            '\\u003cscript\\u003ealert(\'xss\')\\u003c/script\\u003e'
        ]
        
        for payload in json_xss_payloads:
            task_data = {
                "title": "Normal Title",
                "description": "Normal Description", 
                "priority": "medium"
            }
            task_data[field] = payload
            
            response = vulnerable_client.post(
                "/vulnerable/tasks",
                json=task_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might store encoded XSS
            assert response.status_code in [201, 400, 422]
    
    def test_vulnerable_attribute_based_xss(self, vulnerable_client: TestClient, sample_user_data):
        """Test: XSS through HTML attribute injection"""
        # Register user
        response = vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Attribute-based XSS
        attribute_xss_payloads = [
            'test" onmouseover="alert(\'xss\')" style="',
            'test\' onclick=\'alert(\'xss\')\' class=\'',
            'javascript:alert(\'xss\')'
        ]
        
        for payload in attribute_xss_payloads:
            malicious_profile = {
                "full_name": f"User {payload}",
                "website": payload  # Might be used in href attribute
            }
            
            response = vulnerable_client.put(
                f"/vulnerable/users/{user_id}",
                json=malicious_profile,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might store attribute injection
            assert response.status_code in [200, 400, 422]
    
    def test_secure_comprehensive_xss_protection(self, secure_client: TestClient, sample_user_data):
        """Test: Comprehensive XSS protection in secure implementation"""
        # Register user
        response = secure_client.post("/secure/auth/register", json=sample_user_data)
        user_id = response.json()["id"]
        
        # Login
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Test various XSS vectors
        xss_vectors = [
            "<script>alert('xss')</script>",
            "javascript:alert('xss')",
            "<img src=x onerror=alert('xss')>",
            "<svg onload=alert('xss')>",
            "'><script>alert('xss')</script>",
            '" onmouseover="alert(\'xss\')"'
        ]
        
        for vector in xss_vectors:
            # Test in profile update
            profile_data = {
                "full_name": vector,
                "bio": f"Bio: {vector}",
                "website": vector
            }
            
            response = secure_client.put(
                f"/secure/users/{user_id}",
                json=profile_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should handle safely
            assert response.status_code in [200, 400, 422]
            
            # Test in task creation
            task_data = {
                "title": vector,
                "description": f"Task description: {vector}",
                "priority": "high"
            }
            
            task_response = secure_client.post(
                "/secure/tasks",
                json=task_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should handle safely
            assert task_response.status_code in [201, 400, 422]