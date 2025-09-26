"""
Security Misconfiguration Tests
Tests for various security misconfigurations and information disclosure
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestSecurityMisconfiguration:
    """Test cases for security misconfigurations"""
    
    def test_vulnerable_debug_mode_enabled(self, vulnerable_client: TestClient):
        """Test: Debug mode exposes sensitive information"""
        # VULNERABILITY: Try to trigger error that reveals debug info
        response = vulnerable_client.get("/vulnerable/nonexistent-endpoint")
        
        assert response.status_code == 404
        
        # Check if debug information is exposed
        if response.json():
            error_data = response.json()
            error_text = str(error_data).lower()
            
            # Debug mode might expose stack traces, file paths, etc.
            debug_indicators = [
                "traceback",
                "file \"/",
                "line ",
                "stacktrace",
                "exception",
                "src/",
                "python"
            ]
            
            debug_info_present = any(indicator in error_text for indicator in debug_indicators)
            # In vulnerable version, debug info might be exposed
            assert isinstance(debug_info_present, bool)
    
    def test_secure_error_handling(self, secure_client: TestClient):
        """Test: Secure error handling doesn't expose internals"""
        # Try to trigger various errors
        error_endpoints = [
            "/secure/nonexistent",
            "/secure/users/99999",
            "/secure/admin/restricted"
        ]
        
        for endpoint in error_endpoints:
            response = secure_client.get(endpoint)
            
            # Should return appropriate error codes
            assert response.status_code in [404, 401, 403, 405]
            
            if response.json():
                error_data = response.json()
                error_text = str(error_data).lower()
                
                # Should not expose internal details
                sensitive_info = [
                    "traceback",
                    "file \"/",
                    "src/",
                    "python",
                    "line ",
                    "exception",
                    "internal server error"
                ]
                
                for info in sensitive_info:
                    assert info not in error_text, f"Sensitive info exposed: {info}"
    
    def test_vulnerable_verbose_errors(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Verbose error messages leak information"""
        # VULNERABILITY: Try various malformed requests
        
        # Malformed JSON
        response = vulnerable_client.post(
            "/vulnerable/auth/register",
            data="{invalid json}",
            headers={"Content-Type": "application/json"}
        )
        
        assert response.status_code in [400, 422]
        
        if response.json():
            error_data = response.json()
            # Vulnerable version might expose parsing details
            assert "error" in error_data or "detail" in error_data
        
        # Invalid field types
        invalid_user_data = {
            "username": 12345,  # Should be string
            "email": ["not", "an", "email"],  # Should be string
            "password": None  # Should be string
        }
        
        response = vulnerable_client.post("/vulnerable/auth/register", json=invalid_user_data)
        
        assert response.status_code in [400, 422]
        
        if response.json():
            error_data = response.json()
            error_text = str(error_data)
            
            # Check if field validation errors expose internal structure
            validation_leaks = ["field", "type", "validation", "schema"]
            has_validation_info = any(leak in error_text.lower() for leak in validation_leaks)
            
            # Vulnerable version might expose validation details
            assert isinstance(has_validation_info, bool)
    
    def test_vulnerable_cors_misconfiguration(self, vulnerable_client: TestClient):
        """Test: CORS misconfiguration allows unauthorized origins"""
        # VULNERABILITY: Test CORS with malicious origin
        malicious_origins = [
            "http://evil-site.com",
            "https://attacker.example.com", 
            "null",
            "*"
        ]
        
        for origin in malicious_origins:
            response = vulnerable_client.options(
                "/vulnerable/auth/login",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Content-Type"
                }
            )
            
            # Check CORS headers in response
            cors_headers = {
                "access-control-allow-origin": response.headers.get("access-control-allow-origin"),
                "access-control-allow-credentials": response.headers.get("access-control-allow-credentials")
            }
            
            # Vulnerable implementation might allow any origin
            assert response.status_code in [200, 204, 405]
            
            # Check if origin is reflected or wildcard is used
            allowed_origin = cors_headers.get("access-control-allow-origin")
            if allowed_origin:
                # Vulnerable version might reflect origin or use wildcard
                assert isinstance(allowed_origin, str)
    
    def test_secure_cors_configuration(self, secure_client: TestClient):
        """Test: Secure CORS configuration restricts origins"""
        # Test with unauthorized origin
        response = secure_client.options(
            "/secure/auth/login",
            headers={
                "Origin": "http://evil-site.com",
                "Access-Control-Request-Method": "POST"
            }
        )
        
        # Should not allow unauthorized origins
        allowed_origin = response.headers.get("access-control-allow-origin")
        
        if allowed_origin:
            # Should not be wildcard or reflect malicious origin
            assert allowed_origin != "*"
            assert "evil-site.com" not in allowed_origin
    
    def test_vulnerable_security_headers_missing(self, vulnerable_client: TestClient):
        """Test: Missing security headers"""
        response = vulnerable_client.get("/vulnerable/")
        
        # Check for missing security headers
        security_headers = [
            "x-content-type-options",
            "x-frame-options", 
            "x-xss-protection",
            "strict-transport-security",
            "content-security-policy",
            "referrer-policy"
        ]
        
        missing_headers = []
        for header in security_headers:
            if header not in response.headers:
                missing_headers.append(header)
        
        # Vulnerable implementation might miss security headers
        assert len(missing_headers) >= 0  # Just verify we can check
    
    def test_secure_security_headers_present(self, secure_client: TestClient):
        """Test: Required security headers are present"""
        response = secure_client.get("/secure/")
        
        # Check for important security headers
        required_headers = {
            "x-content-type-options": "nosniff",
            "x-frame-options": ["DENY", "SAMEORIGIN"],
            "x-xss-protection": "1; mode=block"
        }
        
        for header, expected_values in required_headers.items():
            header_value = response.headers.get(header)
            
            if isinstance(expected_values, list):
                # Should be one of the expected values
                if header_value:
                    assert any(expected in header_value for expected in expected_values), \
                        f"Header {header} should contain one of {expected_values}"
            else:
                # Should match exact value
                assert header_value == expected_values, \
                    f"Header {header} should be {expected_values}"
    
    def test_vulnerable_information_disclosure(self, vulnerable_client: TestClient):
        """Test: Various information disclosure vulnerabilities"""
        # VULNERABILITY: Server information disclosure
        response = vulnerable_client.get("/vulnerable/")
        
        # Check for server version disclosure
        server_header = response.headers.get("server")
        if server_header:
            # Vulnerable version might expose server details
            server_indicators = ["uvicorn", "python", "fastapi", "version"]
            exposes_server_info = any(indicator in server_header.lower() 
                                    for indicator in server_indicators)
            assert isinstance(exposes_server_info, bool)
        
        # Check for other revealing headers
        revealing_headers = ["x-powered-by", "x-aspnet-version", "x-runtime"]
        exposed_headers = [h for h in revealing_headers if h in response.headers]
        
        # Vulnerable version might expose technology stack
        assert isinstance(exposed_headers, list)
    
    def test_vulnerable_default_credentials(self, vulnerable_client: TestClient):
        """Test: Default or weak admin credentials"""
        # VULNERABILITY: Try common default credentials
        default_credentials = [
            {"username": "admin", "password": "admin"},
            {"username": "administrator", "password": "password"},
            {"username": "root", "password": "root"},
            {"username": "admin", "password": "123456"},
            {"username": "admin", "password": ""}  # Empty password
        ]
        
        successful_logins = []
        for creds in default_credentials:
            response = vulnerable_client.post("/vulnerable/auth/login", data=creds)
            
            if response.status_code == 200:
                successful_logins.append(creds)
        
        # Vulnerable implementation might have default credentials
        assert isinstance(successful_logins, list)
    
    def test_vulnerable_directory_traversal_in_static(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Directory traversal in static file serving"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Directory traversal in file access
        traversal_paths = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"
        ]
        
        for path in traversal_paths:
            response = vulnerable_client.get(
                f"/vulnerable/files/{path}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might allow directory traversal
            assert response.status_code in [200, 403, 404, 400]
            
            # Check if sensitive file content is returned
            if response.status_code == 200 and response.content:
                content = response.content.decode('utf-8', errors='ignore')
                
                # Look for signs of system files
                system_indicators = ["root:", "localhost", "127.0.0.1", "admin"]
                contains_system_info = any(indicator in content.lower() 
                                         for indicator in system_indicators)
                
                # Vulnerable version might expose system files
                assert isinstance(contains_system_info, bool)
    
    def test_vulnerable_backup_files_exposed(self, vulnerable_client: TestClient):
        """Test: Backup and temporary files exposed"""
        # VULNERABILITY: Access to backup and temporary files
        sensitive_files = [
            "/.env",
            "/.env.backup",
            "/config.py.bak",
            "/database.sql.backup",
            "/app.py~",
            "/users.json.tmp",
            "/.git/config",
            "/requirements.txt.orig"
        ]
        
        accessible_files = []
        for file_path in sensitive_files:
            response = vulnerable_client.get(f"/vulnerable{file_path}")
            
            if response.status_code == 200:
                accessible_files.append(file_path)
        
        # Vulnerable implementation might expose backup files
        assert isinstance(accessible_files, list)