# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025 The Linux Foundation

"""
Comprehensive test suite for HTTP API Test Tool.

This test suite covers all the functionality of the HTTP API testing tool,
including various scenarios, error conditions, and edge cases.

Test Categories:
- Unit Tests (TestHTTPAPITester): Mock-based tests for individual methods
- Integration Tests (TestIntegration): Workflow tests using mocks

External Dependencies:
All external HTTP calls have been removed from pytest tests to ensure
fast, reliable test execution without network dependencies. Response time
and delay testing is handled by the GitHub Actions workflow using a local
go-httpbin service in testing.yaml.

Test Markers:
- @pytest.mark.unit: Unit tests that can be run independently
- @pytest.mark.integration: Integration tests for complete workflows

Usage:
- Run all tests: pytest tests/
- Run only unit tests: pytest tests/ -m "unit"
- Run only integration tests: pytest tests/ -m "integration"
- Exclude integration tests: pytest tests/ -m "not integration"
"""

import importlib.util
import io
import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import Mock, patch

import pycurl
import pytest

from http_api_tool.cli import (
    _log_action_parameters,  # pyright: ignore[reportPrivateUsage]  # Tests private CLI logging.
)
from http_api_tool.curl_client import (
    check_regex_match,
    create_curl_handle,
    parse_headers_to_json,
    perform_request,
)
from http_api_tool.reporting import ActionReporter
from http_api_tool.sanitize import (
    extract_url_credentials,
    parse_url,
    sanitize_headers_for_logging,
    sanitize_request_body_for_logging,
    sanitize_url_for_logging,
)
from http_api_tool.validation import validate_inputs
from http_api_tool.verifier import HTTPAPITester


@pytest.mark.unit
class TestHTTPAPITester:
    """Unit tests for HTTPAPITester functionality.

    These tests use mocks to isolate individual methods and test them
    without external dependencies.
    """

    verifier: HTTPAPITester  # pyright: ignore[reportUninitializedInstanceVariable]
    reporter: ActionReporter  # pyright: ignore[reportUninitializedInstanceVariable]
    temp_summary: Any = None
    temp_output: Any = None

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.reporter = ActionReporter()
        self.verifier = HTTPAPITester(self.reporter)
        # Create temporary files for GitHub Actions simulation
        self.temp_summary = tempfile.NamedTemporaryFile(mode="w+", delete=False)
        self.temp_output = tempfile.NamedTemporaryFile(mode="w+", delete=False)

        # Set environment variables
        os.environ["GITHUB_STEP_SUMMARY"] = self.temp_summary.name
        os.environ["GITHUB_OUTPUT"] = self.temp_output.name

        self.reporter.step_summary_file = self.temp_summary.name
        self.reporter.github_output_file = self.temp_output.name

    def teardown_method(self) -> None:
        """Clean up test fixtures."""
        # Clean up temp files
        try:
            os.unlink(self.temp_summary.name)
            os.unlink(self.temp_output.name)
        except OSError:
            pass

        # Clean up environment variables
        for key in ["GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "HTTP_API_URL"]:
            if key in os.environ:
                del os.environ[key]

    def test_parse_url_basic(self) -> None:
        """Test basic URL parsing."""
        url = "https://example.com:8080/api/v1"
        result = parse_url(url)

        assert result["protocol"] == "https"
        assert result["host"] == "example.com"
        assert result["port"] == 8080
        assert result["path"] == "/api/v1"

    def test_parse_url_with_credentials(self) -> None:
        """Test URL parsing with embedded credentials."""
        url = "http://user:pass@example.com/api"
        result = parse_url(url)

        assert result["protocol"] == "http"
        assert result["host"] == "example.com"
        assert result["port"] == 80  # Default HTTP port
        assert result["path"] == "/api"
        assert "username" not in result
        assert "password" not in result
        assert "user:pass@" not in result["clean_url"]

    def test_parse_url_default_ports(self) -> None:
        """Test URL parsing with default ports."""
        # HTTP default port
        result = parse_url("http://example.com")
        assert result["port"] == 80

        # HTTPS default port
        result = parse_url("https://example.com")
        assert result["port"] == 443

    def test_extract_url_credentials_basic(self) -> None:
        """Test credential extraction from URL without credentials."""
        username, password = extract_url_credentials("https://example.com/api")
        assert username is None
        assert password == ""

    def test_extract_url_credentials_with_creds(self) -> None:
        """Test credential extraction from URL with username and password."""
        username, password = extract_url_credentials("http://user:pass@example.com/api")
        assert username == "user"
        assert password == "pass"

    def test_extract_url_credentials_username_only(self) -> None:
        """Test credential extraction from URL with username only."""
        username, password = extract_url_credentials("http://user@example.com/api")
        assert username == "user"
        assert password == ""

    def test_extract_url_credentials_empty_username(self) -> None:
        """Test credential extraction from URL with empty username."""
        username, password = extract_url_credentials("http://:pass@example.com/api")
        assert username == ""
        assert password == "pass"

    @patch.object(ActionReporter, "emit_workflow_command")
    def test_mask_credentials_github_actions(self, mock_emit: Mock) -> None:
        """Test that credentials are masked when running in GitHub Actions."""
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.reporter.mask_credentials("user", "pass")
            mock_emit.assert_any_call("::add-mask::user")
            mock_emit.assert_any_call("::add-mask::pass")

    @patch.object(ActionReporter, "emit_workflow_command")
    def test_mask_credentials_not_github_actions(self, mock_emit: Mock) -> None:
        """Test that credentials are not masked outside GitHub Actions."""
        env = os.environ.copy()
        _ = env.pop("GITHUB_ACTIONS", None)
        with patch.dict(os.environ, env, clear=True):
            self.reporter.mask_credentials("user", "pass")
            mock_emit.assert_not_called()

    @patch.object(ActionReporter, "emit_workflow_command")
    def test_mask_credentials_escapes_special_chars(self, mock_emit: Mock) -> None:
        """Test that special characters are escaped in mask commands."""
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.reporter.mask_credentials("user%name", "pa\nss\r")
            mock_emit.assert_any_call("::add-mask::user%25name")
            mock_emit.assert_any_call("::add-mask::pa%0Ass%0D")

    def test_escape_workflow_value(self) -> None:
        """Test escaping of GitHub Actions workflow command values."""
        assert self.reporter.escape_workflow_value("plain") == "plain"
        assert self.reporter.escape_workflow_value("a%b") == "a%25b"
        assert self.reporter.escape_workflow_value("a\nb") == "a%0Ab"
        assert self.reporter.escape_workflow_value("a\rb") == "a%0Db"
        assert self.reporter.escape_workflow_value("a%\r\n") == "a%25%0D%0A"

    def test_emit_workflow_command(
        self, capsysbinary: pytest.CaptureFixture[bytes]
    ) -> None:
        """Test that workflow commands are written as binary to stdout."""
        self.reporter.emit_workflow_command("::add-mask::secret")
        captured = capsysbinary.readouterr()
        assert captured.out == b"::add-mask::secret\n"

    def test_parse_url_ipv6(self) -> None:
        """Test URL parsing preserves IPv6 bracket notation."""
        result = parse_url("http://[::1]:8080/api")
        assert result["host"] == "::1"
        assert result["port"] == 8080
        assert "[::1]:8080" in result["clean_url"]

    def test_validate_inputs_basic(self) -> None:
        """Test basic input validation."""
        inputs = {
            "url": "https://example.com",
            "retries": "3",
            "curl_timeout": "5",
            "expected_http_code": "200",
            "verify_ssl": "true",
            "debug": "false",
        }

        result = validate_inputs(**inputs)

        assert result["url"] == "https://example.com"
        assert result["retries"] == 3
        assert result["curl_timeout"] == 5
        assert result["expected_http_code"] == 200
        assert result["verify_ssl"] is True
        assert result["debug"] is False

    def test_validate_inputs_environment_fallback(self) -> None:
        """Test URL fallback to environment variable."""
        os.environ["HTTP_API_URL"] = "https://env-example.com"

        inputs = {"retries": "3"}
        result = validate_inputs(**inputs)

        assert result["url"] == "https://env-example.com"

    def test_validate_inputs_missing_url(self) -> None:
        """Test validation error for missing URL in GitHub Actions context."""
        inputs = {"retries": "3"}

        # Mock GitHub Actions environment
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            with pytest.raises(ValueError, match="Error: a URL must be provided"):
                _ = validate_inputs(**inputs)

    def test_validate_inputs_missing_url_cli(self) -> None:
        """Test that missing URL in CLI context does not raise error in validate_inputs."""
        inputs = {"retries": "3"}

        # Ensure we're not in GitHub Actions context
        with patch.dict(os.environ, {}, clear=True):
            # This should not raise an error since URL validation is skipped in CLI mode
            result = validate_inputs(**inputs)
            assert result["retries"] == 3

    def test_validate_inputs_invalid_integer(self) -> None:
        """Test validation error for invalid integer inputs."""
        inputs = {"url": "https://example.com", "retries": "invalid"}

        with pytest.raises(ValueError, match="retries must be a positive integer"):
            _ = validate_inputs(**inputs)

    def test_validate_inputs_negative_integer(self) -> None:
        """Test validation error for negative integer inputs."""
        inputs = {"url": "https://example.com", "retries": "-1"}

        with pytest.raises(ValueError, match="retries must be a positive integer"):
            _ = validate_inputs(**inputs)

    def test_validate_inputs_invalid_regex(self) -> None:
        """Test validation error for invalid regex."""
        inputs = {
            "url": "https://example.com",
            "regex": "[",  # Invalid regex - unclosed bracket
        }

        with pytest.raises(ValueError, match="Invalid regular expression syntax"):
            _ = validate_inputs(**inputs)

    def test_validate_inputs_invalid_json_headers(self) -> None:
        """Test validation error for invalid JSON headers."""
        inputs = {"url": "https://example.com", "request_headers": "{invalid json}"}

        with pytest.raises(ValueError, match="request_headers must be valid JSON"):
            _ = validate_inputs(**inputs)

    def test_validate_inputs_valid_json_headers(self) -> None:
        """Test validation with valid JSON headers."""
        inputs = {
            "url": "https://example.com",
            "request_headers": '{"Content-Type": "application/json", "X-API-Key": "test"}',
        }

        result = validate_inputs(**inputs)
        assert (
            result["request_headers"]
            == '{"Content-Type": "application/json", "X-API-Key": "test"}'
        )

    def test_parse_headers_to_json(self) -> None:
        """Test HTTP headers parsing to JSON."""
        headers_text = """HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 123
Server: nginx/1.18.0
X-Custom-Header: test-value

"""

        result = parse_headers_to_json(headers_text)
        parsed = json.loads(result)

        assert parsed["Content-Type"] == "application/json"
        assert parsed["Content-Length"] == "123"
        assert parsed["Server"] == "nginx/1.18.0"
        assert parsed["X-Custom-Header"] == "test-value"

    def test_parse_headers_to_json_empty(self) -> None:
        """Test headers parsing with empty input."""
        result = parse_headers_to_json("")
        assert result == "{}"

    def test_check_regex_match_success(self) -> None:
        """Test successful regex matching."""
        response_body = b'{"status": "success", "message": "API is working"}'
        regex_pattern = r'"status":\s*"success"'

        result = check_regex_match(response_body, regex_pattern)
        assert result is True

    def test_check_regex_match_failure(self) -> None:
        """Test failed regex matching."""
        response_body = b'{"status": "error", "message": "API is down"}'
        regex_pattern = r'"status":\s*"success"'

        result = check_regex_match(response_body, regex_pattern)
        assert result is False

    def test_check_regex_match_no_pattern(self) -> None:
        """Test regex matching with no pattern (should return True)."""
        response_body = b'{"status": "success"}'

        result = check_regex_match(response_body, "")
        assert result is True

    def test_handle_curl_error_non_fatal(self) -> None:
        """Test handling of non-fatal cURL errors."""
        # Test connection timeout (should continue retrying)
        result = self.verifier.handle_curl_error(7)
        assert result is True

    def test_handle_curl_error_fatal(self) -> None:
        """Test handling of fatal cURL errors."""
        # Test SSL error (should stop retrying)
        result = self.verifier.handle_curl_error(35)
        assert result is False

    def test_handle_curl_error_unknown(self) -> None:
        """Test handling of unknown cURL errors."""
        # Test unknown error code (should continue retrying)
        result = self.verifier.handle_curl_error(999)
        assert result is True

    def test_write_step_summary(self) -> None:
        """Test writing to GitHub Actions step summary."""
        self.reporter.write_step_summary("Test summary message")

        with open(self.temp_summary.name) as f:
            content = f.read()

        assert "Test summary message\n" in content

    def test_write_github_output_single_line(self) -> None:
        """Test writing single-line output to GitHub Actions."""
        self.reporter.write_github_output("test_key", "test_value")

        with open(self.temp_output.name) as f:
            content = f.read()

        assert "test_key=test_value\n" in content

    def test_write_github_output_multi_line(self) -> None:
        """Test writing multi-line output to GitHub Actions."""
        multi_line_value = "line1\nline2\nline3"
        self.reporter.write_github_output("test_key", multi_line_value)

        with open(self.temp_output.name) as f:
            content = f.read()

        assert "test_key<<EOF\nline1\nline2\nline3\nEOF\n" in content

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_basic(self, mock_curl_class: Mock) -> None:
        """Test basic cURL handle creation."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        _ = create_curl_handle(self.reporter, **config)

        # Verify basic settings were applied
        mock_curl.setopt.assert_any_call(pycurl.URL, "https://example.com")
        mock_curl.setopt.assert_any_call(pycurl.TIMEOUT, 5)
        mock_curl.setopt.assert_any_call(pycurl.CUSTOMREQUEST, "GET")
        mock_curl.setopt.assert_any_call(pycurl.VERBOSE, False)

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_ssl_disabled(self, mock_curl_class: Mock) -> None:
        """Test cURL handle creation with SSL verification disabled."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": False,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        _ = create_curl_handle(self.reporter, **config)

        # Verify SSL verification was disabled
        mock_curl.setopt.assert_any_call(pycurl.SSL_VERIFYPEER, 0)
        mock_curl.setopt.assert_any_call(pycurl.SSL_VERIFYHOST, 0)

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_with_auth(self, mock_curl_class: Mock) -> None:
        """Test cURL handle creation with authentication."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "auth_string": "user:password",
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        _ = create_curl_handle(self.reporter, **config)

        # Verify authentication was set
        mock_curl.setopt.assert_any_call(pycurl.USERPWD, "user:password")

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_with_body(self, mock_curl_class: Mock) -> None:
        """Test cURL handle creation with request body."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "POST",
            "request_body": '{"test": "data"}',
            "content_type": "application/json",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        _ = create_curl_handle(self.reporter, **config)

        # Verify body was set
        expected_body = b'{"test": "data"}'
        mock_curl.setopt.assert_any_call(pycurl.POSTFIELDS, expected_body)
        mock_curl.setopt.assert_any_call(pycurl.POSTFIELDSIZE, len(expected_body))

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_with_headers(self, mock_curl_class: Mock) -> None:
        """Test cURL handle creation with custom headers."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "GET",
            "request_headers": '{"X-API-Key": "test123", "X-Custom": "value"}',
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        _ = create_curl_handle(self.reporter, **config)

        # Check that headers were set (the exact call depends on the implementation)
        # We'll verify that setopt was called with HTTPHEADER
        header_calls = [
            call
            for call in mock_curl.setopt.call_args_list
            if call[0][0] == pycurl.HTTPHEADER
        ]
        assert len(header_calls) > 0

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_with_ca_bundle(self, mock_curl_class: Mock) -> None:
        """Test cURL handle creation with custom CA bundle."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "ca_bundle_path": "/path/to/ca-bundle.crt",
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        # Mock file existence check
        with patch("os.path.isfile", return_value=True):
            _ = create_curl_handle(self.reporter, **config)

        # Verify CA bundle was set
        mock_curl.setopt.assert_any_call(pycurl.CAINFO, "/path/to/ca-bundle.crt")

    @patch("http_api_tool.curl_client.pycurl.Curl")
    def test_create_curl_handle_with_invalid_ca_bundle(
        self, mock_curl_class: Mock
    ) -> None:
        """Test cURL handle creation with invalid CA bundle path."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        config = {
            "url": "https://example.com",
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "ca_bundle_path": "/nonexistent/ca-bundle.crt",
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": True,
        }

        # Mock file existence check to return False
        with patch("os.path.isfile", return_value=False):
            _ = create_curl_handle(self.reporter, **config)

        # Verify CA bundle was NOT set when file doesn't exist
        ca_info_calls = [
            call
            for call in mock_curl.setopt.call_args_list
            if call[0][0] == pycurl.CAINFO
        ]
        assert len(ca_info_calls) == 0

    @patch("pycurl.Curl")
    def test_perform_request_success(self, mock_curl_class: Mock) -> None:
        """Test successful HTTP request performance."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        # Mock successful response
        mock_curl.perform.return_value = None
        info_values: dict[int, int | float] = {
            pycurl.RESPONSE_CODE: 200,
            pycurl.TOTAL_TIME: 0.123,
            pycurl.CONNECT_TIME: 0.050,
            pycurl.SIZE_DOWNLOAD: 456,
            pycurl.HEADER_SIZE: 234,
        }

        def get_info(info_type: int) -> int | float:
            return info_values[info_type]

        mock_curl.getinfo.side_effect = get_info

        # Mock response data
        with patch("http_api_tool.curl_client.BytesIO") as mock_bytesio:
            response_buffer = Mock()
            header_buffer = Mock()
            response_buffer.getvalue.return_value = b'{"status": "ok"}'
            header_buffer.getvalue.return_value = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            )

            mock_bytesio.side_effect = [response_buffer, header_buffer]

            result = perform_request(mock_curl)

            assert result["success"] is True
            assert result["http_code"] == 200
            assert result["total_time"] == 0.123
            assert result["connect_time"] == 0.050
            assert result["body_size"] == 456
            assert result["header_size"] == 234
            assert result["response_body"] == b'{"status": "ok"}'
            assert result["curl_error"] is None

    @patch("pycurl.Curl")
    def test_perform_request_curl_error(self, mock_curl_class: Mock) -> None:
        """Test HTTP request with cURL error."""
        mock_curl = Mock()
        mock_curl_class.return_value = mock_curl

        # Mock cURL error
        mock_curl.perform.side_effect = pycurl.error(7, "Failed to connect to host")

        with patch("http_api_tool.curl_client.BytesIO") as mock_bytesio:
            response_buffer = Mock()
            header_buffer = Mock()
            response_buffer.getvalue.return_value = b""
            header_buffer.getvalue.return_value = b""

            mock_bytesio.side_effect = [response_buffer, header_buffer]

            result = perform_request(mock_curl)

            assert result["success"] is False
            assert result["http_code"] == 0
            assert result["curl_error"] == (7, "Failed to connect to host")


def failed_response() -> dict[str, Any]:
    """Build a perform_request result representing a connection failure."""
    return {
        "success": False,
        "http_code": 0,
        "total_time": 0,
        "connect_time": 0,
        "body_size": 0,
        "header_size": 0,
        "response_body": b"",
        "response_headers": "",
        "header_json": "{}",
        "curl_error": (7, "Failed to connect"),
    }


def retry_config(**overrides: Any) -> dict[str, Any]:
    """Build a test_api config, applying any per-test overrides."""
    config: dict[str, Any] = {
        "url": "https://example.com",
        "service_name": "Test API",
        "retries": 2,
        "expected_http_code": 200,
        "initial_sleep_time": 1,
        "max_delay": 30,
        "curl_timeout": 5,
        "http_method": "GET",
        "verify_ssl": True,
        "connection_reuse": True,
        "follow_redirects": True,
        "debug": False,
        "include_response_body": False,
        "max_response_time": 0,
        "fail_on_timeout": False,
    }
    config.update(overrides)
    return config


def recorded_sleeps(mock_sleep: Mock) -> list[float]:
    """Extract the interval passed to each time.sleep call, in order."""
    return [call.args[0] for call in mock_sleep.call_args_list]


@pytest.mark.integration
class TestIntegration:
    """Integration tests for the complete verification flow.

    These tests use mocks but test the complete workflow from input validation
    to result output. Response time tests are now covered by testing.yaml
    using a local go-httpbin service to avoid external dependencies.
    """

    verifier: HTTPAPITester  # pyright: ignore[reportUninitializedInstanceVariable]

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.verifier = HTTPAPITester()

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    def test_test_api_success_immediate(
        self, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test successful API verification on first attempt."""
        # Mock curl handle
        mock_curl = Mock()
        mock_create_handle.return_value = mock_curl

        # Mock successful response
        mock_perform.return_value = {
            "success": True,
            "http_code": 200,
            "total_time": 0.123,
            "connect_time": 0.050,
            "body_size": 456,
            "header_size": 234,
            "response_body": b'{"status": "ok"}',
            "response_headers": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            "header_json": '{"Content-Type": "application/json"}',
            "curl_error": None,
        }

        config = {
            "url": "https://example.com",
            "service_name": "Test API",
            "retries": 3,
            "expected_http_code": 200,
            "initial_sleep_time": 1,
            "max_delay": 30,
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": False,
            "max_response_time": 0,
            "fail_on_timeout": False,
        }

        result = self.verifier.test_api(**config)

        assert result["response_http_code"] == 200
        assert result["total_time"] == 0.123
        assert result["connect_time"] == 0.050
        assert result["time_delay"] == 0  # No delay on first attempt

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")  # Mock sleep to speed up test
    def test_test_api_success_with_retry(
        self, mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test successful API verification after retries."""
        # Mock curl handle
        mock_curl = Mock()
        mock_create_handle.return_value = mock_curl

        # Mock first attempt failure, second attempt success
        mock_perform.side_effect = [
            {
                "success": False,
                "http_code": 0,
                "total_time": 0,
                "connect_time": 0,
                "body_size": 0,
                "header_size": 0,
                "response_body": b"",
                "response_headers": "",
                "header_json": "{}",
                "curl_error": (7, "Failed to connect"),
            },
            {
                "success": True,
                "http_code": 200,
                "total_time": 0.123,
                "connect_time": 0.050,
                "body_size": 456,
                "header_size": 234,
                "response_body": b'{"status": "ok"}',
                "response_headers": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
                "header_json": '{"Content-Type": "application/json"}',
                "curl_error": None,
            },
        ]

        config = {
            "url": "https://example.com",
            "service_name": "Test API",
            "retries": 3,
            "expected_http_code": 200,
            "initial_sleep_time": 1,
            "max_delay": 30,
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": False,
            "max_response_time": 0,
            "fail_on_timeout": False,
        }

        result = self.verifier.test_api(**config)

        assert result["response_http_code"] == 200
        assert result["time_delay"] == 1  # One retry delay

        # Verify sleep was called
        mock_sleep.assert_called_once_with(1)

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_with_regex_success(
        self, _mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test API verification with successful regex matching."""
        # Mock curl handle
        mock_curl = Mock()
        mock_create_handle.return_value = mock_curl

        # Mock successful response with matching content
        mock_perform.return_value = {
            "success": True,
            "http_code": 200,
            "total_time": 0.123,
            "connect_time": 0.050,
            "body_size": 456,
            "header_size": 234,
            "response_body": b'{"status": "success", "message": "API is working"}',
            "response_headers": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            "header_json": '{"Content-Type": "application/json"}',
            "curl_error": None,
        }

        config = {
            "url": "https://example.com",
            "service_name": "Test API",
            "retries": 3,
            "expected_http_code": 200,
            "initial_sleep_time": 1,
            "max_delay": 30,
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": False,
            "max_response_time": 0,
            "fail_on_timeout": False,
            "regex": r'"status":\s*"success"',
        }

        result = self.verifier.test_api(**config)

        assert result["response_http_code"] == 200
        assert result["regex_match"] is True

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    def test_test_api_response_time_exceeded(
        self, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test API verification with response time exceeded."""
        # Mock curl handle
        mock_curl = Mock()
        mock_create_handle.return_value = mock_curl

        # Mock slow response
        mock_perform.return_value = {
            "success": True,
            "http_code": 200,
            "total_time": 5.0,  # Slow response
            "connect_time": 0.050,
            "body_size": 456,
            "header_size": 234,
            "response_body": b'{"status": "ok"}',
            "response_headers": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            "header_json": '{"Content-Type": "application/json"}',
            "curl_error": None,
        }

        config = {
            "url": "https://example.com",
            "service_name": "Test API",
            "retries": 3,
            "expected_http_code": 200,
            "initial_sleep_time": 1,
            "max_delay": 30,
            "curl_timeout": 5,
            "http_method": "GET",
            "verify_ssl": True,
            "connection_reuse": True,
            "follow_redirects": True,
            "debug": False,
            "include_response_body": False,
            "max_response_time": 2.0,  # 2 second limit
            "fail_on_timeout": False,
        }

        result = self.verifier.test_api(**config)

        assert result["response_http_code"] == 200
        assert result["response_time_exceeded"] is True

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_exhausted_retries(
        self, _mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test API verification with exhausted retries."""
        mock_create_handle.return_value = Mock()
        mock_perform.return_value = failed_response()

        with pytest.raises(SystemExit):
            _ = self.verifier.test_api(**retry_config(retries=2))

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_backoff_doubles_each_attempt(
        self, mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test that the retry interval doubles between attempts."""
        mock_create_handle.return_value = Mock()
        mock_perform.return_value = failed_response()

        config = retry_config(retries=5, initial_sleep_time=1, max_delay=30)
        with pytest.raises(SystemExit):
            _ = self.verifier.test_api(**config)

        # Five attempts means four waits, each twice the one before it.
        assert recorded_sleeps(mock_sleep) == [1, 2, 4, 8]

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_backoff_stops_at_max_delay(
        self, mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test that the retry interval never exceeds max_delay."""
        mock_create_handle.return_value = Mock()
        mock_perform.return_value = failed_response()

        config = retry_config(retries=4, initial_sleep_time=10, max_delay=15)
        with pytest.raises(SystemExit):
            _ = self.verifier.test_api(**config)

        assert recorded_sleeps(mock_sleep) == [10, 15, 15]

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_backoff_caps_the_first_wait(
        self, mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test that max_delay caps initial_sleep_time as well."""
        mock_create_handle.return_value = Mock()
        mock_perform.return_value = failed_response()

        config = retry_config(retries=3, initial_sleep_time=60, max_delay=30)
        with pytest.raises(SystemExit):
            _ = self.verifier.test_api(**config)

        assert recorded_sleeps(mock_sleep) == [30, 30]

    @patch("http_api_tool.verifier.create_curl_handle")
    @patch("http_api_tool.verifier.perform_request")
    @patch("time.sleep")
    def test_test_api_reports_total_delay_on_failure(
        self, _mock_sleep: Mock, mock_perform: Mock, mock_create_handle: Mock
    ) -> None:
        """Test that time_delay accumulates every backoff interval."""
        mock_create_handle.return_value = Mock()
        mock_perform.return_value = failed_response()
        recorded: dict[str, Any] = {}

        def capture(result: dict[str, Any], *_args: Any) -> None:
            recorded.update(result)

        config = retry_config(retries=4, initial_sleep_time=1, max_delay=30)
        with patch.object(HTTPAPITester, "_report_exhausted", side_effect=capture):
            with pytest.raises(SystemExit):
                _ = self.verifier.test_api(**config)

        # Waits of 1, 2, and 4 seconds precede the fourth and final attempt.
        assert recorded["time_delay"] == 7

    # NOTE: Response time testing is now covered by the testing.yaml workflow
    # using a local go-httpbin service to avoid external dependencies in unit tests.


FUZZ_DIR = Path(__file__).resolve().parent / "fuzz"


def load_harness(name: str) -> ModuleType:
    """Import a fuzz harness by path; tests/fuzz is not a package."""
    spec = importlib.util.spec_from_file_location(name, FUZZ_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


URL_HARNESS = load_harness("fuzz_url_redaction")
HEADER_BODY_HARNESS = load_harness("fuzz_header_body_redaction")
HARNESSES = (URL_HARNESS, HEADER_BODY_HARNESS)


def seed_cases() -> list["pytest.ParameterSet"]:
    """Return one pytest case per harness seed."""
    cases: list[pytest.ParameterSet] = []
    for harness in HARNESSES:
        for name, data in harness.SEEDS.items():
            cases.append(pytest.param(harness, data, id=f"{harness.__name__}:{name}"))
    return cases


def deep_auth(depth: int) -> str:
    """Return header JSON whose Authorization value nests *depth* arrays."""
    return '{"Authorization": ' + "[" * depth + "]" * depth + "}"


def deepest_depth(holds: Callable[[int], object]) -> int:
    """Return the largest depth below a million at which *holds* is true."""
    low, high = 0, 1_000_000
    while low < high:
        middle = (low + high + 1) // 2
        if holds(middle):
            low = middle
        else:
            high = middle - 1
    return low


@pytest.mark.unit
class TestFuzzHarnesses:
    """Replay the fuzz seeds and prove each oracle rejects a wrong result."""

    @pytest.mark.parametrize(  # type: ignore[untyped-decorator]
        ("harness", "data"), seed_cases()
    )
    def test_seed_holds(self, harness: ModuleType, data: bytes) -> None:
        """Test that every seed meets the contract its harness checks."""
        harness.check_one_input(data)

    def test_harness_discovery_text_only_in_harnesses(self) -> None:
        """Test that only the harnesses carry the discovery text."""
        needle = "import " + "atheris"
        try:
            listed = subprocess.run(
                ["git", "ls-files", "-z", "--", "*.py"],
                cwd=FUZZ_DIR.parents[1],
                capture_output=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            pytest.skip("not a git checkout")
        else:
            root = FUZZ_DIR.parents[1]
            tracked = set(listed.stdout.decode().split("\0"))
            carriers = {
                path
                for path in tracked
                if path and needle in (root / path).read_text(encoding="utf-8")
            }
            harness_paths = {
                f"tests/fuzz/{harness.__name__}.py" for harness in HARNESSES
            }
            assert carriers == harness_paths & tracked

    def test_url_oracle_rejects_wrong_sanitized_urls(self) -> None:
        """Test that check_sanitized_url rejects each kind of wrong result."""
        check = URL_HARNESS.check_sanitized_url
        breach = URL_HARNESS.ContractBreach
        placeholder = URL_HARNESS.URL_PLACEHOLDER
        wrong = [
            ("http://u:p@h/x", "http://u:p@h/x"),
            ("http://u:p@h/x", "http://:@h/x"),
            ("http://u:p@h:8080/x", "http://h/x"),
            ("http://u:p@[::1]:8080/x", "http://::1:8080/x"),
            ("http://u:p@h/x?q=1", "http://h/x"),
            ("http://h/x", "http://h/y"),
            ("http://h/x", placeholder),
            ("http://u:p@h:99999/x", "http://h/x"),
            ("http://u:p@[::1/x", "http://h/x"),
            ("http://h/\udcff", "http://h/\udcff"),
            ("http://h/\udcff", "http://h/"),
            ("http://u:p@h/\udcff", "http://h/\udcff"),
        ]
        for url, result in wrong:
            with pytest.raises(breach):
                check(url, result)
        check("http://u:p@h:0/x", "http://h:0/x")
        check("http://u:p@h/\udcff", "http://h/\ufffd")

    def test_url_oracle_rejects_wrong_parse_url_results(self) -> None:
        """Test that check_parse_url and its refusal check reject wrong results."""
        breach = URL_HARNESS.ContractBreach
        url = "http://u:p@h:1/x"
        good = parse_url(url)
        for key, value in [
            ("port", True),
            ("port", 80),
            ("host", "u"),
            ("protocol", "https"),
            ("path", "/y"),
            ("query", "q"),
            ("fragment", "f"),
            ("clean_url", url),
            ("clean_url", "http://h/x"),
        ]:
            with pytest.raises(breach):
                URL_HARNESS.check_parse_url(url, {**good, key: value})
        with pytest.raises(breach):
            URL_HARNESS.check_parse_url("http://h:99999/", good)
        with pytest.raises(breach):
            URL_HARNESS.check_parse_url_refusal("http://h/")
        URL_HARNESS.check_parse_url(url, good)
        url = "http://u:p@h/x;p?q=1#f"
        good = parse_url(url)
        for key, value in [
            ("path", "/x;p"),
            ("path", "/"),
            ("query", ""),
            ("query", None),
            ("fragment", ""),
        ]:
            with pytest.raises(breach):
                URL_HARNESS.check_parse_url(url, {**good, key: value})
        URL_HARNESS.check_parse_url(url, good)
        url = "http://u:p@h\udcff/p\udcff?q\udcff#f\udcff"
        good = {
            "protocol": "http",
            "host": "h\ufffd",
            "port": 80,
            "path": "/p\ufffd",
            "query": "q\ufffd",
            "fragment": "f\ufffd",
            "clean_url": "http://h\ufffd/p\ufffd?q\ufffd#f\ufffd",
        }
        for key, value in [
            ("host", "h\udcff"),
            ("path", "/p\udcff"),
            ("query", "q\udcff"),
            ("fragment", "f\udcff"),
            ("clean_url", "http://h\udcff/p\ufffd?q\ufffd#f\ufffd"),
        ]:
            with pytest.raises(breach):
                URL_HARNESS.check_parse_url(url, {**good, key: value})
        URL_HARNESS.check_parse_url(url, good)

    def test_planted_url_oracle_rejects_wrong_results(self) -> None:
        """Test that check_planted_url rejects any result off the plant."""
        planted = URL_HARNESS.plant_url(0x25, b"alice\x00s3cret\x00host\x00\x1f\x90")
        assert planted.url == "http://alice:s3cret@host:8080"
        right = (planted.sanitized, planted.parts, planted.credentials)
        wrong = [
            (planted.url, planted.parts, planted.credentials),
            (planted.sanitized, {**planted.parts, "port": 80}, planted.credentials),
            (planted.sanitized, planted.parts, ("alice", "")),
        ]
        for sanitized, parts, credentials in wrong:
            with pytest.raises(URL_HARNESS.ContractBreach):
                URL_HARNESS.check_planted_url(planted, sanitized, parts, credentials)
        URL_HARNESS.check_planted_url(planted, *right)

    def test_emit_rejects_text_strict_utf8_cannot_carry(self) -> None:
        """Test that emit fails on text a strict UTF-8 stream refuses."""
        for harness, args in [
            (URL_HARNESS, ("http://h/\udc80",)),
            (HEADER_BODY_HARNESS, ("Custom Headers", "\udc80")),
        ]:
            with pytest.raises(UnicodeEncodeError):
                harness.emit(*args)

    def test_header_oracle_rejects_wrong_results(self) -> None:
        """Test that check_sanitized_headers rejects each kind of wrong result."""
        check = HEADER_BODY_HARNESS.check_sanitized_headers
        placeholder = HEADER_BODY_HARNESS.HEADER_PLACEHOLDER
        redacted = HEADER_BODY_HARNESS.REDACTED
        wrong = [
            ('{"Authorization": "s"}', '{"Authorization": "s"}'),
            ('{"X-Api-Key ": "s"}', '{"X-Api-Key ": "s"}'),
            ('{"a": 1}', '{"a": true}'),
            ('{"a": 1, "b": 2}', '{"b": 2, "a": 1}'),
            ('{"a": 1, "b": 2}', '{"a": 1}'),
            ('{"a": 1}', '{"a": 1, "a": 1}'),
            ('{"a": 1}', placeholder),
            ('{"a": 1}', "[1]"),
            ("[1]", "[1]"),
            ("{", "{"),
            ("", placeholder),
        ]
        for text, result in wrong:
            with pytest.raises(HEADER_BODY_HARNESS.ContractBreach):
                check(text, result)
        check('{"Cookie": 1, "a": NaN}', f'{{"Cookie": "{redacted}", "a": NaN}}')

    def test_header_oracle_checks_up_to_its_own_limit(self) -> None:
        """Test that the oracle judges deep headers, and refuses deeper ones."""
        harness = HEADER_BODY_HARNESS

        def decodes(depth: int) -> bool:
            try:
                harness._object_or_none(deep_auth(depth))
            except harness.OracleExhausted:
                return False
            return True

        deepest = deepest_depth(decodes)
        text = deep_auth(deepest)
        with pytest.raises(harness.ContractBreach, match="not redacted"):
            harness.check_sanitized_headers(text, text)
        harness.check_sanitized_headers(text, '{"Authorization": "*** (redacted)"}')
        # Past the limit by the room, so no call depth in this test matters.
        text = deep_auth(deepest + harness.ORACLE_ROOM)
        with pytest.raises(harness.ContractBreach, match="too deep"):
            harness.check_sanitized_headers(text, '{"Authorization": []}')
        harness.check_sanitized_headers(text, harness.HEADER_PLACEHOLDER)

    def test_header_oracle_holds_at_the_decoder_limit(self) -> None:
        """Test a secret header nested around the depth production can decode."""
        harness = HEADER_BODY_HARNESS
        placeholder = harness.HEADER_PLACEHOLDER
        deepest = deepest_depth(
            lambda depth: (
                harness.sanitize_headers_for_logging(deep_auth(depth)) != placeholder
            )
        )
        room = harness.ORACLE_ROOM
        for depth in range(max(0, deepest - room), deepest + room):
            harness.check_one_input(b"\x00" + deep_auth(depth).encode())
            planted = depth.to_bytes(3, "little").rstrip(b"\x00")
            if b"\x00" not in planted:
                harness.check_one_input(b"\x01\x01\x00\x02" + planted)

    def test_header_oracle_keeps_its_own_secret_names(self) -> None:
        """Test that the oracle requires redaction without the module's list."""
        with patch.object(HEADER_BODY_HARNESS, "SENSITIVE_HEADERS", frozenset[str]()):
            for name in HEADER_BODY_HARNESS.KNOWN_SECRET_HEADERS:
                text = json.dumps({name: "s"})
                with pytest.raises(HEADER_BODY_HARNESS.ContractBreach):
                    HEADER_BODY_HARNESS.check_sanitized_headers(text, text)

    def test_header_generator_reaches_every_secret_name(self) -> None:
        """Test that a planted key can take every name in the catalogue."""
        reached = {
            HEADER_BODY_HARNESS._planted_key(bytes([first]))[0].strip().lower()
            for first in range(1, 256, 2)
        }
        assert reached == set(HEADER_BODY_HARNESS.KNOWN_SECRET_HEADERS)

    def test_header_generator_caps_its_output(self) -> None:
        """Test that many deep or long values stay within the budget."""
        budget = HEADER_BODY_HARNESS.GENERATED_BUDGET
        for value in (b"\x02\x40\x42\x0f", b"\x01\xff\xff"):
            text, _ = HEADER_BODY_HARNESS.plant_headers(
                b"\x00" + (value + b"\x00\x00") * 600
            )
            assert budget <= len(text) < budget + 600 * 16

    def test_planted_header_oracle_rejects_shown_secret(self) -> None:
        """Test that check_planted_headers rejects a planted secret left shown."""
        text, secret_keys = HEADER_BODY_HARNESS.plant_headers(b"\x01\x00\x00")
        assert secret_keys == ["authorization"]
        with pytest.raises(HEADER_BODY_HARNESS.ContractBreach):
            HEADER_BODY_HARNESS.check_planted_headers(text, secret_keys, text)

    def test_body_oracle_rejects_wrong_results(self) -> None:
        """Test that check_sanitized_body rejects each kind of wrong result."""
        check = HEADER_BODY_HARNESS.check_sanitized_body
        placeholder = HEADER_BODY_HARNESS.BODY_PLACEHOLDER
        suffix = HEADER_BODY_HARNESS.TRUNCATION_SUFFIX
        wrong = [
            ("my password", 100, "my password"),
            ("hello world", 5, "hello world"),
            ("hello world", 5, "hell" + suffix),
            ("hello world", 5, "hello"),
            ("hello", 5, "hello" + suffix),
            ("hello", 100, placeholder),
            ("", 100, placeholder),
            ("ab\udcffcd", 100, "ab\udcffcd"),
            ("ab\udcffcd", 100, "abcd"),
            ("ab\udcffcd", 3, "ab\udcff" + suffix),
        ]
        for body, max_length, result in wrong:
            with pytest.raises(HEADER_BODY_HARNESS.ContractBreach):
                check(body, max_length, result)
        check("hello world", 5, "hello" + suffix)
        check("ab\udcffcd", 3, "ab\ufffd" + suffix)

    def test_body_oracle_keeps_its_own_secret_words(self) -> None:
        """Test that the oracle withholds bodies without the module's list."""
        bodies = [*HEADER_BODY_HARNESS.KNOWN_SECRET_WORDS, "api \u212aey"]
        # The module's list narrowed from "key" to "api_key" must not pass.
        narrowed = ("password", "secret", "token", "api_key", "auth", "credential")
        patterns_to_test: tuple[tuple[str, ...], ...] = ((), narrowed)
        for patterns in patterns_to_test:
            with patch.object(HEADER_BODY_HARNESS, "SENSITIVE_BODY_PATTERNS", patterns):
                for body in bodies:
                    with pytest.raises(HEADER_BODY_HARNESS.ContractBreach):
                        HEADER_BODY_HARNESS.check_sanitized_body(body, 100, body)

    def test_planted_body_check_rejects_shown_secret(self) -> None:
        """Test that a planted secret word must be withheld."""
        data = b"\x02\x01\x00\x00\x64hello"

        def show_body(body: str, _max_length: int) -> str:
            return body

        with (
            patch.object(HEADER_BODY_HARNESS, "SENSITIVE_BODY_PATTERNS", ()),
            patch.object(
                HEADER_BODY_HARNESS,
                "sanitize_request_body_for_logging",
                show_body,
            ),
            pytest.raises(HEADER_BODY_HARNESS.ContractBreach),
        ):
            HEADER_BODY_HARNESS.check_one_input(data)


@pytest.mark.unit
class TestRedactionRegressions:
    """Pin the redaction defects the fuzz harnesses found."""

    def test_redacted_url_keeps_ipv6_brackets_and_port_zero(self) -> None:
        """Test that redaction keeps an IPv6 literal and port 0."""
        assert (
            sanitize_url_for_logging("http://u:p@[::1]:8080/x") == "http://[::1]:8080/x"
        )
        assert sanitize_url_for_logging("http://u:p@h:0/x") == "http://h:0/x"

    def test_stray_bracket_in_host_is_refused(self) -> None:
        """Test that a bracket outside an IP literal gives the placeholder."""
        # urlparse accepts this and reports the host name as "v1.[".
        url = "http://u]:p@[v1.[/x"
        assert "p@" not in sanitize_url_for_logging(url)
        assert sanitize_url_for_logging(url).startswith("[URL parsing failed")
        with pytest.raises(ValueError, match="Invalid host"):
            _ = parse_url(url)

    def test_padded_secret_header_is_redacted(self) -> None:
        """Test that whitespace around a secret header name does not hide it."""
        result = json.loads(
            sanitize_headers_for_logging('{"X-Api-Key ": "s", "\\tCookie": "c"}')
        )
        assert result == {"X-Api-Key ": "*** (redacted)", "\tCookie": "*** (redacted)"}

    def test_json_limits_give_the_placeholder(self) -> None:
        """Test that the digit and nesting limits do not escape as exceptions."""
        placeholder = "*** (invalid JSON - potentially sensitive)"
        assert sanitize_headers_for_logging('{"a": ' + "9" * 5000 + "}") == placeholder
        deep = '{"a": ' + "[" * 200_000 + "]" * 200_000 + "}"
        assert sanitize_headers_for_logging(deep) == placeholder

    def test_undecodable_input_shows_replacement_character(self) -> None:
        """Test that a lone surrogate from os.environ comes back as U+FFFD."""
        assert sanitize_url_for_logging("http://u:p@h/\udcff") == "http://h/\ufffd"
        assert sanitize_url_for_logging("http://h/\udcff") == "http://h/\ufffd"
        parts = parse_url("http://u:p@h\udcff/p\udcff?q\udcff#f\udcff")
        assert parts == {
            "protocol": "http",
            "host": "h\ufffd",
            "port": 80,
            "path": "/p\ufffd",
            "query": "q\ufffd",
            "fragment": "f\ufffd",
            "clean_url": "http://h\ufffd/p\ufffd?q\ufffd#f\ufffd",
        }
        body = "ab\udcffcd"
        assert sanitize_request_body_for_logging(body) == "ab\ufffdcd"
        truncated = sanitize_request_body_for_logging(body, 3)
        assert truncated == "ab\ufffd... (truncated)"

    def test_cli_logs_undecodable_inputs_on_a_strict_stream(self) -> None:
        """Test that the configuration log survives a strict UTF-8 stdout."""
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="utf-8", errors="strict")
        config = {"url": "http://u:p@h/\udcff", "request_body": "ab\udcffcd"}
        with patch("sys.stdout", stream):
            _log_action_parameters(config)
        stream.flush()
        shown = raw.getvalue().decode("utf-8")
        assert "   URL: http://h/\ufffd\n" in shown
        assert "   Request Body: ab\ufffdcd\n" in shown


if __name__ == "__main__":
    _ = pytest.main([__file__, "-v"])
