from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import HTTPRequestSmugglingDetector


class FakeSocket:
    def __init__(self, response=b""):
        self._response = response
        self.sent = None

    def settimeout(self, timeout):
        pass

    def connect(self, addr):
        pass

    def sendall(self, data):
        self.sent = data

    def recv(self, size):
        return self._response

    def close(self):
        pass


def test_http_request_smuggling_detector_flags():
    detector = HTTPRequestSmugglingDetector(timeout=5)

    fake_response = b"HTTP/1.1 400 Bad Request\r\n\r\n"

    def fake_socket(*args, **kwargs):
        return FakeSocket(fake_response)

    with patch("socket.socket", side_effect=fake_socket):
        findings = detector.scan("https://example.com")
    hrs = [f for f in findings if f.category == "http_request_smuggling"]
    assert len(hrs) >= 1
    assert hrs[0].severity.value == "high"


def test_http_request_smuggling_no_vuln():
    detector = HTTPRequestSmugglingDetector(timeout=5)

    fake_response = b"HTTP/1.1 200 OK\r\n\r\n"

    def fake_socket(*args, **kwargs):
        return FakeSocket(fake_response)

    with patch("socket.socket", side_effect=fake_socket):
        findings = detector.scan("https://example.com")
    hrs = [f for f in findings if f.category == "http_request_smuggling"]
    assert hrs == []
