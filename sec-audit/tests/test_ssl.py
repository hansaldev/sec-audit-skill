from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import SSLLDetector


def test_ssl_detector_https_only():
    detector = SSLLDetector(timeout=5)
    findings = detector.scan("http://example.com")
    assert findings == []


def test_ssl_detector_expired_cert():
    detector = SSLLDetector(timeout=5)

    mock_cert = MagicMock()
    mock_cert.get.return_value = "Jan  1 00:00:00 2020 GMT"
    mock_cipher = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    class FakeSSLSocket:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def getpeercert(self):
            return mock_cert
        def cipher(self):
            return mock_cipher
        def version(self):
            return "TLSv1.3"

    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass

    import ssl

    def fake_wrap_socket(sock, server_hostname=None):
        return FakeSSLSocket()

    with patch("socket.create_connection", return_value=FakeSocket()), \
         patch.object(ssl.SSLContext, "wrap_socket", side_effect=fake_wrap_socket):
        findings = detector.scan("https://example.com")

    expired = [f for f in findings if f.category == "ssl_expired_cert"]
    assert len(expired) >= 1


def test_ssl_detector_weak_protocol():
    detector = SSLLDetector(timeout=5)

    mock_cert = MagicMock()
    mock_cert.get.return_value = "Jan  1 00:00:00 2030 GMT"
    mock_cipher = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    class FakeSSLSocket:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def getpeercert(self):
            return mock_cert
        def cipher(self):
            return mock_cipher
        def version(self):
            return "TLSv1"

    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass

    import ssl
    with patch("socket.create_connection", return_value=FakeSocket()), \
         patch.object(ssl.SSLContext, "wrap_socket", return_value=FakeSSLSocket()):
        findings = detector.scan("https://example.com")

    weak = [f for f in findings if f.category == "ssl_weak_protocol"]
    assert len(weak) >= 1
    assert weak[0].severity.value == "high"
