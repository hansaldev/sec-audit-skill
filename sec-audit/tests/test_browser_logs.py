from sec_audit.detectors.browser_logs import BrowserLogDetector


def test_browser_log_detector_flags_csp_violation():
    detector = BrowserLogDetector()
    findings = detector._analyze(
        "https://example.com",
        ["[console:error] Content-Security-Policy violation"],
    )
    csp = [f for f in findings if f.category == "csp_violation"]
    assert len(csp) >= 1
    assert csp[0].severity.value == "high"


def test_browser_log_detector_flags_mixed_content():
    detector = BrowserLogDetector()
    findings = detector._analyze(
        "https://example.com",
        ["[console:warning] Mixed content: the page at 'https://example.com' was loaded over HTTPS, but requested an insecure resource 'http://example.com/img.jpg'"],
    )
    mixed = [f for f in findings if f.category == "mixed_content"]
    assert len(mixed) >= 1


def test_browser_log_detector_flags_insecure_request():
    detector = BrowserLogDetector()
    findings = detector._analyze(
        "https://example.com",
        ["[requestfailed] http://example.com/api net::ERR_FAILED"],
    )
    insecure = [f for f in findings if f.category == "insecure_request"]
    assert len(insecure) >= 1


def test_browser_log_detector_flags_exposed_secret():
    detector = BrowserLogDetector()
    findings = detector._analyze(
        "https://example.com",
        ["[console:log] apiKey = 'sk-1234567890abcdef1234567890abcdef'"],
    )
    secrets = [f for f in findings if f.category == "exposed_secret"]
    assert len(secrets) >= 1
