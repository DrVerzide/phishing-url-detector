from phishing_detector.features import (
    FEATURE_NAMES,
    extract_features,
    features_vector,
    shannon_entropy,
)


def test_feature_names_match_extraction():
    features = extract_features("https://example.com/path")
    assert set(features.keys()) == set(FEATURE_NAMES)


def test_vector_order_is_canonical():
    url = "https://example.com/login?a=1"
    features = extract_features(url)
    vector = features_vector(url)
    assert vector == [features[name] for name in FEATURE_NAMES]


def test_https_detected():
    assert extract_features("https://example.com")["has_https"] == 1
    assert extract_features("http://example.com")["has_https"] == 0


def test_ip_host_detected():
    assert extract_features("http://192.168.10.5/login")["has_ip_host"] == 1
    assert extract_features("http://example.com")["has_ip_host"] == 0


def test_at_symbol_detected():
    assert extract_features("http://paypal.com@evil.tk/x")["has_at_symbol"] == 1


def test_punycode_detected():
    assert extract_features("http://xn--pypal-4ve.com")["has_punycode"] == 1


def test_suspicious_tokens_counted():
    features = extract_features("http://secure-login-verify.example.com")
    assert features["suspicious_token_count"] >= 3


def test_suspicious_tld_flagged():
    assert extract_features("http://foo.tk")["has_suspicious_tld"] == 1
    assert extract_features("http://foo.com")["has_suspicious_tld"] == 0


def test_subdomain_count():
    assert extract_features("http://a.b.example.com")["num_subdomains"] == 2
    assert extract_features("http://example.com")["num_subdomains"] == 0


def test_scheme_added_when_missing():
    features = extract_features("example.com/path")
    assert features["hostname_length"] == len("example.com")


def test_entropy_random_higher_than_repetitive():
    assert shannon_entropy("xk9qz2vw7hj4") > shannon_entropy("aaaaaaaaaaaa")


def test_entropy_empty_is_zero():
    assert shannon_entropy("") == 0.0
