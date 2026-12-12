from zer0x.normalize import endpoint_key, normalize_path


def test_ids_collapse():
    assert normalize_path("/api/v1/users/1") == normalize_path("/api/v1/users/999")
    assert normalize_path("/api/v1/users/1") == "/api/v1/users/{int}"


def test_uuid_is_one_segment():
    assert normalize_path("/api/v1/users/8f14e45f-ceea-467a-9a3f-1b2c3d4e5f60") == "/api/v1/users/{uuid}"


def test_dates_are_not_integers():
    assert normalize_path("/api/orders/2024-12-10") == "/api/orders/{date}"


def test_literal_segments_survive():
    assert normalize_path("/api/v1/users/me") == "/api/v1/users/me"
    assert normalize_path("/api/v1/users/current") == "/api/v1/users/current"


def test_slug_ids():
    assert normalize_path("/uploads/report-2024.pdf") == "/uploads/report-{int}.pdf"


def test_query_names_kept_values_dropped():
    a = endpoint_key("https://x.example.com/api/v1/users/1?page=2&limit=50")
    b = endpoint_key("https://x.example.com/api/v1/users/77?limit=10&page=3")
    assert a == b == "GET https://x.example.com:443/api/v1/users/{int}?limit={v}&page={v}"


def test_method_is_part_of_identity():
    assert endpoint_key("https://x.example.com/a", "GET") != endpoint_key("https://x.example.com/a", "POST")
