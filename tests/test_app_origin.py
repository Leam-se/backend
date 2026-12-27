import pytest

from lib.app_origin import frontend_origin


@pytest.mark.parametrize(
    ("app_url", "frontend_url", "expected"),
    [
        ("https://api.xesma.com", None, "https://xesma.com"),
        ("https://xesma.com/", None, "https://xesma.com"),
        ("https://api.xesma.com", "https://www.xesma.com/", "https://www.xesma.com"),
        (None, None, "https://xesma.com"),
    ],
)
def test_frontend_origin_never_returns_the_api_subdomain(monkeypatch, app_url, frontend_url, expected):
    if app_url is None:
        monkeypatch.delenv("APP_URL", raising=False)
    else:
        monkeypatch.setenv("APP_URL", app_url)
    if frontend_url is None:
        monkeypatch.delenv("FRONTEND_URL", raising=False)
    else:
        monkeypatch.setenv("FRONTEND_URL", frontend_url)

    assert frontend_origin() == expected
