import pytest
from starlette.requests import Request

from lib.app_origin import app_origin, frontend_origin


def request_for_origin(origin: str) -> Request:
    host = origin.removeprefix("https://")
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [
                (b"origin", origin.encode()),
                (b"x-forwarded-host", host.encode()),
            ],
        }
    )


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


def test_app_origin_accepts_only_the_configured_host(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://xesma.com")

    assert app_origin(request_for_origin("https://xesma.com")) == "https://xesma.com"
    assert app_origin(request_for_origin("https://preview.example")) == "https://xesma.com"
