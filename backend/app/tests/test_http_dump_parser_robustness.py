
import json

from app.tools import http_analysis as ha


BURP_XML = (
    '<?xml version="1.0"?>'
    "<items>"
    "<item>"
    "<url>https://ex.com/x</url>"
    "<method>GET</method>"
    '<request base64="false">GET /x HTTP/1.1\r\nHost: ex.com\r\n\r\n</request>'
    "</item>"
    "</items>"
)


def _raw_dump(n: int) -> str:
    return "\n".join(
        f"GET /p{i} HTTP/1.1\r\nHost: ex.com\r\n\r\n" for i in range(n)
    )


def test_burp_xml_with_utf8_bom():
    assert len(ha.parse_http_dump("\ufeff" + BURP_XML)) == 1


def test_burp_xml_as_utf16():
    raw_bytes = BURP_XML.encode("utf-16")
    text = ha.decode_uploaded_text(raw_bytes)

    assert len(ha.parse_http_dump(text)) == 1


def test_raw_requests_separated_by_blank_line():
    assert len(ha.parse_http_dump(_raw_dump(3))) == 3


def test_raw_requests_with_explicit_separators_still_work():
    dump = "\n=====\n".join(_raw_dump(1) for _ in range(2))

    assert len(ha.parse_http_dump(dump)) == 2


def test_jsonl_katana_export():
    lines = [
        json.dumps(
            {
                "request": {
                    "method": "GET",
                    "endpoint": f"https://ex.com/{i}",
                    "headers": {"Host": "ex.com"},
                },
                "response": {"status_code": 200, "headers": {}},
            }
        )
        for i in range(3)
    ]

    parsed = ha.parse_http_dump("\n".join(lines))

    assert len(parsed) == 3
    assert parsed[0]["url"] == "https://ex.com/0"
    assert parsed[0]["response"]["status_code"] == 200


def test_har_export_is_mapped_not_one_empty_entry():
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://ex.com/api/login",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {"text": '{"user":"a"}'},
                    },
                    "response": {
                        "status": 401,
                        "statusText": "Unauthorized",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"error":"bad creds"}'},
                    },
                }
            ]
        }
    }

    parsed = ha.parse_http_dump(json.dumps(har))

    assert len(parsed) == 1
    assert parsed[0]["url"] == "https://ex.com/api/login"
    assert parsed[0]["method"] == "POST"
    assert parsed[0]["body"] == '{"user":"a"}'
    assert parsed[0]["response"]["status_code"] == 401
    assert parsed[0]["response"]["body"] == '{"error":"bad creds"}'


def test_declared_xml_without_bom_detection_still_works():
    assert len(ha.parse_http_dump(BURP_XML)) == 1


def test_malformed_xml_recovers_raw_requests():
    broken = "<items>\n" + _raw_dump(1) + "\n<oops>\n</items>"

    assert len(ha.parse_http_dump(broken)) >= 1
