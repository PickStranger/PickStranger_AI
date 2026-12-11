from src.detect.pattern_features import FEATURES, pattern_features


def login(ip="1.1.1.1", country="KR", os="macOS", browser="Chrome", kind="desktop", at="2026-12-11T10:00:00+09:00"):
    return {"ip": ip, "country": country, "os_name": os, "browser_name": browser, "device_type": kind, "login_timestamp": at}


def features(event, history):
    return dict(zip(FEATURES, pattern_features(event, history), strict=True))


def test_same_login_as_history():
    f = features(login(), [login(at="2026-12-11T09:00:00+09:00")] * 4)
    assert f["history"] == 4
    assert all(f[k] == 1 for k in FEATURES if k.endswith("_share") or k.endswith("_as_last"))
    assert f["countries_per_login"] == f["ips_per_login"] == 0.25
    assert f["country_change_hours"] == -1


def test_new_country_and_device():
    past = [login(at="2026-12-11T08:00:00+09:00")] * 3
    f = features(login(ip="2.2.2.2", country="JP", os="Windows"), past)
    assert f["country_share"] == f["device_share"] == f["ip_share"] == 0
    assert f["browser_share"] == 1
    assert f["country_change_hours"] == 2


def test_unknown_country_is_not_new_country():
    # 국가 DB가 없거나 조회에 실패해도 해외 접속으로 보지 않는다.
    f = features(login(country="unknown"), [login()] * 3)
    assert f["country_share"] == f["same_country_as_last"] == 1
    assert f["country_change_hours"] == -1


def test_usual_unknown_device_is_same_device():
    unknown = login(os="unknown", browser="unknown", kind="unknown")
    f = features(unknown, [unknown] * 3)
    assert f["device_share"] == f["os_share"] == f["browser_share"] == f["type_share"] == f["same_device_as_last"] == 1
