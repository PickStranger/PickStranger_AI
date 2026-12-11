"""로그인 한 건이 그 사용자의 과거와 얼마나 다른지 숫자로 나타낸다.

'한국', 'Chrome' 같은 값 자체는 넣지 않는다. 공개 데이터셋은 값이 인위적으로 바뀌어 있고,
값을 외운 모델은 사용자와 상관없이 특정 국가나 시각을 차단하게 된다.
"""
from datetime import timedelta

from src.detect.user_pattern import _country, _device, _time

MAX_GAP_HOURS = 24 * 30
FEATURES = [
    "history", "country_share", "device_share", "os_share", "browser_share", "type_share", "ip_share",
    "same_country_as_last", "same_device_as_last", "same_ip_as_last",
    "countries_per_login", "devices_per_login", "ips_per_login", "country_change_hours",
]


def _share(value, past):
    """과거 로그인 중 같은 값의 비율. 값을 모르면 처음 보는 값으로 의심하지 않는다."""
    return sum(p == value for p in past) / len(past) if value and value != "unknown" else 1.0


def pattern_features(event: dict, history: list[dict]) -> list[float]:
    """history는 과거 로그인(최신순)이며 비어 있지 않아야 한다."""
    n, last = len(history), history[0]
    country, device, now, before = _country(event), _device(event), _time(event), _time(last)
    get = lambda f: (event.get(f), [h.get(f) for h in history])

    change = -1.0  # 국가가 바뀌지 않음
    if country and _country(last) and country != _country(last) and now and before:
        change = min(max((now - before) / timedelta(hours=1), 0.0), MAX_GAP_HOURS)

    return [
        n,
        _share(country, [_country(h) for h in history]),
        _share(device, [_device(h) for h in history]),
        *(_share(*get(f)) for f in ("os_name", "browser_name", "device_type", "ip")),
        _share(country, [_country(last)]),
        _share(device, [_device(last)]),
        _share(event.get("ip"), [last.get("ip")]),
        *(len(set(v)) / n for v in (map(_country, history), map(_device, history), get("ip")[1])),
        change,
    ]
