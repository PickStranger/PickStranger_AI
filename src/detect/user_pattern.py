"""로그인을 그 사용자의 평소 기록과 비교해 위험 점수(0~100)와 이유를 낸다."""
from datetime import datetime, timedelta, timezone

CHALLENGE_SCORE = 40  # 이상이면 2차 인증 (rev의 actionFromResult 기준 0.4와 같아야 한다)
BLOCK_SCORE = 70      # 이상이면 차단

POINTS = {
    "new_country": 45,
    "new_device": 40,
    "impossible_travel": 30,
    "unusual_hour": 10,
}

MIN_HISTORY = 3        # 이보다 기록이 적으면 '처음 보는 값'인지 판단하지 않는다
MIN_HOUR_HISTORY = 10
USUAL_HOUR_GAP = 3
TRAVEL_WINDOW = timedelta(hours=3)


def _country(event):
    c = event.get("country")
    return c if c and c != "unknown" else None


def _device(event):
    # 버전은 업데이트 때마다 바뀌므로 제외한다.
    os_name, browser = event.get("os_name"), event.get("browser_name")
    if not os_name or not browser or "unknown" in (os_name, browser):
        return None
    return os_name, browser, event.get("device_type")


def _time(event):
    try:
        t = datetime.fromisoformat(event.get("login_timestamp") or "")
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _is_new(value, past):
    past = [p for p in past if p]
    return value is not None and len(past) >= MIN_HISTORY and value not in past


def score_login(event: dict, history: list[dict]) -> tuple[int, list[str]]:
    """history는 이 사용자의 신뢰할 수 있는 과거 로그인(최신순)이다."""
    reasons = []
    country, now = _country(event), _time(event)

    if _is_new(country, map(_country, history)):
        reasons.append("new_country")
    if _is_new(_device(event), map(_device, history)):
        reasons.append("new_device")

    if now:
        hours = [t.hour for t in map(_time, history) if t]
        gaps = [min((now.hour - h) % 24, (h - now.hour) % 24) for h in hours]
        if len(gaps) >= MIN_HOUR_HISTORY and min(gaps) > USUAL_HOUR_GAP:
            reasons.append("unusual_hour")

        last = next((e for e in history if _country(e) and _time(e)), None)
        if country and last and _country(last) != country and timedelta(0) <= now - _time(last) < TRAVEL_WINDOW:
            reasons.append("impossible_travel")

    return min(100, sum(POINTS[r] for r in reasons)), reasons
