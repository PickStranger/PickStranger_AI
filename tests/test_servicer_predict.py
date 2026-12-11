"""Predict가 사용자별 패턴으로 판정하고 기록을 쌓는지 실제 모델과 임시 DB로 검증한다."""
import pytest

pytest.importorskip("src.api.rba_service_pb2", reason="protoc로 생성 필요 (Dockerfile 참고)")

from src.api import rba_service_pb2 as pb
from src.api import servicer as mod
from src.store.event_store import EventStore


def test_predict_learns_then_detects(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "EventStore", lambda: EventStore(str(tmp_path / "e.db")))
    s = mod.RBAServicer()

    def predict(**kw):
        req = dict(user_id="u", ip="1.2.3.4", country="KR", os_name="Windows", browser_name="Chrome",
                   device_type="desktop", login_timestamp="2026-12-11T03:00:00Z", is_success=True, store_event=True)
        return s.Predict(pb.PredictRequest(**{**req, **kw}), None)

    for day in range(1, 6):
        r = predict(login_timestamp=f"2026-12-{day:02d}T03:00:00Z")
        assert not r.is_anomaly and r.risk_score < 40
        assert r.event_id > 0

    r = predict(os_name="iOS", browser_name="Safari", device_type="mobile")
    assert not r.is_anomaly and 40 <= r.risk_score < 70
    r = predict(country="US", os_name="Linux")
    assert r.is_anomaly and r.risk_score == 85
    # 같은 공격을 반복해도 평소 패턴으로 학습되지 않는다
    assert predict(country="US", os_name="Linux").is_anomaly
    # 다른 사용자에게는 영향이 없다
    assert predict(user_id="other", country="US").risk_score == 0


def test_list_logins_explains_decisions(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "EventStore", lambda: EventStore(str(tmp_path / "e.db")))
    s = mod.RBAServicer()

    def predict(**kw):
        req = dict(user_id="u", ip="1.2.3.4", country="KR", os_name="Windows", browser_name="Chrome",
                   device_type="desktop", login_timestamp="2026-12-11T03:00:00Z", is_success=True, store_event=True)
        return s.Predict(pb.PredictRequest(**{**req, **kw}), None).event_id

    for day in range(1, 6):
        predict(login_timestamp=f"2026-12-{day:02d}T03:00:00Z")
    otp = predict(os_name="iOS", browser_name="Safari", device_type="mobile")
    s.LabelEvent(pb.LabelRequest(event_id=otp, is_attack=False), None)
    predict(country="US", os_name="Linux", login_timestamp="2026-12-11T04:00:00Z")
    predict(user_id="other", country="JP")

    logins = s.ListLogins(pb.ListLoginsRequest(user_id="u"), None).logins
    assert len(logins) == 7
    block, challenge, usual = logins[:3]  # 최신순
    assert (block.country, block.os_name, block.browser_name) == ("US", "Linux", "Chrome")
    assert block.login_timestamp == "2026-12-11T04:00:00Z"
    assert block.is_anomaly and block.risk_score == 100 and not block.confirmed
    assert list(block.reasons) == ["new_country", "new_device", "impossible_travel"]
    assert not challenge.is_anomaly and challenge.confirmed and list(challenge.reasons) == ["new_device"]
    assert not usual.is_anomaly and list(usual.reasons) == []

    for _ in range(10):
        predict()
    assert len(s.ListLogins(pb.ListLoginsRequest(user_id="u"), None).logins) == 10
    assert not s.ListLogins(pb.ListLoginsRequest(user_id=""), None).logins
