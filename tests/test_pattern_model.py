import pytest

from src.detect.pattern_model import PatternModel
from tests.test_pattern_features import login

HOME = [login()] * 5


@pytest.fixture(scope="module")
def model():
    return PatternModel()


@pytest.mark.parametrize("event, low, high", [
    (login(), 0, 40),                                                                  # 평소
    (login(ip="9.9.9.9"), 0, 40),                                                      # IP만 바뀜
    (login(country="unknown"), 0, 40),                                                 # 국가를 모름
    (login(os="iOS", kind="mobile"), 40, 70),                                          # 같은 와이파이의 새 기기
    (login(os="iOS", kind="mobile", ip="9.9.9.9"), 40, 70),                            # 새 기기
    (login(os="unknown", browser="unknown", kind="unknown"), 40, 70),                  # 기기를 알 수 없게 속임
    (login(os="unknown", browser="unknown", kind="unknown", ip="9.9.9.9"), 40, 70),
    (login(country="JP", os="unknown", browser="unknown", kind="unknown", ip="9.9.9.9"), 70, 101),
    (login(country="JP", ip="9.9.9.9", at="2026-12-13T10:00:00+09:00"), 40, 70),       # 이틀 뒤 해외
    (login(country="JP", ip="9.9.9.9", at="2026-12-11T11:00:00+09:00"), 70, 101),      # 1시간 뒤 해외: 차단
])
def test_score(model, event, low, high):
    assert low <= model.score(event, HOME)[0] < high


def test_short_history_is_not_judged(model):
    assert model.score(login(country="JP"), [])[0] == 0
    assert model.score(login(os="iOS"), HOME[:2])[0] == 0
