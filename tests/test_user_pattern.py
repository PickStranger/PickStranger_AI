"""사용자별 평소 로그인 패턴 비교(score_login)와 그 기록 저장을 검증한다."""
import os
import sqlite3
import tempfile
import unittest

from src.detect.user_pattern import BLOCK_SCORE, CHALLENGE_SCORE, score_login
from src.store.event_store import EventStore

PC = {"os_name": "Windows", "browser_name": "Chrome", "device_type": "desktop"}
UNKNOWN = {"os_name": "unknown", "browser_name": "unknown", "device_type": "unknown"}
PHONE = {"os_name": "iOS", "browser_name": "Safari", "device_type": "mobile"}


def login(ts="2026-12-11T03:00:00Z", country="KR", device=PC, **extra):
    return {"user_id": "u", "login_timestamp": ts, "country": country, "is_success": 1, **device, **extra}


# 최신순: 12/10 ~ 12/1, 매일 03시(UTC) 서울에서 같은 PC로 로그인
HABIT = [login(f"2026-12-{d:02d}T03:00:00Z") for d in range(10, 0, -1)]


class ScoreTest(unittest.TestCase):
    def check(self, event, reasons, history=HABIT):
        score, got = score_login(event, history)
        self.assertEqual(set(got), set(reasons))
        return score

    def test_usual_login_is_allowed(self):
        self.assertEqual(self.check(login(), []), 0)

    def test_new_device_is_challenged(self):
        s = self.check(login(device=PHONE), ["new_device"])
        self.assertTrue(CHALLENGE_SCORE <= s < BLOCK_SCORE)

    def test_new_country_is_challenged(self):
        s = self.check(login(country="US"), ["new_country"])
        self.assertTrue(CHALLENGE_SCORE <= s < BLOCK_SCORE)

    def test_new_country_and_device_is_blocked(self):
        self.assertGreaterEqual(self.check(login(country="US", device=PHONE), ["new_country", "new_device"]), BLOCK_SCORE)

    def test_impossible_travel_is_blocked(self):
        s = self.check(login("2026-12-10T04:00:00Z", country="US"), ["new_country", "impossible_travel"])
        self.assertGreaterEqual(s, BLOCK_SCORE)

    def test_unusual_hour_alone_is_allowed(self):
        self.assertLess(self.check(login("2026-12-11T15:00:00Z"), ["unusual_hour"]), CHALLENGE_SCORE)

    def test_hours_wrap_around_midnight(self):
        late = [login(f"2026-12-{d:02d}T23:00:00Z") for d in range(10, 0, -1)]
        self.check(login("2026-12-11T01:00:00Z"), [], late)

    def test_timezone_is_normalized(self):
        self.check(login("2026-12-11T12:00:00+09:00"), [])  # = 03:00 UTC

    def test_new_user_is_allowed(self):
        self.assertEqual(self.check(login(), [], []), 0)
        self.check(login(country="US", device=PHONE, ts="2026-12-20T15:00:00Z"), [], HABIT[:2])

    def test_unknown_country_is_not_a_signal(self):
        self.check(login(country="unknown"), [])
        self.check(login(), [], [login(country="unknown")] * 10)

    def test_unknown_device_is_a_new_device(self):
        # 안 그러면 공격자가 User-Agent를 알아볼 수 없게 바꿔 기기 검사를 피한다.
        self.check(login(device=UNKNOWN), ["new_device"])
        self.check(login(device=UNKNOWN, country="US"), ["new_country", "new_device"])

    def test_usual_unknown_device_is_allowed(self):
        self.check(login(device=UNKNOWN), [], [login(device=UNKNOWN)] * 10)

    def test_bad_timestamp(self):
        self.check(login("garbage"), [])


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "events.db")

    def test_only_trusted_logins_are_learned(self):
        s = EventStore(self.path)
        s.save_event(login(country="KR", risk_score=0))
        s.save_event(login(country="US", risk_score=45))              # 2차 인증 대상 → 학습 안 함
        s.save_event(login(country="CN", risk_score=85))              # 차단 → 학습 안 함
        s.save_event(login(country="FR", risk_score=0, is_success=0))  # 로그인 실패
        s.save_event(login(country="DE"))                             # 점수 없는 예전 기록
        s.save_event({**login(country="BR", risk_score=0), "user_id": "other"})
        confirmed = s.save_event(login(country="JP", risk_score=45))
        s.update_label(confirmed, is_attack=False)                    # 본인 확인됨
        attack = s.save_event(login(country="RU", risk_score=0))
        s.update_label(attack, is_attack=True)
        self.assertEqual([e["country"] for e in s.recent_trusted_logins("u")], ["JP", "KR"])

    def test_attacker_cannot_train_the_pattern(self):
        s = EventStore(self.path)
        for e in reversed(HABIT):
            s.save_event({**e, "risk_score": 0})
        for _ in range(5):
            bad = login(country="US", device=PHONE)
            score, _ = score_login(bad, s.recent_trusted_logins("u"))
            self.assertGreaterEqual(score, BLOCK_SCORE)
            s.save_event({**bad, "risk_score": score})

    def test_migrates_existing_db(self):
        EventStore(self.path)
        with sqlite3.connect(self.path) as c:
            c.execute("DROP INDEX idx_login_events_user")
            c.execute("ALTER TABLE login_events DROP COLUMN risk_score")
            c.execute("ALTER TABLE login_events DROP COLUMN reasons")
            c.execute("INSERT INTO login_events (user_id) VALUES ('old')")
        EventStore(self.path)
        s = EventStore(self.path)
        s.save_event(login(risk_score=0))
        self.assertEqual(len(s.recent_trusted_logins("u")), 1)
        with sqlite3.connect(self.path) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM login_events").fetchone()[0], 2)

    def test_uses_wal(self):
        s = EventStore(self.path)
        with s._conn() as c:
            self.assertEqual(c.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(c.execute("PRAGMA synchronous").fetchone()[0], 1)  # NORMAL


if __name__ == "__main__":
    unittest.main()

