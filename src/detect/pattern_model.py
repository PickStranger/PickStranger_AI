"""규칙과 학습된 모델을 합쳐 최종 위험 점수(0~100)를 낸다. 차단은 규칙이, 2차 인증 요구는 모델이 정한다."""
import json
from pathlib import Path

import numpy as np
import xgboost

from src.detect.pattern_features import FEATURES, pattern_features
from src.detect.user_pattern import BLOCK_SCORE, CHALLENGE_SCORE, MIN_HISTORY, score_login

MODEL_PATH = Path(__file__).with_name("pattern_v1.json")


class PatternModel:
    def __init__(self):
        meta = json.loads(MODEL_PATH.with_name("pattern_v1_meta.json").read_text())
        if meta["features"] != FEATURES:
            raise ValueError("모델을 학습한 특징과 코드의 특징이 다릅니다. eval/evaluate.py로 다시 학습하세요.")
        self.threshold = meta["challenge_score"]
        # XGBClassifier를 쓰면 서버에 scikit-learn까지 설치해야 한다.
        self.model = xgboost.Booster()
        self.model.load_model(MODEL_PATH)

    def score(self, event: dict, history: list[dict]) -> tuple[float, list[str], float]:
        """(최종 점수, 규칙에 걸린 이유, 모델 점수). history는 최신순."""
        rule, reasons = score_login(event, history)
        if len(history) < MIN_HISTORY:
            return float(rule), reasons, 0.0

        raw = float(self.model.inplace_predict(np.array([pattern_features(event, history)]))[0]) * 100
        if rule >= BLOCK_SCORE:
            return float(rule), reasons, raw
        # 모델의 기준 점수가 CHALLENGE_SCORE가 되고, BLOCK_SCORE에는 닿지 않게 옮긴다.
        if raw < self.threshold:
            final = min(CHALLENGE_SCORE * raw / self.threshold, CHALLENGE_SCORE - 0.1)
        else:
            final = CHALLENGE_SCORE + (BLOCK_SCORE - 1 - CHALLENGE_SCORE) * (raw - self.threshold) / (100 - self.threshold)
        return round(final, 1), reasons, raw
