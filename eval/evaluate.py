"""탐지 성능을 잰다. 실행: python -m eval.evaluate <logins.parquet> [표본 번호]

규칙, 기존 모델, 새로 학습한 모델을 같은 로그인으로 비교한다.
학습은 train, 기준 점수는 valid, 결과는 test 사용자로만 구한다.
"""
import json
import math
import sys

import joblib
import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from eval.cases import load_cases
from src.detect.pattern_features import FEATURES, pattern_features
from src.detect.user_pattern import BLOCK_SCORE, CHALLENGE_SCORE, score_login
from src.prex.oauth_preprocessor import OAuthEventMapper
from src.train.detector import RBADetector

KINDS = ["normal", "random", "vpn", "lan", "targeted", "takeover"]
MODEL_PATH = "src/detect/pattern_v1.json"
# 정상 로그인 중 2차 인증을 요구하는 비율의 목표. 현재 규칙(22%)보다 낮으면서 탐지율은 비슷한 값. valid 사용자로 기준 점수를 정한다.
CHALLENGE_RATE = 0.20


def interval(k, n, z=1.96):
    """비율의 95% 신뢰구간 (Wilson). 건수가 적은 takeover를 과신하지 않기 위해 쓴다."""
    if n == 0:
        return float("nan"), float("nan")
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return mid - half, mid + half


def report(title, kinds, flagged):
    print(f"\n{title}")
    for kind in KINDS:
        hit = flagged[kinds == kind]
        low, high = interval(hit.sum(), len(hit))
        print(f"  {kind:9s} {hit.mean():7.2%}  (95% {low:.2%}~{high:.2%}, {hit.sum()}/{len(hit)})")


def old_model_scores(events):
    """예전 모델을 서버와 같은 입력으로 실행한다."""
    mapper = OAuthEventMapper()
    x = joblib.load("models/preprocessor_v1.pkl").transform(mapper.to_rba_dataframe(events))
    detector = RBADetector(params={"device": "cpu"})
    detector.load_model("models/xgboost_v1.json")
    return detector.model.predict_proba(x)[:, 1] * 100


def train(x, kinds):
    # targeted는 기기와 국가가 평소와 같아, 넣으면 IP만 바뀐 정상 사용자까지 의심하게 된다.
    use = np.isin(kinds, ["normal", "random", "vpn", "lan"])
    x, y = x[use], kinds[use] != "normal"
    model = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.05, subsample=0.8, tree_method="hist",
                          scale_pos_weight=float((~y).sum() / y.sum()), eval_metric="logloss", random_state=0,
                          # 평소와 비슷할수록 위험도가 올라가는 일이 없게 한다.
                          monotone_constraints=tuple(-1 if "share" in f or "same" in f else 0 for f in FEATURES))
    return model.fit(x, y)


def main(parquet, seed=2, n_users=100_000):
    df = pd.DataFrame(load_cases(parquet, n_users, seed))
    kinds, split = df["kind"].to_numpy(dtype=str), df["split"].to_numpy(dtype=str)
    test = split == "test"
    print(df.groupby(["split", "kind"]).size().unstack(fill_value=0).to_string())

    rule = np.array([score_login(e, h)[0] for e, h in zip(df["event"], df["history"])])
    x = np.array([pattern_features(e, h) for e, h in zip(df["event"], df["history"])])
    new_country, new_device, new_type, new_ip = (
        x[:, FEATURES.index(f)] == 0 for f in ("country_share", "device_share", "type_share", "ip_share"))
    old = old_model_scores(df["event"].tolist())

    model = train(x[split == "train"], kinds[split == "train"])
    score = model.predict_proba(x)[:, 1] * 100
    normal = score[(split == "valid") & (kinds == "normal")]
    challenge = float(np.quantile(normal, 1 - CHALLENGE_RATE))

    t = kinds[test]
    report("[2차 인증 이상] 지금 규칙", t, rule[test] >= CHALLENGE_SCORE)
    report("[2차 인증 이상] 규칙 개선: 새 국가, 또는 새 IP에서 온 새 기기", t, (new_country | (new_device & new_ip))[test])
    report("[2차 인증 이상] 규칙 개선: 새 국가, 또는 새 IP에서 온 새 기기 종류", t, (new_country | (new_type & new_ip))[test])
    report(f"[2차 인증 이상] 모델({challenge:.1f}점 이상)과 차단 규칙", t, ((score >= challenge) | (rule >= BLOCK_SCORE))[test])
    report("[차단] 예전 모델", t, old[test] >= 50)
    report("[차단] 지금 규칙", t, rule[test] >= BLOCK_SCORE)

    for name, v in sorted(zip(FEATURES, model.feature_importances_), key=lambda f: -f[1])[:5]:
        print(f"중요도 {name} {v:.2f}")
    model.save_model(MODEL_PATH)
    with open(MODEL_PATH.replace(".json", "_meta.json"), "w") as f:
        json.dump({"features": FEATURES, "challenge_score": challenge}, f, indent=2)


if __name__ == "__main__":
    main(sys.argv[1], *(int(a) for a in sys.argv[2:3]))
