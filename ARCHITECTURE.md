# 아키텍처

PickStranger의 이상 로그인 판정 서버입니다. OAuth2 로그인 직후 [rev](https://github.com/PickStranger/reverse-proxy-agent)의 gRPC 요청을 받아, 사용자의 과거 로그인과 비교한 위험 점수를 돌려줍니다.

실행과 호출 방법은 [USAGE.md](USAGE.md), 탐지 성능은 [eval/README.md](eval/README.md)를 참고하세요.

## 전체 흐름

```text
rev ── gRPC Predict ──▶ RBAServicer (:50051)
                          │
                          ├─ 1. EventStore     이 사용자의 믿을 수 있는 과거 로그인을 최대 100건 조회
                          ├─ 2. PatternModel   위험 점수 계산
                          │      ├─ 과거 로그인이 3건 미만 → 허용
                          │      ├─ 규칙이 70점 이상        → 차단
                          │      └─ 나머지                 → XGBoost 점수로 2차 인증 여부 결정
                          ├─ 3. EventStore     이번 로그인과 점수를 저장 (store_event=true)
                          └─ 4. 응답           is_anomaly, risk_score, event_id

rev ── gRPC LabelEvent ──▶ 2차 인증을 통과한 로그인을 본인으로 기록 → 다음부터 평소 패턴으로 사용

rev ── gRPC ListLogins ──▶ 사용자의 최근 로그인 10건과 점수, 걸린 규칙을 반환
```

## 판정 방식

| 점수 | 판정 | 정하는 쪽 |
|---|---|---|
| 70 이상 | 차단 (`is_anomaly=true`) | 규칙 |
| 40 이상 70 미만 | 2차 인증 | XGBoost 모델 |
| 40 미만 | 허용 | XGBoost 모델 |

### 차단 규칙 (`src/detect/user_pattern.py`)

| 조건 | 점수 |
|---|---|
| 처음 보는 국가 | 45 |
| 처음 보는 기기 (OS, 브라우저, 기기 종류) | 40 |
| 3시간 안에 다른 국가로 이동 | 30 |
| 평소와 다른 시간대 (기록 10건 이상부터) | 10 |

### XGBoost 모델 (`src/detect/pattern_v1.json`)

- **학습 데이터:** [Login Data Set for Risk-Based Authentication](https://doi.org/10.5281/zenodo.6782156) (CC BY 4.0)
- **크기:** 트리 300개, 깊이 4
- **입력:** 평소와 얼마나 다른지를 나타내는 값 14개 (`src/detect/pattern_features.py`)
  - 같은 국가, 기기, OS, 브라우저, 기기 종류, IP로 로그인한 비율
  - 바로 전 로그인과 국가, 기기, IP가 같은지
  - 국가, 기기, IP를 얼마나 자주 바꾸는지
  - 국가가 바뀌었다면 몇 시간 만인지
  - 과거 로그인 수

국가나 기기의 이름은 입력으로 쓰지 않습니다. 데이터셋의 값이 인위적으로 바뀌어 있고, 이름을 외운 모델은 사용자와 상관없이 특정 국가나 시각을 차단하게 됩니다. 이전 모델(`models/xgboost_v1.json`)이 이 문제로 판정에서 제외됐습니다.

모델의 기준 점수(`pattern_v1_meta.json`)는 응답에서 40점이 되도록 바꿔서 내보냅니다.

### 평소 패턴으로 쓰는 로그인

공격자의 로그인이 평소 패턴으로 학습되지 않도록, 성공한 로그인 중 다음만 씁니다.

- 위험 점수가 40점 미만이었던 로그인
- 본인으로 확인된 로그인 (`is_attack=0`)

## 사용하는 값

Predict 요청에는 더 많은 필드가 있지만, 판정에는 아래 값만 씁니다. 나머지는 저장만 합니다.

| 필드 | 쓰이는 곳 |
|---|---|
| `user_id` | 과거 로그인 조회 |
| `country` | 규칙, 모델 |
| `os_name`, `browser_name`, `device_type` | 규칙, 모델 |
| `ip` | 모델 |
| `login_timestamp` | 규칙, 모델 (국가가 바뀐 간격) |

국가나 IP를 모르면(`unknown` 또는 빈 값) 처음 보는 값으로 의심하지 않습니다. 기기는 공격자가 User-Agent를 바꿔 숨길 수 있으므로, 알 수 없는 기기도 하나의 기기로 보고 과거와 비교합니다.

## 디렉토리 구조

```text
PickStranger_AI/
├── serve.py                     # gRPC 서버 실행
├── healthcheck.py               # Docker 상태 확인
├── src/
│   ├── api/
│   │   ├── rba_service.proto    # gRPC 명세
│   │   └── servicer.py          # RPC 구현
│   ├── detect/
│   │   ├── user_pattern.py      # 차단 규칙
│   │   ├── pattern_features.py  # 모델 입력 계산 (학습과 서버가 함께 사용)
│   │   ├── pattern_model.py     # 규칙과 모델을 합친 최종 점수
│   │   ├── pattern_v1.json      # 학습한 모델
│   │   └── pattern_v1_meta.json # 모델의 입력 목록과 기준 점수
│   ├── store/event_store.py     # 로그인 기록 (SQLite, data/events.db)
│   ├── prex/                    # 저장 형식 변환, 이전 모델의 전처리기
│   └── train/                   # 이전 모델의 학습과 재학습
├── eval/                        # 모델 학습과 성능 평가
├── tests/
├── main.py                      # 이전 모델 학습
└── models/                      # 이전 모델
```

## 현재 쓰지 않는 기능

이전 모델용으로 만든 기능이 코드에 남아 있습니다. 로그인 판정에는 영향이 없습니다.

- `main.py`, `models/`, `src/train/`: 이전 모델과 학습 코드
- `TriggerTrain`, `GetTrainStatus`, `ListJobs`: 이전 모델을 재학습합니다. 만들어진 모델은 판정에 쓰이지 않습니다.
- `ReloadModel`: 항상 `UNIMPLEMENTED` 오류를 돌려줍니다. 모델을 바꾸려면 새로 학습해 배포해야 합니다.
