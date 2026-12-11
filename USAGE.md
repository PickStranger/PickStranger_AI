# 사용 가이드

이 서버는 gRPC만 제공하며 HTTP API는 없습니다. 인증 기능이 없으므로 **포트(50051)를 외부에 열지 마세요.**

## 서버 실행

### Docker

```bash
docker build -t pickstranger-ai .
docker run -p 127.0.0.1:50051:50051 -v rba-data:/app/data pickstranger-ai
```

로그인 기록은 `/app/data/events.db`에 쌓입니다. 볼륨을 연결하지 않으면 컨테이너를 지울 때 함께 사라집니다.

### 로컬

Python 3.12가 필요합니다.

```bash
pip install -r requirements.txt
python -m grpc_tools.protoc -I . --python_out=. --grpc_python_out=. src/api/rba_service.proto
python serve.py
```

| 환경변수 | 기본값 | 설명 |
|---|---|---|
| `GRPC_PORT` | `50051` | 포트 |
| `GRPC_MAX_WORKERS` | `10` | 동시에 처리할 요청 수 |

`MODEL_PATH`와 `PREPROCESSOR_PATH`는 이전 모델의 재학습에만 쓰이며 로그인 판정에는 영향이 없습니다.

## 로그인 판정: `Predict`

로그인에 성공한 직후 호출합니다.

```python
import grpc
from src.api import rba_service_pb2 as pb, rba_service_pb2_grpc

stub = rba_service_pb2_grpc.RBAServiceStub(grpc.insecure_channel("localhost:50051"))

result = stub.Predict(pb.PredictRequest(
    user_id="user_abc",
    ip="1.2.3.4",
    country="KR",
    os_name="Windows",
    browser_name="Chrome",
    device_type="desktop",
    login_timestamp="2026-12-11T10:30:00+09:00",
    is_success=True,
    store_event=True,
))

if result.is_anomaly:
    ...  # 차단
elif result.risk_score >= 40:
    ...  # 2차 인증 요구
else:
    ...  # 허용
```

**요청** (판정에 쓰는 필드)

| 필드 | 설명 |
|---|---|
| `user_id` | 사용자 ID. 이 값으로 과거 로그인을 찾습니다. |
| `ip` | 접속 IP |
| `country` | 국가 코드 (예: `KR`) |
| `os_name`, `browser_name`, `device_type` | 기기 정보. 버전은 빼고 보냅니다. |
| `login_timestamp` | 로그인 시각 (ISO 8601). 시간대가 없으면 UTC로 봅니다. |
| `is_success` | 로그인 성공 여부. `true`로 보낸 로그인만 평소 패턴으로 쓰입니다. |
| `store_event` | `true`면 로그인을 저장합니다. 테스트할 때는 `false`로 보내세요. |

`is_success`와 `store_event`는 보내지 않으면 `false`가 됩니다. 실제 로그인에는 **반드시 둘 다 `true`로** 보내야 평소 패턴이 쌓입니다.

**응답**

| 필드 | 설명 |
|---|---|
| `is_anomaly` | `true`면 차단 |
| `risk_score` | 위험 점수 (0~100). 40 이상이면 2차 인증 |
| `event_id` | 저장된 로그인의 번호. 저장하지 않았으면 `0` |

같은 사용자의 정상 로그인이 3번 쌓이기 전에는 차단하거나 2차 인증을 요구하지 않습니다.

## 본인 확인 기록: `LabelEvent`

2차 인증을 통과하면 호출합니다. 이 로그인이 평소 패턴에 추가되어 같은 기기에 다시 2차 인증을 요구하지 않습니다.

```python
stub.LabelEvent(pb.LabelRequest(event_id=result.event_id, is_attack=False))
```

공격으로 확인된 로그인은 `is_attack=True`로 기록하면 평소 패턴에서 빠집니다.

## 로그인 기록 조회: `ListLogins`

사용자의 최근 로그인을 최신순으로 최대 10건 돌려줍니다. 차단된 로그인도 포함합니다.

```python
for login in stub.ListLogins(pb.ListLoginsRequest(user_id="user-1")).logins:
    print(login.login_timestamp, login.risk_score, list(login.reasons))
```

`reasons`는 걸린 규칙의 이름입니다. XGBoost 모델만 의심한 로그인은 비어 있습니다.

## 상태 확인: `Health`

```python
stub.Health(pb.HealthRequest())
# status: "ok", active_model: ".../src/detect/pattern_v1.json"
```

## 모델 다시 학습하기

1. [eval/README.md](eval/README.md)의 방법으로 데이터셋을 준비하고 평가를 실행합니다. `src/detect/`의 모델 파일이 새로 만들어집니다.
2. 출력된 성능이 기존보다 나은지 확인합니다.
3. 이미지를 새로 빌드해 배포합니다. 실행 중에는 모델을 바꿀 수 없습니다.

## 테스트

```bash
pip install pytest
python -m pytest
```
