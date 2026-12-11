from datetime import datetime

from src.api import rba_service_pb2, rba_service_pb2_grpc
from src.detect.pattern_model import MODEL_PATH, PatternModel
from src.detect.user_pattern import BLOCK_SCORE
from src.store.event_store import EventStore


class RBAServicer(rba_service_pb2_grpc.RBAServiceServicer):
    def __init__(self):
        self.pattern = PatternModel()
        self.store = EventStore()
        self.active_model = str(MODEL_PATH)
        print(f"[servicer] model loaded: {self.active_model}")

    # ──────────────────────── Health ────────────────────────

    def Health(self, request, context):
        return rba_service_pb2.HealthResponse(
            status="ok",
            active_model=self.active_model,
            model_loaded=True,
            labeled_events=self.store.count_labeled(),
        )

    # ──────────────────────── Predict ───────────────────────

    def Predict(self, request, context):
        event = {
            "user_id": request.user_id,
            "ip": request.ip,
            "country": request.country or "unknown",
            "region": request.region or "unknown",
            "city": request.city or "unknown",
            "asn": request.asn,
            "os_name": request.os_name or "unknown",
            "os_version": request.os_version,
            "browser_name": request.browser_name or "unknown",
            "browser_version": request.browser_version,
            "device_type": request.device_type or "unknown",
            "timezone": request.timezone or "UTC",
            "timezone_offset": request.timezone_offset,
            "login_timestamp": request.login_timestamp or datetime.utcnow().isoformat(),
            "is_success": request.is_success,
        }

        score, reasons, model_score = self.pattern.score(event, self.store.recent_trusted_logins(request.user_id))
        print(f"[predict] score={score} reasons={reasons} model_score={model_score:.1f}", flush=True)

        event_id = 0
        if request.store_event:
            event_id = self.store.save_event({**event, "risk_score": score, "reasons": ",".join(reasons)})

        return rba_service_pb2.PredictResponse(
            is_anomaly=score >= BLOCK_SCORE,
            risk_score=float(score),
            event_id=event_id,
        )

    # ──────────────────────── Label ─────────────────────────

    def LabelEvent(self, request, context):
        self.store.update_label(
            request.event_id, request.is_attack, request.is_account_takeover
        )
        return rba_service_pb2.LabelResponse(event_id=request.event_id, labeled=True)

    # ──────────────────────── Login History ─────────────────

    def ListLogins(self, request, context):
        return rba_service_pb2.ListLoginsResponse(logins=[
            rba_service_pb2.Login(
                login_timestamp=e["login_timestamp"],
                country=e["country"],
                os_name=e["os_name"],
                browser_name=e["browser_name"],
                is_anomaly=e["risk_score"] >= BLOCK_SCORE,
                risk_score=e["risk_score"],
                reasons=e["reasons"].split(",") if e["reasons"] else [],
                confirmed=e["is_attack"] == 0,
            )
            for e in self.store.recent_logins(request.user_id)
        ])
