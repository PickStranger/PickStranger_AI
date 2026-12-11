"""평가용 로그인을 만든다. 사용자마다 과거 로그인과, 그다음에 온 정상/공격 로그인을 짝짓는다.

정상: 그 사용자가 실제로 한 다음 로그인
공격: 같은 시각에 공격자가 대신 로그인한 것으로 가정. 공격자가 피해자에 대해 아는 정도에 따라 나눈다.
  random   아무것도 모름: 실제 공격 IP의 국가와 기기를 그대로 사용
  vpn      국가를 앎: 피해자와 같은 국가의 IP, 기기는 공격자의 것
  lan      피해자와 같은 네트워크(집, 학교 와이파이)에 있음: 기기만 공격자의 것
  targeted 국가와 기기를 앎: 피해자가 가장 자주 쓴 국가와 기기를 흉내 냄
  takeover 데이터셋에 실제 계정 탈취로 기록된 로그인 (가정이 아님)

정상과 공격의 시각이 같으므로 시각으로는 구분할 수 없다. 데이터셋의 시각에 임의 값이 섞여 있어 의도적으로 뺐다.
"""
from collections import Counter

import duckdb
import numpy as np

MIN_HISTORY = 3
MAX_HISTORY = 100  # 서버가 보는 과거 로그인 수 (EventStore.recent_trusted_logins)
FIELDS = ["ip", "country", "os_name", "browser_name", "device_type"]
DEVICE = ["os_name", "browser_name", "device_type"]
SPLITS = [("train", 0.6), ("valid", 0.8), ("test", 1.0)]


def _event(row):
    event = {f: row[f] for f in FIELDS}
    event["login_timestamp"] = row["ts"].isoformat()
    return event


def load_cases(parquet: str, n_users: int, seed: int = 0):
    """{"split", "kind", "event", "history"} 목록을 반환한다. 같은 사용자는 한 split에만 들어간다."""
    db = duckdb.connect()
    db.execute("SET memory_limit='6GB'")
    db.execute(f"CREATE VIEW logins AS SELECT * FROM '{parquet}'")
    db.execute("CREATE VIEW ok AS SELECT * FROM logins WHERE success AND NOT attack_ip AND NOT takeover")
    db.execute(f"""
        CREATE TABLE picked AS
        SELECT user_id FROM ok GROUP BY user_id HAVING count(*) > {MIN_HISTORY}
        ORDER BY hash(user_id + {seed}) LIMIT {n_users}
    """)
    cols = "user_id, ts, " + ", ".join(FIELDS)
    rows = db.execute(f"SELECT {cols} FROM ok SEMI JOIN picked USING (user_id) ORDER BY user_id, ts").fetchdf()
    stolen = db.execute(f"SELECT {cols} FROM logins WHERE takeover AND success ORDER BY ts").fetchdf()
    stolen_past = db.execute(
        f"SELECT {cols} FROM ok SEMI JOIN (SELECT user_id FROM logins WHERE takeover AND success) USING (user_id) ORDER BY user_id, ts"
    ).fetchdf()
    pools = {}
    for i, (split, _) in enumerate(SPLITS):  # 공격자와 IP도 split끼리 겹치지 않게 나눈다.
        where = f"hash(ip) % {len(SPLITS)} = {i}"
        attackers = db.execute(f"SELECT {', '.join(FIELDS)} FROM logins WHERE attack_ip AND {where} ORDER BY hash(ip, ts) LIMIT 50000").fetchdf()
        ips = db.execute(f"""
            SELECT country, list(ip) AS ips FROM (
                SELECT DISTINCT country, ip FROM logins WHERE {where}
                QUALIFY row_number() OVER (PARTITION BY country ORDER BY hash(ip)) <= 2000
            ) GROUP BY country
        """).fetchall()
        pools[split] = (attackers.to_dict("records"), dict(ips))

    rng = np.random.default_rng(seed)
    cases = []
    for _, user_rows in rows.groupby("user_id", sort=False):
        logins = user_rows.to_dict("records")
        u = rng.random()
        split = next(name for name, top in SPLITS if u < top)
        attackers, ips = pools[split]

        i = int(rng.integers(MIN_HISTORY, len(logins)))
        past = [_event(r) for r in logins[max(0, i - MAX_HISTORY):i]][::-1]  # 최신순
        real = _event(logins[i])
        country = Counter(e["country"] for e in past).most_common(1)[0][0]
        device = Counter(tuple(e[f] for f in DEVICE) for e in past).most_common(1)[0][0]
        attacker = attackers[rng.integers(len(attackers))]
        same_country = ips.get(country)

        kinds = {"normal": real, "random": {**real, **attacker}}
        kinds["lan"] = {**real, **attacker, "country": past[0]["country"], "ip": past[0]["ip"]}
        if same_country:
            local = {"country": country, "ip": same_country[rng.integers(len(same_country))]}
            kinds["vpn"] = {**real, **attacker, **local}
            kinds["targeted"] = {**real, **dict(zip(DEVICE, device)), **local}
        cases += [{"split": split, "kind": k, "event": e, "history": past} for k, e in kinds.items()]

    by_user = {k: g.to_dict("records") for k, g in stolen_past.groupby("user_id")}
    for r in stolen.to_dict("records"):
        past = [_event(p) for p in by_user.get(r["user_id"], []) if p["ts"] < r["ts"]][-MAX_HISTORY:][::-1]
        if len(past) >= MIN_HISTORY:
            cases.append({"split": "test", "kind": "takeover", "event": _event(r), "history": past})
    return cases
