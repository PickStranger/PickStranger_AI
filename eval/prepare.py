"""RBA 공개 데이터셋(zip)에서 필요한 열만 뽑아 parquet으로 저장한다.

데이터: https://doi.org/10.5281/zenodo.6782156 (CC BY 4.0)
실행: unzip -p rba-dataset.zip | python eval/prepare.py <출력 폴더>
"""
import sys

import duckdb

# 버전은 업데이트 때마다 바뀌므로 이름만 남긴다 (src/detect/user_pattern.py와 같은 기준).
NAME = r"regexp_replace(\"{}\", '\s+[0-9].*$', '')".replace('\\"', '"')

out = sys.argv[1]
db = duckdb.connect()
db.execute("SET memory_limit='6GB'")
db.execute(f"SET temp_directory='{out}/tmp'")
db.execute(f"""
    COPY (
        SELECT "User ID"::BIGINT AS user_id, "Login Timestamp"::TIMESTAMP AS ts, "IP Address" AS ip,
               "Country" AS country, {NAME.format('OS Name and Version')} AS os_name,
               {NAME.format('Browser Name and Version')} AS browser_name, "Device Type" AS device_type,
               "Login Successful"::BOOLEAN AS success, "Is Attack IP"::BOOLEAN AS attack_ip,
               "Is Account Takeover"::BOOLEAN AS takeover
        FROM read_csv('/dev/stdin', header=true, all_varchar=true)
    ) TO '{out}/logins.parquet' (FORMAT parquet, COMPRESSION zstd)
""")
print(db.execute(f"""
    SELECT count(*) logins, count(DISTINCT user_id) users, sum(success::INT) success,
           sum(attack_ip::INT) attack_ip, sum(takeover::INT) takeover, min(ts), max(ts)
    FROM '{out}/logins.parquet'
""").fetchdf().to_string(index=False))
