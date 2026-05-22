# thingspeak_uploader.py
# Send data to ThingSpeak via Write API Key (Field1=temp, Field2=humi)

from __future__ import annotations
import time
import urllib.parse
import urllib.request


THINGSPEAK_UPDATE_URL = "https://api.thingspeak.com/update"
WRITE_API_KEY = "FLIJYC6M7QVITR5G"

# ThingSpeak free tier thường giới hạn ~ 15s / update (nếu bạn update quá nhanh sẽ bị reject)
MIN_INTERVAL_SEC = 15.0
_last_send_ts = 0.0


class ThingSpeakError(RuntimeError):
    pass


def send_to_thingspeak(
    temp_c: float,
    humi_pct: float,
    *,
    field1_name: str = "field1",
    field2_name: str = "field2",
    status: str | None = None,
    created_at: str | None = None,   # optional ISO8601, thường không cần
    timeout_sec: float = 6.0,
    enforce_rate_limit: bool = True,
) -> int:
    """
    Returns entry_id (int) if success.
    ThingSpeak response:
      - "0" means fail/reject
      - positive integer means created entry id
    """

    global _last_send_ts

    if enforce_rate_limit:
        now = time.time()
        wait = (_last_send_ts + MIN_INTERVAL_SEC) - now
        if wait > 0:
            time.sleep(wait)

    payload = {
        "api_key": WRITE_API_KEY,
        field1_name: f"{temp_c:.2f}",     # Field 1: temperature
        field2_name: f"{humi_pct:.2f}",   # Field 2: humidity
    }
    if status is not None:
        payload["status"] = status
    if created_at is not None:
        payload["created_at"] = created_at

    data = urllib.parse.urlencode(payload).encode("ascii")

    req = urllib.request.Request(
        THINGSPEAK_UPDATE_URL,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "ESP32-Gateway/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
    except Exception as e:
        raise ThingSpeakError(f"HTTP error: {e!r}") from e

    # ThingSpeak trả về entry_id dạng số; "0" = fail
    try:
        entry_id = int(body)
    except ValueError as e:
        raise ThingSpeakError(f"Unexpected response body: {body!r}") from e

    if entry_id <= 0:
        raise ThingSpeakError(
            "ThingSpeak rejected update (got 0). "
            "Common reasons: rate limit, invalid API key, channel not configured."
        )

    _last_send_ts = time.time()
    return entry_id

