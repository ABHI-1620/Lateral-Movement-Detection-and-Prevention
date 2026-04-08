import redis
import json
import logging
import os

logger = logging.getLogger("Cache")

# Use env var for Redis URL or default to localhost
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

class Cache:
    def __init__(self):
        try:
            self.r = redis.from_url(REDIS_URL, decode_responses=True)
            self.r.ping()
            self.enabled = True
            logger.info("Redis Cache Initialized.")
        except Exception as e:
            logger.warning(f"Redis connection failed: {e}. Caching disabled.")
            self.enabled = False

    def get(self, key):
        if not self.enabled: return None
        try:
            data = self.r.get(key)
            return json.loads(data) if data else None
        except:
            return None

    def set(self, key, value, ttl=60):
        if not self.enabled: return
        try:
            self.r.setex(key, ttl, json.dumps(value))
        except:
            pass

cache = Cache()
