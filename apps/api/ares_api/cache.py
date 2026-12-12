from redis import Redis

from ares_api.settings import get_settings

settings = get_settings()
redis_client = Redis.from_url(
    settings.redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
)


def rate_limit(key: str, limit: int, window_seconds: int) -> bool:
    count = redis_client.eval(
        (
            "local n=redis.call('INCR', KEYS[1]); "
            "if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]); end; return n"
        ),
        1,
        key,
        window_seconds,
    )
    return int(count) <= limit
