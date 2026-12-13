from slowapi import Limiter
from slowapi.util import get_remote_address

# In-memory rate limiter keyed by client IP (Redis would be used in production)
limiter = Limiter(key_func=get_remote_address)
