import time

from django.conf import settings
from django.contrib.auth import logout


class IdleLogoutMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            timeout = max(1, int(getattr(settings, 'SESSION_IDLE_TIMEOUT_SECONDS', 1800)))
            now = int(time.time())
            try:
                last_activity = int(request.session.get('_last_activity', now))
            except (TypeError, ValueError):
                last_activity = now

            if now - last_activity >= timeout:
                logout(request)
            else:
                request.session['_last_activity'] = now
                request.session.set_expiry(timeout)

        return self.get_response(request)