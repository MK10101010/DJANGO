(() => {
    const config = document.getElementById('idle-session-config');
    const csrfInput = document.querySelector('#idle-session-csrf [name="csrfmiddlewaretoken"]');
    if (!config || !csrfInput) return;

    const timeoutMs = Number(config.dataset.timeoutMs) || 1800000;
    const heartbeatMs = 60000;
    let lastActivity = Date.now();
    let logoutTimer;
    let logoutStarted = false;

    function loginUrl() {
        const url = new URL(config.dataset.loginUrl, window.location.href);
        url.searchParams.set('idle', '1');
        return url.toString();
    }

    async function logOutForIdle() {
        if (logoutStarted) return;
        logoutStarted = true;
        try {
            await fetch(config.dataset.logoutUrl, {
                method: 'POST',
                credentials: 'same-origin',
                keepalive: true,
                headers: { 'X-CSRFToken': csrfInput.value },
            });
        } finally {
            window.location.assign(loginUrl());
        }
    }

    function scheduleLogout() {
        window.clearTimeout(logoutTimer);
        const remaining = timeoutMs - (Date.now() - lastActivity);
        logoutTimer = window.setTimeout(logOutForIdle, Math.max(0, remaining));
    }

    function recordActivity() {
        lastActivity = Date.now();
        scheduleLogout();
    }

    async function sendHeartbeat() {
        if (logoutStarted || Date.now() - lastActivity > heartbeatMs) return;
        try {
            const response = await fetch(config.dataset.heartbeatUrl, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-CSRFToken': csrfInput.value,
                    'Content-Type': 'application/json',
                },
                body: '{}',
            });
            if (response.redirected || response.status === 401) {
                window.location.assign(loginUrl());
            }
        } catch {
            // The server-side session timeout remains authoritative if the network is unavailable.
        }
    }

    ['pointerdown', 'keydown', 'touchstart', 'mousemove'].forEach(eventName => {
        document.addEventListener(eventName, recordActivity, { passive: true });
    });
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
            if (Date.now() - lastActivity >= timeoutMs) logOutForIdle();
            else scheduleLogout();
        }
    });

    scheduleLogout();
    window.setInterval(sendHeartbeat, heartbeatMs);
})();