# SPDX-License-Identifier: Elastic-2.0
"""Circuit-breaker for auto-relogin (spec §6.1). A held session that connects but
never completes login (bad stored creds) must not reconnect-and-retry forever and
storm the MUD toward a lockout. After ``max_failures`` consecutive failed logins the
breaker trips (``paused``); a single successful login resets the streak. Pure: no I/O."""


class LoginBreaker:
    def __init__(self, max_failures=5):
        self.max_failures = max_failures
        self._failures = 0
        self.paused = False

    def record(self, logged_in):
        if logged_in:
            self._failures = 0
            return
        self._failures += 1
        if self._failures >= self.max_failures:
            self.paused = True
