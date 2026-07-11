# SPDX-License-Identifier: Elastic-2.0
"""MUD login state machine extracted from the Glyph client's app.py.

The relay drives one connection per user session and must answer the live MUD's
multi-step login prompt sequence (login/email -> password -> character name).
``LoginFlow`` matches server prompts to configured answers; matching is
deliberately conservative so a banner/MOTD/chat line that merely contains the
word "login"/"password"/"character" never triggers a credential send on the
plaintext wire.

Pure: no I/O. ``sessions.UserSession`` feeds received text + codec prompt events
in and gets back the (source, value, display) tuples to send.
"""
import re

# Reset the reconnect backoff only after a connection stayed up at least this
# long, so a server that accepts then instantly drops still ramps its backoff.
HEALTHY_SESSION_SECONDS = 5.0


# A trailing line "looks like a prompt" if it ends in one of these terminators.
_PROMPT_END_RE = re.compile(r"[:?>#]\s*$")

# The subset of prompt terminators that read as an in-game COMMAND prompt
# ('>'/'#', e.g. "HP:100> "), as opposed to a question-shaped login-phase
# prompt (':'/'?', e.g. "Press ENTER to continue:"). Used by the optional-tail
# expiry rule: a command-shaped prompt is evidence login is over.
_COMMAND_PROMPT_END_RE = re.compile(r"[>#]\s*$")


def _looks_like_prompt(text):
    return bool(_PROMPT_END_RE.search(text))


# How many question-shaped, non-matching prompt boundaries the optional SECRET
# confirm step survives after the password fires (see LoginFlow._retire_tail_at).
# Real servers interpose at most a pager + an ANSI/telnet check between the
# password and a "Confirm password:" re-ask, so 3 is generous while still
# bounding how long a stale confirm step could re-send the password.
SECRET_CONFIRM_GRACE_PROMPTS = 3


# --- Login state machine -------------------------------------------------

# Default prompt patterns for each login step (case-insensitive, word-anchored).
DEFAULT_LOGIN_PATTERNS = {
    "email": r"\b(?:e-?mail|login|user(?:name)?|account)\b",
    "password": r"\b(?:password|passphrase)\b",
    "confirm": r"\bconfirm\b.*\bpass(?:word|phrase)\b",
    "character": r"\bcharacter\b",
    "confirm_create": r"\bcreate\b.*\byes\s*/\s*no\b",
}


class LoginStep:
    """One step of the login sequence: when ``pattern`` is seen, send ``value``."""

    def __init__(self, source, pattern, value, secret=False, optional=False):
        self.source = source
        self.re = re.compile(pattern, re.I)
        self.value = value
        self.secret = secret
        # Optional steps are skipped (not blocking) when their prompt never
        # appears -- e.g. a server build that doesn't confirm the password.
        self.optional = optional


def normalize_character(character):
    """Map a functionally-empty character name ('', whitespace-only) to None.

    '' has meant "none configured" since glyph-client#210, and whitespace-only
    is just as empty: accepting it would build a live character step that sends
    a bare space at the menu on the plaintext wire AND arm the confirm_create
    'yes' auto-answer for that non-name. Shared by the relay's POST /session
    parse boundary, ``default_login_steps`` and ``UserSession`` so every entry
    path (HTTP mint, direct construction, held-session revive) agrees on what
    "no character" means.
    """
    if character is not None and character.strip() == "":
        return None
    return character


def default_login_steps(email, password, character):
    """Build the standard email -> password -> character login sequence.

    Steps whose value is None are skipped by ``LoginFlow``, so a partially
    configured login (e.g. only ``--character``) still works -- the rest is typed
    manually by whoever is driving.
    """
    # A functionally-empty character means "none configured" (glyph-client#210):
    # it must never become a live step that sends an empty/whitespace line at
    # the menu, nor arm the confirm_create 'yes' auto-answer. The relay also
    # normalizes at its parse boundary; this is defense in depth for direct
    # constructors (e.g. a held-session blob replayed by revive).
    character = normalize_character(character)
    return [
        LoginStep("login", DEFAULT_LOGIN_PATTERNS["email"], email),
        LoginStep("login", DEFAULT_LOGIN_PATTERNS["password"], password, secret=True),
        # Some server builds confirm the password by asking for it again. Optional:
        # skipped when the server doesn't, re-sends the same value when it does.
        LoginStep("login", DEFAULT_LOGIN_PATTERNS["confirm"], password,
                  secret=True, optional=True),
        LoginStep("login", DEFAULT_LOGIN_PATTERNS["character"], character),
        # Some builds confirm character creation: "Create <name>? (yes/no)". Optional;
        # auto-answered "yes" only when we also auto-sent the character name.
        LoginStep("login", DEFAULT_LOGIN_PATTERNS["confirm_create"],
                  "yes" if character is not None else None, optional=True),
    ]


class LoginFlow:
    """Drive a multi-step login by matching server prompts to configured answers.

    Stateful per connection. Feed received ``text`` (and optional codec
    ``events``); get back a list of ``(source, value, display)`` tuples to send
    for any prompt recognized. At most one step fires per prompt, in order; a
    secret step's display is masked. Matching only happens at a prompt boundary
    (a GA/EOR event, or a trailing line ending in a prompt terminator).
    """

    def __init__(self, steps):
        self.steps = [s for s in steps if s.value is not None]
        self._idx = 0
        self._buf = ""
        # Command-gate state (see the `password_sent` property). `_sent_secret`:
        # a password/confirm value has gone out. `_at_credential_prompt`: the most
        # recent prompt is a password/confirm prompt, where a command must never land.
        self._sent_secret = False
        self._at_credential_prompt = False
        # Bounded grace for an all-optional tail that still holds a SECRET step
        # (the characterless path's [confirm]); see _retire_tail_at.
        self._secret_tail_grace = SECRET_CONFIRM_GRACE_PROMPTS

    def feed(self, text, events=None):
        out = []
        self._buf += text
        if len(self._buf) > 8192:
            self._buf = self._buf[-8192:]

        prompt_event = bool(events) and any(kind == "prompt" for kind, _ in events)
        # Only the trailing, un-newlined segment is a prompt candidate; anything
        # before the last newline is completed output (banner/MOTD/chat), not a
        # prompt, and must never trigger a credential send.
        tail = self._buf.rsplit("\n", 1)[-1]
        if not (prompt_event or _looks_like_prompt(tail)):
            return out

        # Classify this prompt for the command gate: a credential prompt is one that
        # matches a secret (password/confirm) step's pattern. A command must never land
        # at one of these (it would become the password or its confirmation).
        self._at_credential_prompt = any(
            s.secret and s.re.search(tail) for s in self.steps)

        while self._idx < len(self.steps):
            step = self.steps[self._idx]
            if step.re.search(tail):
                display = "********" if step.secret else step.value
                out.append((step.source, step.value, display))
                if step.secret:
                    self._sent_secret = True
                self._idx += 1
                self._buf = ""   # consume the prompt; next step waits for the next one
                break
            # An optional step whose prompt never arrived: if a *later* step matches
            # this prompt instead, skip the optional step and try the next one.
            if step.optional and any(
                    self.steps[j].re.search(tail)
                    for j in range(self._idx + 1, len(self.steps))):
                self._idx += 1
                continue
            # Every remaining step is optional and this prompt matches none of
            # them: login has (usually) moved past its optional tail, so retire
            # it — see _retire_tail_at for the one carve-out (a secret confirm
            # step gets a bounded grace during the login phase).
            if all(s.optional for s in self.steps[self._idx:]):
                if self._retire_tail_at(tail):
                    self._idx = len(self.steps)
            # The trailing prompt is not the one this step is waiting for; stop.
            break
        return out

    def _retire_tail_at(self, tail):
        """Should a non-matching prompt retire the all-optional remaining tail?

        A NON-secret tail (the trailing confirm_create step) retires at the
        FIRST non-matching prompt — the glyph-client#227 rule, unchanged: an
        optional tail step only fires at the immediately-next prompt after its
        predecessor, so a stale confirm_create can never auto-answer 'yes' at a
        post-logout character menu.

        A tail still holding a SECRET step is the characterless path's
        [confirm] (glyph-client#210: no character step, so after the password
        EVERY remaining step is optional). Servers commonly interpose a pager
        ("Press ENTER:"), an ANSI/telnet check, or a bare GA/EOR-marked line
        between the password and a "Confirm password:" re-ask; retiring at the
        first such interstitial deadlocked those logins — nothing auto-answered
        the confirm prompt, and the command gate (which classifies it as a
        credential prompt over ALL steps, retired included) refused manual
        input too. So the secret tail survives question-shaped interstitials
        (':'/'?' terminators, or a prompt event with no terminator) for a
        bounded grace of SECRET_CONFIRM_GRACE_PROMPTS boundaries, and is
        retired by whichever comes first:
          (a) the grace running out,
          (b) a command-shaped prompt ('>'/'#', e.g. "HP:100> ") — the shape of
              an in-game prompt, evidence login is over. This keeps the #227
              guarantee: an in-game "confirm password" prompt never re-sends
              the login password, because the world prompt preceding it
              already retired the tail; or
          (c) the first user command (note_user_command) — the session is
              definitely in-game.
        """
        if not any(s.secret for s in self.steps[self._idx:]):
            return True
        if _COMMAND_PROMPT_END_RE.search(tail):
            return True
        if self._secret_tail_grace <= 0:
            return True
        self._secret_tail_grace -= 1
        return False

    def note_user_command(self):
        """A user command is going out: the session is definitely past login.

        Retire any still-armed all-optional tail so the secret-confirm grace
        (see _retire_tail_at) cannot carry into the game and re-send the login
        password at an in-game "confirm password" prompt. A pending MANDATORY
        step keeps the flow armed, exactly as before — a user typing an
        unrelated command mid-login never cancels the login itself.
        """
        if self._idx < len(self.steps) and \
                all(s.optional for s in self.steps[self._idx:]):
            self._idx = len(self.steps)

    @property
    def done(self):
        return self._idx >= len(self.steps)

    @property
    def password_sent(self):
        # Command gate. Open once a password has been sent AND the most recent prompt
        # is NOT a credential (password/confirm) prompt -- so a queued command can never
        # leak in as the password or its confirmation, yet the gate still opens on any
        # post-credential prompt: the character prompt, the create-confirm prompt, OR a
        # reconnect that drops straight into the world with no confirm/character prompt.
        # (Keying this off the login-step index left the gate stuck closed on that
        # reconnect path, since the optional confirm step was never fired or skipped.)
        return self._sent_secret and not self._at_credential_prompt
