# SPDX-License-Identifier: Elastic-2.0
"""LoginFlow step semantics: empty-character normalization and the optional-tail
expiry rule (glyph-client#210 / glyph-client#227 relay-side hazards).

The confirm_create step is the LAST login step, so feed()'s skip rule (which only
retires an optional step when a LATER step matches) never retired it: it stayed
armed for the whole connection, and a "Create <name>? (yes/no)" prompt shown at a
post-logout character menu would be auto-answered 'yes'. These tests pin the fix:
an optional tail step only fires at the immediately-next prompt after its
predecessor; any other prompt retires it.
"""
import unittest

from glyph_relay.login import LoginFlow, default_login_steps


class EmptyCharacterTest(unittest.TestCase):
    def test_empty_character_treated_exactly_like_none(self):
        # '' must build neither a character step (an empty line sent at the
        # menu) nor an armed confirm_create 'yes' auto-answer. Defense in depth
        # for callers that bypass the relay's parse boundary (e.g. a persisted
        # held-session blob replayed by revive).
        flow = LoginFlow(default_login_steps("e@x.com", "pw", ""))
        self.assertEqual(flow.feed("Enter your email: "),
                         [("login", "e@x.com", "e@x.com")])
        self.assertEqual(flow.feed("Password: "), [("login", "pw", "********")])
        # At the character menu: nothing is sent (no empty line).
        self.assertEqual(flow.feed("Choose a character:\nCharacter: "), [])
        # A create prompt is never auto-answered for a character-less login.
        self.assertEqual(flow.feed("Create Snowman? (yes/no): "), [])
        # The command gate still opens (password went out; menu is non-secret).
        self.assertTrue(flow.password_sent)

    def test_whitespace_character_treated_exactly_like_none(self):
        # Whitespace-only (' ', '\t', '\r\n') is functionally empty: without
        # normalization it builds a live character step that sends a bare
        # space at the menu on the plaintext wire AND arms the confirm_create
        # 'yes' auto-answer. Same defense-in-depth boundary as ''.
        for ws in (" ", "\t", "\r\n"):
            flow = LoginFlow(default_login_steps("e@x.com", "pw", ws))
            self.assertEqual(flow.feed("Enter your email: "),
                             [("login", "e@x.com", "e@x.com")])
            self.assertEqual(flow.feed("Password: "),
                             [("login", "pw", "********")])
            # At the character menu: nothing is sent (no bare whitespace line).
            self.assertEqual(flow.feed("\nCharacter: "), [],
                             "character %r built a live step" % ws)
            # A create prompt is never auto-answered for a whitespace non-name.
            self.assertEqual(flow.feed("\nCreate  ? (yes/no): "), [],
                             "character %r armed confirm_create" % ws)

    def test_none_character_unchanged(self):
        flow = LoginFlow(default_login_steps("e@x.com", "pw", None))
        self.assertEqual(flow.feed("Enter your email: "),
                         [("login", "e@x.com", "e@x.com")])
        self.assertEqual(flow.feed("Password: "), [("login", "pw", "********")])
        self.assertEqual(flow.feed("Character: "), [])
        self.assertEqual(flow.feed("Create Snowman? (yes/no): "), [])


class ConfirmCreateExpiryTest(unittest.TestCase):
    def _logged_in_flow(self):
        flow = LoginFlow(default_login_steps("e@x.com", "pw", "Tester"))
        self.assertEqual(flow.feed("Enter your email: "),
                         [("login", "e@x.com", "e@x.com")])
        self.assertEqual(flow.feed("Password: "), [("login", "pw", "********")])
        self.assertEqual(flow.feed("Character: "), [("login", "Tester", "Tester")])
        return flow

    def test_confirm_create_fires_as_the_immediately_next_prompt(self):
        # Regression pin: the legitimate create flow (the server confirms
        # creation right after the character step) still auto-answers 'yes'.
        flow = self._logged_in_flow()
        self.assertEqual(flow.feed("Create Tester? (yes/no): "),
                         [("login", "yes", "yes")])
        self.assertTrue(flow.done)

    def test_confirm_create_expires_after_login_completes(self):
        # glyph-client#227 scenario: full login completes, the world prompt
        # passes, a server-side logout later re-presents the menu and a create
        # prompt arrives — the stale confirm_create must NOT answer 'yes'.
        flow = self._logged_in_flow()
        self.assertEqual(flow.feed("You stand in a field.\nHP:100> "), [])
        self.assertTrue(flow.done)   # optional tail retired: login is complete
        self.assertEqual(flow.feed("Create Stranger? (yes/no): "), [])
        # Retiring the tail must not disturb the command gate.
        self.assertTrue(flow.password_sent)

    def test_confirm_create_expires_at_a_replayed_character_menu(self):
        # Even with no intervening world prompt: the re-shown character menu is
        # itself a prompt matching no pending step, so it retires the tail
        # before any create prompt can arrive.
        flow = self._logged_in_flow()
        self.assertEqual(flow.feed("Choose a character:\nCharacter: "), [])
        self.assertEqual(flow.feed("Create Stranger? (yes/no): "), [])

    def test_password_confirm_expires_after_login_completes(self):
        # The same expiry rule protects the optional password-confirm step: an
        # in-game "confirm password" prompt (e.g. a password-change flow) must
        # not auto-resend the login password once login has moved past it.
        flow = LoginFlow(default_login_steps("e@x.com", "pw", None))
        self.assertEqual(flow.feed("Enter your email: "),
                         [("login", "e@x.com", "e@x.com")])
        self.assertEqual(flow.feed("Password: "), [("login", "pw", "********")])
        self.assertEqual(flow.feed("Welcome!\n> "), [])
        self.assertEqual(flow.feed("Confirm password: "), [])

    def test_password_confirm_still_fires_immediately_after_password(self):
        # Regression pin: a server that confirms the password right away still
        # gets the re-send (the confirm prompt is the immediately-next prompt).
        flow = LoginFlow(default_login_steps("e@x.com", "pw", "Tester"))
        flow.feed("Enter your email: ")
        flow.feed("Password: ")
        self.assertEqual(flow.feed("Please confirm your password: "),
                         [("login", "pw", "********")])
        self.assertEqual(flow.feed("Character: "),
                         [("login", "Tester", "Tester")])

    def test_mandatory_step_still_waits_through_unrelated_prompts(self):
        # The expiry rule only applies when EVERY remaining step is optional: a
        # pending mandatory step (character) keeps the flow armed through an
        # unrelated intermediate prompt, exactly as before.
        flow = LoginFlow(default_login_steps("e@x.com", "pw", "Tester"))
        flow.feed("Enter your email: ")
        flow.feed("Password: ")
        self.assertEqual(flow.feed("Press ENTER to continue: "), [])
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("Character: "),
                         [("login", "Tester", "Tester")])


class CharacterlessConfirmGraceTest(unittest.TestCase):
    """On a characterless mint the tail after the password is ALL-optional
    ([confirm]), so the #227 expiry rule retired the secret confirm step at the
    FIRST prompt-shaped interstitial after the password (a pager "Press ENTER:",
    an ANSI check, a GA/EOR-marked line). A server that then asked
    "Confirm password:" got no auto-answer, ``done`` went True, and the command
    gate (which classifies that prompt as a credential prompt over ALL steps,
    retired included) refused manual input too — the login deadlocked.

    The fix: the secret confirm survives a bounded number of question-shaped
    interstitials during the login phase, retires immediately at a
    command-shaped ('>'/'#') prompt (in-game evidence — the #227 protection),
    and is force-retired by the first user command."""

    def _past_password(self):
        flow = LoginFlow(default_login_steps("e@x.com", "pw", None))
        self.assertEqual(flow.feed("Enter your email: "),
                         [("login", "e@x.com", "e@x.com")])
        self.assertEqual(flow.feed("Password: "), [("login", "pw", "********")])
        return flow

    def test_confirm_survives_a_pager_interstitial(self):
        # The deadlock scenario: password -> pager -> "Confirm password:".
        flow = self._past_password()
        self.assertEqual(flow.feed("Press ENTER to continue: "), [])
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("Confirm password: "),
                         [("login", "pw", "********")])

    def test_confirm_survives_an_ansi_check_and_a_ga_marked_line(self):
        # Two interstitials back to back: a '?'-terminated ANSI check, then a
        # bare GA/EOR-marked line (prompt event, no terminator).
        flow = self._past_password()
        self.assertEqual(flow.feed("Do you want ANSI colors? "), [])
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("\nMOTD line", events=[("prompt", b"")]), [])
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("\nConfirm password: "),
                         [("login", "pw", "********")])

    def test_confirm_grace_is_bounded(self):
        # The grace is not open-ended: the step survives 3 question-shaped
        # interstitials and the 4th retires it — after that a (now in-game)
        # "confirm password" prompt gets no re-send, exactly like #227.
        flow = self._past_password()
        for _ in range(3):
            self.assertEqual(flow.feed("\nPress ENTER to continue: "), [])
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("\nPress ENTER to continue: "), [])
        self.assertTrue(flow.done)
        self.assertEqual(flow.feed("\nConfirm password: "), [])

    def test_confirm_retires_at_a_command_shaped_prompt(self):
        # A '>'-terminated tail is an in-game command prompt: login is over, so
        # the tail retires immediately (no grace) — the #227 guarantee that an
        # in-game "confirm password" prompt never re-sends the login password.
        flow = self._past_password()
        self.assertEqual(flow.feed("You stand in a field.\nHP:100> "), [])
        self.assertTrue(flow.done)
        self.assertEqual(flow.feed("\nConfirm password: "), [])

    def test_first_user_command_force_retires_the_confirm(self):
        # Once the user has typed a command the session is definitely in-game:
        # the grace must not carry the confirm step any further.
        flow = self._past_password()
        self.assertEqual(flow.feed("Press ENTER to continue: "), [])
        self.assertFalse(flow.done)
        flow.note_user_command()
        self.assertTrue(flow.done)
        self.assertEqual(flow.feed("\nConfirm password: "), [])

    def test_user_command_does_not_retire_a_pending_mandatory_step(self):
        # note_user_command only retires an ALL-optional tail: a pending
        # mandatory step (character) stays armed, as when a user types an
        # unrelated command mid-login.
        flow = LoginFlow(default_login_steps("e@x.com", "pw", "Tester"))
        flow.feed("Enter your email: ")
        flow.feed("Password: ")
        flow.note_user_command()
        self.assertFalse(flow.done)
        self.assertEqual(flow.feed("Character: "),
                         [("login", "Tester", "Tester")])
