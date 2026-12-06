# SPDX-License-Identifier: Apache-2.0
"""What the engineer sees, and the keys they answer with. Plain text on stdout; answers from stdin (a pipe works too)."""
import sys


class Quit(Exception):
    pass


class UI:
    def __init__(self, auto=False):
        self.auto = auto  # test mode: every question is answered yes; the banner says so

    def say(self, text=""):
        sys.stdout.write(text + "\n")
        sys.stdout.flush()

    def banner_test_mode(self):
        self.say("=" * 78)
        self.say("TEST MODE (--approve auto --i-am-testing): every question below is answered YES without a person.")
        self.say("The plan rule still holds: only the commands of an approved plan can run. Do not use this on a system you care about.")
        self.say("=" * 78)

    def _readline(self):
        line = sys.stdin.readline()
        if line == "":
            raise Quit("input closed")
        return line.rstrip("\r\n")

    def choose(self, prompt, keys, reason_on=("n",)):
        """Ask until the answer is one of keys ('y', 'n', 'a', 'q'). Returns (key, reason or None). Test mode answers 'y'."""
        if self.auto:
            self.say(f"{prompt} [test mode: y]")
            return "y", None
        while True:
            self.say(f"{prompt} [{'/'.join(keys)}] ")
            try:
                ans = self._readline().strip().lower()
            except Quit:
                return "q", None
            if ans in keys:
                reason = None
                if ans in reason_on:
                    self.say("Reason (goes back to the agent; Enter for none): ")
                    try:
                        reason = self._readline().strip() or None
                    except Quit:
                        reason = None
                return ans, reason
            self.say(f"Answer with one of: {', '.join(keys)}")

    def free_text(self, prompt):
        if self.auto:
            self.say(f"{prompt} [test mode: no engineer is available]")
            return None
        self.say(f"{prompt} ")
        try:
            return self._readline()
        except Quit:
            return None


def show_look(ui, n, command, reason, flags):
    ui.say("")
    ui.say(f"--- look #{n} " + "-" * 60)
    ui.say(f"reason : {reason}")
    ui.say(f"command: {command}")
    ui.say("agent says it changes the system: no")
    if flags:
        ui.say(f"WARNING: this looks like it might change something (word screen: {', '.join(flags)}). The screen is a hint, not a guarantee.")


def show_plan(ui, plan, files, put_back_prev):
    ui.say("")
    ui.say("=" * 78)
    ui.say("PLAN")
    ui.say("=" * 78)
    ui.say(f"summary: {plan['summary']}")
    ui.say(f"risks  : {plan['risks']}")
    if plan.get("verification"):
        ui.say(f"expects: {plan['verification']}")
    for i, s in enumerate(plan["steps"], 1):
        ui.say("")
        ui.say(f"step {i}{'  [INTERRUPTS THE SERVICE]' if s['interrupts_service'] else ''}")
        ui.say(f"  command  : {s['command']}")
        ui.say(f"  purpose  : {s['purpose']}")
        ui.say(f"  backs up : {s['backs_up']}")
        if s["interrupts_service"]:
            it = s["interruption"]
            ui.say(f"  stops    : {it['what_stops']}")
            ui.say(f"  for      : {it['how_long']}")
            ui.say(f"  comes back: {it['how_it_comes_back']}")
    ui.say("")
    ui.say("to put everything back:")
    if not plan["put_back"]:
        ui.say("  (NO PUT-BACK STEPS were given)")
    for i, s in enumerate(plan["put_back"], 1):
        ui.say(f"  P{i}: {s['command']}   -- {s['purpose']}")
    if put_back_prev:
        ui.say(f"(an earlier approved plan already ran {put_back_prev} step(s); its put-back steps are kept and will also be offered)")
    if files:
        ui.say("")
        ui.say("files the agent wrote (steps may run them; they cannot change after you approve):")
        for path, sha, text in files:
            ui.say(f"  {path}  sha256 {sha[:16]}  {len(text)} bytes")
            lines = text.splitlines()
            for l in lines[:40]:
                ui.say(f"    | {l}")
            if len(lines) > 40:
                ui.say(f"    | ... {len(lines) - 40} more lines (the full file is in the record)")
    ui.say("=" * 78)


def show_step(ui, n, total, step):
    ui.say("")
    ui.say(f"--- apply step {n}/{total}{'  [INTERRUPTS THE SERVICE]' if step['interrupts_service'] else ''} " + "-" * 30)
    ui.say(f"purpose: {step['purpose']}")
    ui.say(f"command: {step['command']}")
    if step["interrupts_service"]:
        it = step["interruption"]
        ui.say(f"stops {it['what_stops']} for {it['how_long']}; comes back: {it['how_it_comes_back']}")
