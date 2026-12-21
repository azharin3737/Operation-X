
# features.py
# The extra parts of the game: difficulty levels, time attack, hints,
# score keeping and the leaderboard. Also some small helper functions
# for printing and reading input.

import json
import os
import sys
import time
from datetime import datetime

# the leaderboard is saved in a json file in the main project folder
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEADERBOARD_FILE = os.path.join(ROOT, "leaderboard.json")

GAME_TITLE = "OPERATION X : CIPHER QUEST"

# ----------------------------------------------------------------- difficulty ------------------------------------------------------------------------------------------
# every level has its own settings:
#   prime_bits     = size of the random primes in Stage 1 (bigger = harder)
#   mode           = DES mode (ECB or CBC)
#   max_msg        = longest message the player can type (easy = 1 block only)
#   tamper_chance  = chance that the packet is changed in Stage 5
#   tamper_targets = what the game can change (ciphertext, digest or iv)
#   show_diff      = easy mode shows which bytes changed
#   time_limit     = seconds per stage in time attack mode
#   hint_cost      = points lost when the player uses a hint


DIFFICULTY = {
    "easy": {"label": "Easy", "prime_bits": 8, "mode": "ECB", "max_msg": 7,
             "tamper_chance": 0.5, "tamper_targets": ["ciphertext"],
             "show_diff": True, "time_limit": 180, "hint_cost": 0},
    "medium": {"label": "Medium", "prime_bits": 12, "mode": "ECB", "max_msg": 64,
               "tamper_chance": 0.5, "tamper_targets": ["ciphertext", "digest"],
               "show_diff": False, "time_limit": 120, "hint_cost": 2},
    "hard": {"label": "Hard", "prime_bits": 16, "mode": "CBC", "max_msg": 64,
             "tamper_chance": 0.5, "tamper_targets": ["ciphertext", "digest", "iv"],
             "show_diff": False, "time_limit": 90, "hint_cost": 4},
}

# one hint for one stage, the different is only hint cost use by player 
HINTS = {
    1: "n = p*q and phi(n) = (p-1)(q-1). Pick e with gcd(e, phi) = 1, then d = e^-1 mod phi "
       "(Extended Euclid). A prime has no divisor between 2 and sqrt(n).",
    2: "DES: IP -> 16 Feistel rounds (L_i = R_(i-1), R_i = L_(i-1) XOR f(R_(i-1), K_i)) -> swap -> FP. "
       "S-box: outer bits (1st+6th) = row, middle 4 bits = column.",
    3: "RSA encryption: c = m^e mod n. Decryption: m = c^d mod n. Use the SAME n for both.",
    4: "MD5 pads with a 1-bit, zeros up to 448 mod 512, then the 64-bit message length. "
       "It then runs 4 rounds of 16 steps on the A,B,C,D registers.",
    5: "If ANY bit of the ciphertext, IV or digest changed, the MD5 digest you compute from the "
       "decrypted message will NOT match the received digest.",
}


# ----------------------------------------------------------------- console helpers ------------------------------------------------------------------------------------
def line(char="=", width=66):
    #Print a line made of one character, to separate sections
    print(char * width)


def banner(title):
    #Print a title between two lines
    print()
    line()
    print(f"  {title}")
    line()


def ask(prompt: str) -> str:
    #Ask the player to type something. If the input is closed we quit nicely
    try:
        return input(prompt).strip()
    except EOFError:
        print("\nInput closed. Mission aborted.")
        sys.exit(0)


def ask_yn(prompt: str) -> bool:
    #Ask a yes/no question. Keep asking until the player types y or n
    while True:
        a = ask(prompt).lower()
        if a in ("y", "yes"):
            return True
        if a in ("n", "no"):
            return False
        print("   Please answer Y or N.")


def ask_int(prompt: str):
    #Ask for a number. If the player types something else we return None
    a = ask(prompt)
    try:
        return int(a)
    except ValueError:
        return None


def chunk(text: str, size: int = 16) -> str:
    #Put a space every `size` characters so long hex/binary is easier to read
    return " ".join(text[i:i + size] for i in range(0, len(text), size))


# ----------------------------------------------------------------- game state ----------------------------------------------------------------------------------------
class GameState:
    
    #keeps everything about the current game in one place, so every stage
    #can use the same data (player, score, keys, packet and so on)
    #it store in RAM when user run, so it keep the information..

    def __init__(self, name, level, time_attack, step_view):
        self.name = name
        self.level = level
        self.cfg = DIFFICULTY[level]       # the settings of the chosen level
        self.time_attack = time_attack     # True/False
        self.step_view = step_view         # True = show all the middle values
        self.score = 0
        self.start = time.time()           # when the game started
        self.stage_start = self.start      # when the current stage started
        self.stage_no = 0
        self.rsa = {}      # RSA keys (made in stage 1)
        self.des = {}      # DES key, mode, iv, ciphertext (made in stage 2)
        self.packet = {}   # what we send to the receiver (made in stage 4)

    def elapsed(self) -> float:
        #Seconds since the game started
        return time.time() - self.start

    def add(self, pts: int, why: str):
        #Add (or remove, if negative) points and tell the player why (floor at 0)
        self.score = max(0, self.score + pts)
        sign = "+" if pts >= 0 else ""
        print(f"   [{sign}{pts} pts] {why}   (score: {self.score})")

    #time attack
    def begin_stage(self, n: int):
        #Call this at the start of a stage. It starts the stage timer
        self.stage_no = n
        self.stage_start = time.time()
        if self.time_attack:
            print(f"   (Time Attack: you have {self.cfg['time_limit']} seconds for this challenge)")

    def end_stage(self):
        #Call this at the end of a stage. In time attack mode it gives a bonus or a penalty
        took = time.time() - self.stage_start
        if not self.time_attack:
            return
        if took <= self.cfg["time_limit"]:
            self.add(10, f"Time bonus - finished in {took:.0f}s")
        else:
            self.add(-5, f"Time is up! You took {took:.0f}s (limit {self.cfg['time_limit']}s)")

    #hints
    def hint(self, stage: int):
        #Offer a hint. Medium and Hard take some points away when you use it
        if not ask_yn("Need a hint for this challenge? [Y/N] "):
            return
        print(f"   HINT: {HINTS[stage]}")
        if self.cfg["hint_cost"]:
            self.add(-self.cfg["hint_cost"], "Hint used")


# ----------------------------------------------------------------- leaderboard ---------------------------------------------------------------------------------------
def _load():
    #Read the leaderboard file. If it does not exist yet, return an empty list
    try:
        with open(LEADERBOARD_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_score(g: GameState):
    #Add the result of this game to the leaderboard file
    rows = _load()
    rows.append({"name": g.name, "level": g.cfg["label"], "score": g.score,
                 "time": round(g.elapsed(), 1),
                 "date": datetime.now().strftime("%Y-%m-%d %H:%M")})
    try:
        with open(LEADERBOARD_FILE, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2)
    except OSError:
        print("   (could not save the leaderboard file)")


def show_leaderboard(top: int = 5):
    #Print the best scores and the fastest players (only top 5 player will be shown)
    rows = _load()
    banner("LEADERBOARD")
    if not rows:
        print("  No missions completed yet. Be the first agent!")
        return

    #highest score first. if the score is the same, the faster time wins
    print("  Highest scores")
    best = sorted(rows, key=lambda r: (-r["score"], r["time"]))[:top]
    for i, r in enumerate(best, 1):
        print(f"   {i}. {r['name']:<14} {r['score']:>4} pts  {r['time']:>7.1f}s  [{r['level']}]")

    #fastest time first (we skip players with score 0 or less)
    print("\n  Fastest agents (score > 0)")
    fast = sorted([r for r in rows if r["score"] > 0], key=lambda r: (r["time"], -r["score"]))[:top]
    for i, r in enumerate(fast, 1):
        print(f"   {i}. {r['name']:<14} {r['time']:>7.1f}s  {r['score']:>4} pts  [{r['level']}]")