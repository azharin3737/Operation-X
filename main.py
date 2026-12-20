
# main.py
# Start the game from here:   python main.py

# OPERATION X : CIPHER QUEST
# A game that teaches how DES, RSA and MD5 work together to send a secret message.

from game.features import (GAME_TITLE, DIFFICULTY, GameState, banner, line,
                           ask, ask_yn, save_score, show_leaderboard)
from game.stages import stage1, stage2, stage3, stage4, stage5

# the story shown at the start
STORY = """
  Year 2049. You are Agent X of the Cipher Division. Enemy hackers are
  listening to every channel. Your mission: deliver a secret message to
  HQ using three weapons - RSA (to hide the key), DES (to hide the message)
  and MD5 (to prove nobody touched it). Good luck, agent!
"""


def play():
    #Play one full mission (all 5 stages)
    print(STORY)

    #ask the player for the settings
    name = ask("Enter your agent name: ") or "Agent X"
    while True:
        level = ask("Choose your difficulty level [Easy / Medium / Hard]: ").lower()
        if level in DIFFICULTY:
            break
        # also accept just the first letter (e, m or h)
        if level[:1] in ("e", "m", "h") and level:
            level = {"e": "easy", "m": "medium", "h": "hard"}[level[0]]
            break
        print("   Please choose Easy, Medium or Hard.")
    time_attack = ask_yn("Enable Time Attack mode? [Y/N] ")
    step_view = ask_yn("Enable Learning / Step View (show all intermediate values)? [Y/N] ")

    #one object that stores everything about this game
    g = GameState(name, level, time_attack, step_view)
    print(f"\nWelcome, Agent {name}. Difficulty: {g.cfg['label']}. Mission start!")

    #run the 5 stages one by one
    for stage in (stage1, stage2, stage3, stage4, stage5):
        stage(g)

    #the end: show the result and save it to the leaderboard
    banner("MISSION COMPLETE!")
    print(f"  Agent: {g.name}   Level: {g.cfg['label']}")
    print(f"  Mission complete! Score: {g.score}   Time: {g.elapsed():.1f}s")
    save_score(g)
    show_leaderboard()


def main():
    #The main menu. It loops until the player chooses Quit
    banner(f"WELCOME TO {GAME_TITLE}")
    while True:
        print("\n  [1] Start mission   [2] Leaderboard   [3] Quit")
        c = ask("  > ")
        if c == "1":
            play()
        elif c == "2":
            show_leaderboard()
        elif c == "3":
            print("  Stay safe out there, agent.")
            break


# this runs main() only when we start this file directly
if __name__ == "__main__":
    main()