"""Attack harness entry point. Mandatory: implement A1 and A5 demonstrations.

Task 1.11 (frame replay, no --weak needed: it runs against the secure version):
  python -m treasury.mallory --attack replay-frame [--frame 0]
  python -m treasury.mallory --attack change-frame [--frame 0]
  then: python -m treasury.member --name M1 --port 6000
"""
import argparse
from .config import HOST, MALLORY_PORT, SERVER_PORT, validate_group, WEAKNESS_NAMES
from .frame_replay import FRAME_ATTACKS, run as run_frame_attack
from .logging_utils import get_logger


def main():
    parser = argparse.ArgumentParser(description="Treasury attack harness")
    parser.add_argument("--attack", required=True,
                        choices=["A1", "A2", "A3", "A4", "A5", "A6", "A7", *FRAME_ATTACKS])
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES), default=None,
                        help="required for A1-A7")
    parser.add_argument("--frame", type=int, default=0,
                        help="replay-frame / change-frame: counter of the member's encrypted frame "
                             "to attack (default 0)")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--listen-port", type=int, default=MALLORY_PORT)
    parser.add_argument("--server-port", type=int, default=SERVER_PORT)
    args = parser.parse_args()
    if args.attack.startswith("A") and args.weak is None:
        parser.error("--weak is required for attacks A1-A7")
    if args.frame < 0:
        parser.error("--frame must be 0 or more")
    validate_group()
    log = get_logger("mallory")

    if args.attack in FRAME_ATTACKS:  # task 1.11
        run_frame_attack(args.attack, args.frame, log, listen_port=args.listen_port,
                         server_port=args.server_port, host=args.host)
        return

    log.info("selected %s using weakness %s", args.attack, args.weak)
    log.info("TODO: implement the attack described in the corresponding milestone document")


if __name__ == "__main__":
    main()