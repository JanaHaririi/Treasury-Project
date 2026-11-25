"""Runnable cleartext transport smoke-test member (not Milestone 1 login)."""
from .cli import build_parser, parse_args
from .config import GROUP, validate_group
from .logging_utils import get_logger
from .network import send_and_receive


def main() -> None:
    args = parse_args(build_parser("M1"))
    validate_group()
    logger = get_logger(args.name)
    logger.info("starting: group %s, t=%d, n=%d, weak=%s", GROUP, args.t, args.n, args.weak or "none")
    if args.weak:
        logger.warning("weakness requested: %s (implement the matching deliberate weakness)", args.weak)
    message = {"type": "hello", "group": GROUP, "name": args.name}
    logger.info("sending baseline hello to %s:%d", args.host, args.port)
    response = send_and_receive(args.host, args.port, message)
    logger.info("server response: %s", response)


if __name__ == "__main__":
    main()