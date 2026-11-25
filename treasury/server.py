"""Runnable cleartext transport smoke-test server (not the secure M1 server)."""
from .cli import build_parser, parse_args
from .config import GROUP, validate_group
from .logging_utils import get_logger
from .network import serve_forever


def handle(message: dict) -> dict:
    if message.get("type") != "hello":
        return {"ok": False, "error": "unsupported baseline message"}
    name = message.get("name", "unknown")
    return {"ok": True, "type": "hello-ack", "group": message.get("group"),
            "name": name, "message": "TCP/JSON baseline works; protocol security is not implemented"}


def main() -> None:
    args = parse_args(build_parser("server"))
    validate_group()
    logger = get_logger(args.name)
    logger.info("starting: group %s, t=%d, n=%d, weak=%s", GROUP, args.t, args.n, args.weak or "none")
    if args.weak:
        logger.warning("weakness requested: %s (implement the matching deliberate weakness)", args.weak)
    serve_forever(handle, args.host, args.port, logger)


if __name__ == "__main__":
    main()