"""Founder setup entry point. Implement key/certificate/share/vault setup.

Task 1.1:  python -m treasury.founder certify
    Creates the founder's P-256 key pair (if it does not exist yet), writes founder.pub,
    and issues a certificate to the server and M1..Mn from their public keys.
    The founder never sees anyone else's private key.
"""
from .certificates import DEFAULT_EXPIRES, create_certificate, save_certificate
from .cli import build_parser, member_names, parse_args
from .config import GROUP, validate_group
from .keys import (founder_public_key_file, generate_keypair, load_private_key,
                   load_public_key_pem, private_key_file, public_key_file,
                   public_key_x, save_private_key, save_public_key, signature_rs)
from .logging_utils import get_logger, short

FOUNDER = "founder"


def load_or_create_founder_key(log):
    """Founder's own key pair. Kept across steps so Milestone 2 can sign with the same key."""
    path = private_key_file(FOUNDER)
    if path.exists():
        key = load_private_key(path)
        log.info("using existing founder key: public key x=%s", short(public_key_x(key)))
    else:
        key = generate_keypair()
        save_private_key(key, path)
        log.info("created founder P-256 key pair: public key x=%s; private key kept in %s",
                 short(public_key_x(key)), path)
    save_public_key(key, founder_public_key_file())
    log.info("founder.pub written to %s", founder_public_key_file())
    return key


def certify(args, log) -> None:
    """Task 1.1: one founder-signed certificate for the server and each member."""
    names = ["server", *member_names(args.n)]
    missing = [name for name in names if not public_key_file(name).exists()]
    if missing:
        log.error("no public key yet for %s. First run: python -m treasury.keys --name <name>",
                  ", ".join(missing))
        raise SystemExit(1)

    founder_key = load_or_create_founder_key(log)
    for name in names:
        pem = public_key_file(name).read_text(encoding="ascii")
        public_key = load_public_key_pem(pem)
        certificate = create_certificate(founder_key, name, pem, DEFAULT_EXPIRES)
        save_certificate(certificate)
        log.info("certificate for %s: group %s, key x=%s, expires %s, sig r=%s",
                 name, GROUP, short(public_key_x(public_key)), DEFAULT_EXPIRES,
                 short(signature_rs(certificate.sig)[0]))


# Milestone 2 adds its founder steps here (for example "share" and "vault").
STEPS = {
    "certify": certify,
}


def main():
    parser = build_parser(FOUNDER)
    parser.add_argument("step", choices=sorted(STEPS),
                        help="certify: founder key pair and certificates (task 1.1)")
    args = parse_args(parser)
    validate_group()
    log = get_logger(FOUNDER)
    log.info("setup step %s: group %s, t=%d, n=%d", args.step, GROUP, args.t, args.n)
    STEPS[args.step](args, log)


if __name__ == "__main__":
    main()