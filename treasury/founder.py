"""Founder setup entry point. Implement key/certificate/share/vault setup.

Task 1.1:  python -m treasury.founder certify
    Creates the founder's P-256 key pair (if it does not exist yet), writes founder.pub,
    and issues a certificate to the server and M1..Mn from their public keys.
    The founder never sees anyone else's private key.

Task 1.2 demo:  python -m treasury.founder bad-certs
    Writes two bad certificates for M1 (run "certify" first):
      M1.bad-signer.cert.json   signed by a key other than the founder's
      M1.bad-group.cert.json    signed by the founder, but for another group
    The third demo (wrong name) uses M2's real certificate, so it needs no new file.
"""
import json

from .certificates import DEFAULT_EXPIRES, create_certificate, save_certificate
from .cli import build_parser, member_names, parse_args
from .config import GROUP, validate_group
from .keys import (certificate_file, founder_public_key_file, generate_keypair, load_private_key,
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


# Group value used only for the "certificate from another group" demo (task 1.2).
OTHER_GROUP = "11111111-22222222-33333333"


def save_certificate_as(certificate, file_name: str) -> None:
    """Save a demo certificate under its own file name, next to the real ones."""
    path = certificate_file(file_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(certificate.to_dict(), indent=2), encoding="utf-8")


def bad_certs(args, log) -> None:
    """Task 1.2 demo: two bad certificates for M1, kept apart from the real M1 certificate."""
    name = "M1"
    if not public_key_file(name).exists():
        log.error("no public key for %s yet. First run: python -m treasury.keys --name %s", name, name)
        raise SystemExit(1)
    pem = public_key_file(name).read_text(encoding="ascii")

    # 1. Signed by a key other than the founder's (a fresh key that only exists here).
    other_key = generate_keypair()
    cert = create_certificate(other_key, name, pem, DEFAULT_EXPIRES)
    save_certificate_as(cert, f"{name}.bad-signer")
    log.info("bad certificate 1 (%s): signed by another key x=%s, not the founder -> %s",
             name, short(public_key_x(other_key)), certificate_file(f"{name}.bad-signer"))

    # 2. Signed by the real founder, but for another group.
    founder_key = load_or_create_founder_key(log)
    cert = create_certificate(founder_key, name, pem, DEFAULT_EXPIRES, group=OTHER_GROUP)
    save_certificate_as(cert, f"{name}.bad-group")
    log.info("bad certificate 2 (%s): founder-signed but group %s instead of %s -> %s",
             name, OTHER_GROUP, GROUP, certificate_file(f"{name}.bad-group"))

    # 3. Wrong name: no new file. The server shows M2's real certificate instead of its own.
    log.info("bad certificate 3: wrong name = the server uses M2's real certificate "
             "(run the server with --cert M2)")


# Milestone 2 adds its founder steps here (for example "share" and "vault").
STEPS = {
    "certify": certify,
    "bad-certs": bad_certs,
}


def main():
    parser = build_parser(FOUNDER)
    parser.add_argument("step", choices=sorted(STEPS),
                        help="certify: founder key pair and certificates (task 1.1); "
                             "bad-certs: bad certificates for the task 1.2 demo")
    args = parse_args(parser)
    validate_group()
    log = get_logger(FOUNDER)
    log.info("setup step %s: group %s, t=%d, n=%d", args.step, GROUP, args.t, args.n)
    STEPS[args.step](args, log)


if __name__ == "__main__":
    main()