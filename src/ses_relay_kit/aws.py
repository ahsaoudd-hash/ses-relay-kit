"""AWS helpers: boto3 clients (imported lazily) and the SES SMTP password."""
import base64
import hashlib
import hmac


def smtp_password(secret_key, region):
    """SES SMTP password derived from an IAM secret access key (AWS's documented SigV4 method)."""
    def sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
    sig = sign(("AWS4" + secret_key).encode("utf-8"), "11111111")
    for part in (region, "ses", "aws4_request", "SendRawEmail"):
        sig = sign(sig, part)
    return base64.b64encode(bytes([0x04]) + sig).decode("utf-8")


def session(cfg):
    try:
        import boto3
    except ImportError:
        raise SystemExit("boto3 is needed for this command: pip install boto3")
    key, secret = cfg.credentials()
    return boto3.Session(aws_access_key_id=key, aws_secret_access_key=secret, region_name=cfg.region())


def sesv2(cfg):
    return session(cfg).client("sesv2")


def error_code(exc):
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "")


def exists_ok(fn, **kw):
    """call an AWS create_* and ignore 'already exists'"""
    try:
        return fn(**kw)
    except Exception as e:
        if error_code(e) in ("AlreadyExistsException", "ConflictException"):
            return None
        raise
