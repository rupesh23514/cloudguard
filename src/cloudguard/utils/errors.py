from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    NoRegionError,
    PartialCredentialsError,
    ProfileNotFound,
    TokenRetrievalError,
)

EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}
INVALID_CODES = {
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "SignatureDoesNotMatch",
}
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


def describe_aws_error(error: BotoCoreError | ClientError) -> str:
    """Turn common AWS failures into a short, actionable message."""
    if isinstance(error, NoCredentialsError):
        return (
            "No AWS credentials found. Configure a profile with 'aws configure' "
            "or 'aws sso login', then pass --profile."
        )
    if isinstance(error, PartialCredentialsError):
        return "AWS credentials are incomplete. Check your profile or environment."
    if isinstance(error, ProfileNotFound):
        return f"{error}. List profiles with 'aws configure list-profiles'."
    if isinstance(error, TokenRetrievalError):
        return "Your SSO session has expired. Run 'aws sso login' and retry."
    if isinstance(error, NoRegionError):
        return "No AWS region set. Pass --region or set a default region."
    if isinstance(error, EndpointConnectionError):
        return f"Could not reach AWS: {error}. Check your network and region name."

    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        if code in EXPIRED_CODES:
            return "Your AWS credentials have expired. Refresh them and retry."
        if code in INVALID_CODES:
            return "AWS rejected the credentials. Check the access key or profile."
        if code in DENIED_CODES:
            return (
                f"Access denied ({code}). Attach the SecurityAudit policy or the "
                "policy in docs/iam-policy.md."
            )

    return f"AWS error: {error}"
